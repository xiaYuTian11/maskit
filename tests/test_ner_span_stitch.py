"""相邻同类型实体的缝合判据（2026-12-14）。

为什么要锁：内置模型会把一个完整机构名切成两段返回，旧实现只缝 ADDR，
于是「国家税务总局重庆市税务局」在正文里出现**两个**占位符；更糟的是
「招商银行股份有限公司重庆分行营业部」被切成 ORG[0,10) + ORG[11,14)，
中间那个「重」既不属于任何实体也不打码 —— 单字明文出网。

这里锁两件事：
1. 该缝的必须缝（空隔、0~2 个纯汉字间隔），且缝完把中间的字一起覆盖；
2. 不该缝的绝不能缝（连词/标点/空格/不同标签/超长间隔）—— 把两家公司
   并成一个占位符虽然不影响还原，但会让条目统计与详情页失真。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import ner_engine as ner


class StitchGapRuleTests(unittest.TestCase):
    def test_empty_gap_is_always_stitched(self):
        for label in ("ORG", "NAME", "ADDR", "ORG_NAME"):
            self.assertTrue(ner._stitch_gap_ok(label, ""), label)

    def test_one_or_two_han_chars_are_stitched(self):
        # 真机形态：模型把「重庆」切开，中间留下一个「重」
        self.assertTrue(ner._stitch_gap_ok("ORG", "重"))
        self.assertTrue(ner._stitch_gap_ok("ORG", "市北"))
        self.assertTrue(ner._stitch_gap_ok("NAME", "小"))

    def test_three_han_chars_are_not_stitched(self):
        self.assertFalse(ner._stitch_gap_ok("ORG", "重庆市"))

    def test_conjunctions_and_punctuation_block_stitching(self):
        for gap in ("与", "和", "及", "的", "、", "，", " ", "　", "\n", "-", "&"):
            self.assertFalse(ner._stitch_gap_ok("ORG", gap), repr(gap))

    def test_addr_keeps_the_loose_six_char_rule(self):
        # 地址块天然切得碎（行政区 / 街道 / 门牌），旧口径允许 6 字内缝合
        self.assertTrue(ner._stitch_gap_ok("ADDR", "渝北区金开"))
        self.assertFalse(ner._stitch_gap_ok("ADDR", "渝北区金开大道"))  # 7 字超限
        self.assertFalse(ner._stitch_gap_ok("ADDR", "，"))

    def test_mixed_label_never_stitches(self):
        ents = [
            {"type": "ORG", "start": 0, "end": 4, "text": "甲乙丙丁"},
            {"type": "NAME", "start": 4, "end": 6, "text": "戊己"},
        ]
        self.assertEqual(len(ner._stitch_adjacent(ents, "甲乙丙丁戊己")), 2)


class StitchAdjacentTests(unittest.TestCase):
    def test_split_org_becomes_one_span(self):
        text = "国家税务总局重庆市税务局发布公告"
        ents = [
            {"type": "ORG", "start": 0, "end": 6, "text": text[0:6]},
            {"type": "ORG", "start": 6, "end": 12, "text": text[6:12]},
        ]
        out = ner._stitch_adjacent(ents, text)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["start"], out[0]["end"]), (0, 12))
        self.assertEqual(out[0]["text"], text[0:12])

    def test_one_char_hole_is_covered_after_stitch(self):
        # 真机形态：ORG[0,10) + ORG[11,14)，第 10 个字没人覆盖
        text = "招商银行股份有限公司重庆分行"
        ents = [
            {"type": "ORG", "start": 0, "end": 10, "text": text[0:10]},
            {"type": "ORG", "start": 11, "end": 14, "text": text[11:14]},
        ]
        out = ner._stitch_adjacent(ents, text)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["start"], out[0]["end"]), (0, 14),
                         "缝完必须把中间那个字一起覆盖，否则它是明文")

    def test_two_companies_joined_by_conjunction_stay_apart(self):
        text = "华为技术有限公司与中兴通讯股份有限公司"
        ents = [
            {"type": "ORG", "start": 0, "end": 8, "text": text[0:8]},
            {"type": "ORG", "start": 9, "end": 19, "text": text[9:19]},
        ]
        self.assertEqual(len(ner._stitch_adjacent(ents, text)), 2)

    def test_input_dicts_are_not_mutated(self):
        text = "国家税务总局重庆市税务局"
        ents = [
            {"type": "ORG", "start": 0, "end": 6, "text": text[0:6]},
            {"type": "ORG", "start": 6, "end": 12, "text": text[6:12]},
        ]
        snapshot = [dict(e) for e in ents]
        ner._stitch_adjacent(ents, text)
        self.assertEqual(ents, snapshot, "缝合不得原地改调用方的 dict")

    def test_three_spans_chain_into_one(self):
        text = "甲乙丙丁戊己庚辛"
        ents = [
            {"type": "ORG", "start": 0, "end": 2, "text": text[0:2]},
            {"type": "ORG", "start": 2, "end": 4, "text": text[2:4]},
            {"type": "ORG", "start": 4, "end": 8, "text": text[4:8]},
        ]
        out = ner._stitch_adjacent(ents, text)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["start"], out[0]["end"]), (0, 8))


class StitchIntegrationTests(unittest.TestCase):
    """真模型行为（模型缺失的环境跳过，CI 无 models/ 目录时不误报）。"""

    @classmethod
    def setUpClass(cls):
        if not ner.is_ner_available():
            raise unittest.SkipTest("NER 模型不可用")
        ner.begin_budget(30.0)

    @classmethod
    def tearDownClass(cls):
        try:
            ner.end_budget()
        except Exception:
            pass

    def test_split_org_is_returned_as_one_entity(self):
        text = "国家税务总局重庆市税务局发布公告。"
        ents = [e for e in ner.extract_entities(text) if e.get("type") == "ORG"]
        self.assertEqual(len(ents), 1, ents)
        self.assertEqual(ents[0]["text"], "国家税务总局重庆市税务局")

    def test_conjunction_separated_orgs_are_kept_apart(self):
        text = "华为技术有限公司与中兴通讯股份有限公司签署协议。"
        ents = [e for e in ner.extract_entities(text) if e.get("type") == "ORG"]
        self.assertEqual(len(ents), 2, ents)


if __name__ == "__main__":
    unittest.main()
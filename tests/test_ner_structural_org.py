# -*- coding: utf-8 -*-
"""机构名结构性召回的护栏与行为（`ner_engine._structural_org_spans`）。

为什么需要这一层：内置 BERT 在长上下文里会整段漏掉机构名（同一句单独喂能识别，
混在 400 字会话里一条都不给）。机构名有确定性后缀，不该完全赌模型召回。
本文件的用例等价于「模型什么都没给」的场景——直接测纯规则层。
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import ner_engine as ner  # noqa: E402


def _spans(text):
    return [t for _s, _e, t in ner._structural_org_spans(text)]


class StructuralOrgSpanTests(unittest.TestCase):
    def test_full_company_name_is_recalled(self):
        text = "客户所在单位为重庆恒瑞建筑工程有限公司，地址在江北区。"
        self.assertEqual(_spans(text), ["重庆恒瑞建筑工程有限公司"])

    def test_label_prefix_is_not_swallowed(self):
        """「使用单位/开户行」这类标签字不能并进机构名。"""
        self.assertEqual(_spans("使用单位为重庆市恒瑞科技有限公司"), ["重庆市恒瑞科技有限公司"])
        self.assertEqual(_spans("开户行重庆渝北支行"), ["重庆渝北支行"])

    def test_leading_conjunction_is_dropped(self):
        """句首连词/动词不属于机构名（…申请表，并致电重庆渝北支行确认）。"""
        self.assertEqual(_spans("并致电重庆渝北支行"), ["重庆渝北支行"])

    def test_generic_short_forms_are_ignored(self):
        """「本公司/贵公司/该公司/分公司」不是机构名（前三者前缀只有 1 字）。"""
        self.assertEqual(_spans("本公司、贵公司、该公司、分公司"), [])

    def test_generic_phrases_in_running_text_are_ignored(self):
        """连写的泛指写法不能被整段吞进机构名（2026-12-16 实测回归）。

        旧实现「前缀不够长就跨断点字再补」不区分断点字、不限次数，于是：
        「我们公司和贵公司都同意」被遮成「们公司和贵公司」、
        「这份合同的公司名称有误」被遮成「这份合同的公司」。
        """
        self.assertEqual(_spans("我们公司和贵公司都同意"), [])
        self.assertEqual(_spans("这份合同的公司名称有误"), [])
        self.assertEqual(_spans("本公司与贵公司"), [])

    def test_verb_phrase_prefix_is_trimmed(self):
        """前缀里的动词短语/单据名词要裁掉，只留真正的机构名。"""
        self.assertEqual(_spans("请把资料交到沙坪坝区人民医院门诊部"),
                         ["沙坪坝区人民医院"])

    def test_junk_inside_a_real_name_is_not_cut(self):
        """垃圾词出现在机构名**中间**时不能把名字切开（2026-12-16 回归）。

        第一版按「最后一个垃圾词之后」裁，会把真机构名从中间切断、前半段留成明文；
        现在只剥前缀开头。
        """
        self.assertEqual(_spans("重庆资料服务中心有限公司"),
                         ["重庆资料服务中心有限公司"])

    def test_stop_char_inside_a_name_truncates_prefix(self):
        """已知取舍：断点字会截断前缀（「户」来自 开户行/户名 这类标签）。

        「重庆客户服务中心有限公司」只遮后半段 —— 宁可少遮开头，也不能把标签字吞进
        机构名（另一头由 `test_label_prefix_is_not_swallowed` 锁住）。要改这个取舍，
        得同时改断点字表与标签用例，别单边放宽。
        """
        self.assertEqual(_spans("重庆客户服务中心有限公司"), ["服务中心有限公司"])

    def test_soft_cross_is_limited_to_one_char(self):
        """只有「为/行」这类既当标签字又真会出现在机构名里的字才允许跨一次。"""
        # 「招商银行股份有限公司」：前缀被断点字「行」切开，跨一次正好补回
        self.assertEqual(_spans("招商银行股份有限公司"), ["招商银行股份有限公司"])
        # 跨过一次之后遇到第二个断点字就停：不能靠「多跨几个字」凑够长度
        self.assertEqual(_spans("客户单位为重庆银行"), [])

    def test_company_needs_four_char_prefix(self):
        self.assertEqual(_spans("重庆分公司"), [])          # 前缀 2 字 < 4
        self.assertEqual(_spans("重庆渝北分公司"), ["重庆渝北分公司"])

    def test_limited_company_needs_only_two_chars(self):
        self.assertEqual(_spans("华为技术有限公司"), ["华为技术有限公司"])
        self.assertEqual(_spans("华有限公司"), [])          # 前缀 1 字 → 不收

    def test_institution_suffixes(self):
        self.assertEqual(_spans("清华大学"), ["清华大学"])
        self.assertEqual(_spans("重庆市渝北区人民医院"), ["重庆市渝北区人民医院"])
        self.assertEqual(_spans("大学"), [])                # 裸后缀

    def test_ascii_boundary_is_respected(self):
        """英文/数字/占位符相邻时不能把边界吃掉。"""
        self.assertEqual(_spans("maskit.company.com"), [])
        self.assertEqual(_spans("{{NAME_AB12CD}}有限公司"), [])

    def test_prefix_length_is_bounded(self):
        """20 字上限：超长中文串不会被整段吞掉。"""
        text = "重庆" + "很" * 40 + "科技有限公司"
        got = _spans(text)
        self.assertEqual(len(got), 1)
        self.assertLessEqual(len(got[0]), 20 + len("科技有限公司"))


class StructuralOrgMergeTests(unittest.TestCase):
    def test_merge_adds_span_when_model_found_nothing(self):
        text = "客户所在单位为重庆恒瑞建筑工程有限公司"
        merged = ner._merge_structural_orgs([], text)
        self.assertEqual([(e["type"], e["text"]) for e in merged],
                         [("ORG", "重庆恒瑞建筑工程有限公司")])

    def test_merge_fills_uncovered_remainder(self):
        """模型只认出机构名的一小段时，**剩下那段必须补上**（2026-12-16 漏遮修正）。

        旧实现「与模型实体有任何重叠就整条放弃」会让后半段以明文出网：
        模型给「重庆」→ 「恒瑞建筑工程有限公司」原样上行。
        """
        text = "客户单位为重庆恒瑞建筑工程有限公司"
        start = text.index("重庆")
        existing = [{"type": "ORG", "start": start, "end": start + 2,
                     "text": text[start:start + 2]}]
        merged = ner._merge_structural_orgs(existing, text)
        covered = set()
        for e in merged:
            covered.update(range(e["start"], e["end"]))
        self.assertEqual(covered, set(range(start, len(text))),
                         "规则区间必须被完整覆盖，不能留明文尾巴")
        stitched = ner._stitch_adjacent(merged, text)
        self.assertEqual([e["text"] for e in stitched], ["重庆恒瑞建筑工程有限公司"])

    def test_merge_does_not_duplicate_fully_covered_span(self):
        """模型已经完整覆盖该区间时不重复添加。"""
        text = "重庆恒瑞建筑工程有限公司"
        existing = [{"type": "ORG", "start": 0, "end": len(text), "text": text}]
        merged = ner._merge_structural_orgs(existing, text)
        self.assertEqual(len(merged), 1)

    def test_merge_never_overlaps_existing_entities(self):
        """补出来的片段不能与已有实体重叠（下游不再做去重）。"""
        text = "重庆恒瑞建筑工程有限公司"
        # 模型把中间一段认成了别的类型
        existing = [{"type": "ADDR", "start": 2, "end": 6, "text": text[2:6]}]
        merged = ner._merge_structural_orgs(existing, text)
        for prev, nxt in zip(merged, merged[1:]):
            self.assertLessEqual(prev["end"], nxt["start"], merged)
        kept = [e for e in merged if e["type"] == "ADDR"]
        self.assertEqual([(e["start"], e["end"], e["text"]) for e in kept],
                         [(2, 6, text[2:6])], "已有实体的类型与区间不能被改写")
        covered = set()
        for e in merged:
            covered.update(range(e["start"], e["end"]))
        self.assertEqual(covered, set(range(len(text))))

    def test_merge_keeps_output_sorted_and_disjoint(self):
        text = "甲公司,重庆恒瑞建筑工程有限公司,清华大学"
        merged = ner._merge_structural_orgs([], text)
        starts = [e["start"] for e in merged]
        self.assertEqual(starts, sorted(starts))
        for prev, nxt in zip(merged, merged[1:]):
            self.assertLessEqual(prev["end"], nxt["start"])

    def test_merge_then_stitch_joins_adjacent_orgs(self):
        """模型给「中国工商银行」、规则补「重庆渝北支行」→ 缝成一条。"""
        text = "中国工商银行重庆渝北支行"
        existing = [{"type": "ORG", "start": 0, "end": 6, "text": "中国工商银行"}]
        merged = ner._merge_structural_orgs(existing, text)
        stitched = ner._stitch_adjacent(merged, text)
        self.assertEqual([e["text"] for e in stitched], ["中国工商银行重庆渝北支行"])

    def test_empty_model_fallback_stitches_adjacent_structural_orgs(self):
        """模型全 O 返回空时，结构性兜底召回的相邻机构段必须同样缝合成一条。"""
        text = "北方科技集团华东地区分公司"
        raw_merged = ner._merge_structural_orgs([], text)
        self.assertEqual(len(raw_merged), 2, "基线：未缝合前应拆为两段相邻 ORG：%r" % raw_merged)
        ner.begin_budget(30.0)
        try:
            with mock.patch.object(ner, "_CACHE", {}), \
                 mock.patch.object(ner, "_init_ner", return_value=True), \
                 mock.patch.object(ner, "_decode_chunks", return_value=([], True)):
                ents = ner._extract_entities_raw(text)
        finally:
            ner.end_budget()
        self.assertEqual([(e["type"], e["text"]) for e in ents], [("ORG", text)])


if __name__ == "__main__":
    unittest.main()
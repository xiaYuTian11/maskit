# -*- coding: utf-8 -*-
"""U5 上下文加权：表单字段标签 + 自定义标签词 + 机构缝合白名单（2026-12-15）。

三条被测行为：
1. `zh_names.has_strong_context` 认得**字段标签**（含长标签、冒号、空格、系词）；
2. `ner_context_words` 用户词表在 `zh_names` / `panel` / `transparent` 三处同口径；
3. `ner_engine._stitch_gap_ok` 只对白名单连接件放宽 ORG 间隔，不缝合两家公司。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))

import ner_engine  # noqa: E402
import panel  # noqa: E402
import transparent  # noqa: E402
import zh_names  # noqa: E402


class FieldLabelContextTests(unittest.TestCase):
    def tearDown(self):
        zh_names.set_extra_context_words([])

    def test_long_label_with_colon_and_spaces(self):
        # 7 字标签 + 冒号 + 3 个空格 = 11 字，8 字窗口必失配，12 字窗口要命中
        text = "委托代理人：   张伟签字"
        start = text.index("张伟")
        self.assertTrue(zh_names.has_strong_context(text, start, start + 2))

    def test_label_with_copula(self):
        for text, name in (("开户名为李娜", "李娜"),
                           ("承租人是周杰", "周杰"),
                           ("户名系陈晓梅", "陈晓梅")):
            start = text.index(name)
            self.assertTrue(zh_names.has_strong_context(text, start, start + len(name)), text)

    def test_label_beyond_window_is_not_evidence(self):
        # 标签在 13 字以外：不能算强证据（否则等于把整段都当上下文）
        text = "法定代表人后面的这一段说明文字张伟"
        start = text.index("张伟")
        self.assertFalse(zh_names.has_strong_context(text, start, start + 2))

    def test_technical_text_is_not_boosted(self):
        for text, s, e in [
            ("这个函数返回 JSON 结构", 2, 4),
            ("因为甲方要求整改", 2, 4),
            ("提交人字段为空", 0, 3),
        ]:
            self.assertFalse(zh_names.has_strong_context(text, s, e), text)

    def test_custom_word_acts_as_label(self):
        # 用一个内置表里没有的写法，才能证明"用户词表"这条路径真的生效
        text = "报案人：周杰签字"
        start = text.index("周杰")
        self.assertFalse(zh_names.has_strong_context(text, start, start + 2))
        zh_names.set_extra_context_words(["报案人"])
        self.assertTrue(zh_names.has_strong_context(text, start, start + 2))
        # 清空后立刻回退（配置热重载语义）
        zh_names.set_extra_context_words([])
        self.assertFalse(zh_names.has_strong_context(text, start, start + 2))

    def test_custom_words_reject_invalid(self):
        n = zh_names.set_extra_context_words(["承租人", "x" * 20, "被 保人", "", None, "客户Name"])
        self.assertEqual(n, 2)                       # 承租人 + 客户Name
        self.assertEqual(zh_names.extra_context_words(), ("承租人", "客户Name"))


class ContextWordsConfigParityTests(unittest.TestCase):
    """面板、引擎、词表三方阈值必须一致，否则「设置页填了不生效」。"""

    def test_same_result_across_layers(self):
        raw = ["承租人", "被 保人", "x" * 20, "客户Name", "承租人"]
        expect = ["承租人", "客户Name"]
        self.assertEqual(zh_names.set_extra_context_words(raw), len(expect))
        self.assertEqual(list(zh_names.extra_context_words()), expect)
        self.assertEqual(panel._normalize_ner_context_words(raw), expect)
        self.assertEqual(transparent._norm_ner_context_words(raw), expect)

    def test_string_input_is_split(self):
        self.assertEqual(transparent._norm_ner_context_words("承租人，被保人"),
                         ["承租人", "被保人"])
        self.assertEqual(panel._normalize_ner_context_words("承租人, 被保人"),
                         ["承租人", "被保人"])

    def test_bad_types_fall_back_to_empty(self):
        for bad in (None, 42, {"a": 1}, object()):
            self.assertEqual(panel._normalize_ner_context_words(bad), [])
            self.assertEqual(transparent._norm_ner_context_words(bad), [])

    def test_default_config_has_the_key(self):
        cfg = panel.normalize_config({})
        self.assertIn("ner_context_words", cfg)
        self.assertEqual(cfg["ner_context_words"], [])

    def test_normalize_config_keeps_valid_words(self):
        cfg = panel.normalize_config({"ner_context_words": ["承租人", "x" * 30]})
        self.assertEqual(cfg["ner_context_words"], ["承租人"])


class OrgStitchBridgeTests(unittest.TestCase):
    def test_whitelisted_bridge_merges(self):
        self.assertTrue(ner_engine._stitch_gap_ok("ORG", "股份有限公司"))
        self.assertTrue(ner_engine._stitch_gap_ok("ORG", "分行"))

    def test_partial_connector_still_bridges(self):
        """模型切口落在连接件**中间**时也要缝（2026-12-16）。

        实测 `中国工商银行` + `重庆市分行` 中间隔的是 `股份有限`（4 字），
        而不是完整的 `股份有限公司` —— 只认完整串等于漏掉真实切碎。
        """
        for gap in ("股份有限", "有限公", "限公司", "有限责", "限责任", "责任公"):
            self.assertTrue(ner_engine._stitch_gap_ok("ORG", gap), gap)

    def test_partial_connector_never_bridges_separators(self):
        """放宽到子串也不能把真·分隔词/地名片段缝进去。"""
        for gap in ("与", "和", "的", "重庆市", "渝北区", "建筑工程"):
            self.assertFalse(ner_engine._stitch_gap_ok("ORG", gap), gap)

    def test_two_companies_still_split(self):
        self.assertFalse(ner_engine._stitch_gap_ok("ORG", "与"))

    def test_gap_limit_unchanged_for_others(self):
        self.assertTrue(ner_engine._stitch_gap_ok("ORG", ""))
        self.assertTrue(ner_engine._stitch_gap_ok("ORG", "旗下"))
        self.assertFalse(ner_engine._stitch_gap_ok("ORG", "重庆市"))

    def test_stitch_merges_split_org(self):
        head = "中国工商银行"
        tail = "重庆市分行"
        text = head + "股份有限公司" + tail + "完成年检。"
        ents = [
            {"type": "ORG", "start": 0, "end": len(head), "text": head},
            {"type": "ORG", "start": len(head) + 6,
             "end": len(head) + 6 + len(tail), "text": tail},
        ]
        out = ner_engine._stitch_adjacent(ents, text)
        self.assertEqual(len(out), 1, out)
        self.assertEqual(out[0]["text"], head + "股份有限公司" + tail)

    def test_stitch_keeps_two_orgs_apart(self):
        text = "华为技术有限公司与中兴通讯股份有限公司签署协议。"
        i = text.index("中兴")
        ents = [
            {"type": "ORG", "start": 0, "end": 8, "text": text[0:8]},
            {"type": "ORG", "start": i, "end": i + 12, "text": text[i:i + 12]},
        ]
        out = ner_engine._stitch_adjacent(ents, text)
        self.assertEqual(len(out), 2, out)


if __name__ == "__main__":
    unittest.main()
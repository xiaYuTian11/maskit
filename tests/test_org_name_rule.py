"""ORG_NAME 规则的误报护栏（2026-12-21 真机收紧）。

## 背景（真机事件库 `Roaming/Maskit/shield-events.sqlite3`）

2026-12-21 一次 agy/Gemini 请求里 ORG_NAME 规则打了 25 个码，其中 19 个是
「XX银行」句子碎片：获取银行 / 如果银行 / 确认银行 / 对比银行 /
前置机连不上银行 / 服务端无法与银行 / 所以看门狗当作临时保险 ……
真正像机构名的只有 2 条（中国工商银行、四川省遂宁经济开发区支行）。

上下文里遍地 `{{ORGNAME_xxxxxx}}` 还诱发了模型照猫画虎：回复里自造
`{{ORGNAME_ykhxjk}}` / `{{ORGNAME_mhtpjj}}` 来指代“银行”。

## 本文件锁的契约

1. 句子碎片（含 `**`/引号/`↔` 等符号的形态、虚词/动词前缀）不再命中 ORG_NAME；
2. 真机构名（银行/大学/有限公司/集团/医院/英文 Corporation）照常命中；
3. 英文规则不跨行（`WinDDK\\r\\nCompany`）且挡掉文档列头（`Name ... Company`）；
4. 误报护栏在脱敏路径生效，不引入「第二套口径」。
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import transparent as tr  # noqa: E402
import ner_engine  # noqa: E402


class OrgNameRulePrecisionTests(unittest.TestCase):
    """只开 ORG_NAME 规则、关掉 NER，单测这条规则的命中面。"""

    _KEYS = ("CUSTOM_WORDS", "BUILTIN_RULES", "SENSITIVE_DISABLED",
             "SENSITIVE_WORD_DISABLED", "SENSITIVE_WORD_WHOLE",
             "UPSTREAMS", "TARGET_DOMAINS", "API_PATHS",
             "CAPTURE_MODE", "FAIL_CLOSED", "_DATA_ROOT")

    def setUp(self):
        self._saved = {k: getattr(tr, k) for k in self._KEYS}
        self._mtime = tr._cfg_mtime[0]
        self._dir = tempfile.mkdtemp(prefix="maskit-orgname-")
        cfg = {"sensitive": {}, "builtin_rules": {}, "ner_enabled": False,
               "target_domains": ["api.example.com"],
               "api_paths": ["/v1/messages"]}
        with open(os.path.join(self._dir, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False)
        tr._DATA_ROOT = Path(self._dir)
        tr._cfg_mtime[0] = None
        tr._maybe_reload(force=True)
        tr.BUILTIN_RULES = {k: False for k in tr.DEFAULT_BUILTIN_RULES}
        tr.BUILTIN_RULES["ORG_NAME"] = True
        tr._CUSTOM_WORD_RX_CACHE.clear()
        tr._known_reset_for_tests()

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(tr, k, v)
        tr._cfg_mtime[0] = self._mtime
        shutil.rmtree(self._dir, ignore_errors=True)
        tr._known_reset_for_tests()

    def _mask(self, text, sid="orgname-rule"):
        tr._new_session(sid)
        with mock.patch.object(ner_engine, "is_ner_available", lambda: False):
            return tr.mask(text, sid)

    # ---- 真机误报（2026-12-21，19/25 条 ORG_NAME 命中） ----

    def test_sentence_fragments_no_longer_masked(self):
        """「XX银行」句子碎片不得再被当机构名遮掉（真机 19 条误报原样回归）。"""
        fragments = [
            "获取银行", "单个银行", "前置机连不上银行", "如果银行",
            "通常意味着**请求未能成功送达银行", "服务端无法与银行", "后台“银行",
            "确认银行", "则说明是前置机与工行银行", "对比银行", "和日志联系银行",
            "符合**银企互联客户端↔银行", "本地机器比银行",
            "请求要么在**银企客户端连银行", "所以看门狗当作临时保险",
            "由中国计算机学会",
        ]
        for frag in fragments:
            with self.subTest(frag=frag):
                out = self._mask("，" + frag + "。")
                self.assertNotIn("{{ORGNAME_", out,
                                 "句子碎片仍被当成机构名脱敏：%r -> %r" % (frag, out))

    def test_real_sentence_about_bank_has_no_orgname_mask(self):
        text = ("你看看日志相关的，获取银行流水，如果银行不放款就对比银行确认银行，"
                "服务端无法与银行通信时前置机连不上银行。")
        self.assertNotIn("{{ORGNAME_", self._mask(text))

    # ---- 真机构名必须保留 ----

    def test_real_org_names_still_masked(self):
        """护栏只挡碎片，真机构名（含 2~3 字前缀的短名）照常命中。"""
        cases = [
            "甲方：北京字节跳动科技有限公司",
            "，中国工商银行股份有限公司",
            "，重庆银行",
            "，重庆农商银行",
            "，招商银行",
            "，重庆工商大学",
            "，重庆文华旅游集团",
            "，市城投集团",
            "，市综合经济研究所",
            "，华为技术有限公司",
            "，301医院",
            "，中国邮政集团有限公司北京市分公司",
            "，中国人民解放军总医院",
            "Acme Corporation",
            "Huawei Technologies Co.",
            "Microsoft Corporation",
        ]
        for text in cases:
            with self.subTest(text=text):
                out = self._mask(text)
                self.assertIn("{{ORGNAME_", out, "真机构名被误拒：%r -> %r" % (text, out))

    # ---- 英文规则的跨行 / 列头误报 ----

    def test_english_org_rule_no_cross_line_or_header_match(self):
        for text in ("WinDDK\r\nCompany", "WinDDK\nCompany",
                     "Name                       Company"):
            with self.subTest(text=text):
                out = self._mask(text)
                self.assertEqual(out, text, "英文列头/跨行串被当成机构名：%r" % out)

    # ---- 校验器本身 ----

    def test_validator_unit_cases(self):
        self.assertFalse(tr._org_name_rule_ok("获取银行"))
        self.assertFalse(tr._org_name_rule_ok("如果银行"))
        self.assertFalse(tr._org_name_rule_ok("前置机连不上银行"))
        self.assertFalse(tr._org_name_rule_ok("WinDDK\r\nCompany"))
        self.assertFalse(tr._org_name_rule_ok("Name Company"))
        self.assertTrue(tr._org_name_rule_ok("中国工商银行"))
        self.assertTrue(tr._org_name_rule_ok("重庆银行"))
        self.assertTrue(tr._org_name_rule_ok("重庆工商大学"))
        self.assertTrue(tr._org_name_rule_ok("Acme Corporation"))
        self.assertTrue(tr._org_name_rule_ok("华为技术有限公司"))

    def test_validator_wired_into_normalized_scan(self):
        """归一化扫描的第二套循环必须也调同一个校验器（否则出现第二套口径）。"""
        src = (ROOT / "engine" / "transparent.py").read_text(encoding="utf-8")
        # 主扫描 + 归一化扫描 + 响应复检：三处 ORG_NAME 校验都要在
        self.assertGreaterEqual(src.count("_org_name_rule_ok(orig)"), 2,
                                "脱敏/复检路径漏挂 _org_name_rule_ok")
        self.assertIn('_lbl == "ORG_NAME"', src,
                      "归一化扫描漏挂 ORG_NAME 校验（第二套口径）")
        self.assertIn('"ORG_NAME": _org_name_rule_ok', src,
                      "出口复检 validators 表漏挂 ORG_NAME")


if __name__ == "__main__":
    unittest.main()
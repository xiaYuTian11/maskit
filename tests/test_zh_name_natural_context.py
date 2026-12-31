# -*- coding: utf-8 -*-
"""短汉名自然语境补充证据与跨词碎片护栏回归测试（2026-12-31）。

目标（用户指令：「测试看看怎么优化，但是不要影响到其他的正常的逻辑和识别了」）：
1. 救回常见自然句里首次出现、无「姓名：/联系人」标签的人名：
   - `请把张三和李四的资料交给王五`（把字紧贴 + 已确认伙伴连词互证 + 原强动词交给）；
   - `~给` 给予动词句（发给/送给/寄给/留给/带给，含「发送给」子串）；
   - 前置职务补漏与 16 字角色窗（会计刘敏 / 审核人周杰，复核人吴磊）；
   - 紧贴使令动词（让/请/由/叫 X …）与后置双字「反馈/表示」。
2. 绝不误伤既有正常逻辑与普通词：
   - 历史误报红线句（`时直` / `简洁` / `常暂存` / `签名` / `高抬贵` / 后置单字「说」）原样保留；
   - `和同事商量一下…` 中的跨词碎片 `商量一` 被护栏拦掉（既有普通词误报也顺手消除）；
   - 未确认伙伴之间不允许「连词互证搭车」（`把任务和进度同步` 的 `进度` 绝不放行）；
   - `CUSTOM_WORDS`、非 NAME 标签、英文人名、已确认词全部不受新规则影响；
   - 所有测试走 `mock` 指定模型提议，不依赖本地 ONNX 模型文件（CI 可直接运行）；
   - 本文件严禁出现完整占位符字面量（`test_source_pii_literals.py` 红线）。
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

import ner_engine  # noqa: E402
import zh_names  # noqa: E402

tr = __import__("transparent")


def _ner_span(text, word):
    s = text.index(word)
    return {"start": s, "end": s + len(word), "type": "NAME", "text": word}


class ZhNameNaturalContextFunctionTests(unittest.TestCase):
    """纯函数层断言：不依赖 tr.mask 全局状态。"""

    def test_name_given_clean(self):
        self.assertTrue(zh_names.name_given_clean("张三"))
        self.assertTrue(zh_names.name_given_clean("张伟明"))
        self.assertFalse(zh_names.name_given_clean("张的"))
        self.assertFalse(zh_names.name_given_clean("欧阳"))   # 复姓后名部分为空
        self.assertFalse(zh_names.name_given_clean(""))

    def test_is_name_cut_fragment(self):
        self.assertTrue(zh_names.is_name_cut_fragment("商量一"))     # 来自「商量一下」
        self.assertTrue(zh_names.is_name_cut_fragment("研究一"))     # 来自「研究一下」
        self.assertFalse(zh_names.is_name_cut_fragment("商量"))      # 两字不动
        self.assertFalse(zh_names.is_name_cut_fragment("张经理"))    # 自带称谓豁免
        self.assertFalse(zh_names.is_name_cut_fragment("张伟"))      # 正常两字名

    def test_extended_context_evidence_and_guards(self):
        # 1. ~给 给予动词（含「发送给」）
        t = "麻烦把这份材料发给陈静签收"
        self.assertTrue(zh_names.has_extended_person_context(t, t.index("陈静"), t.index("陈静") + 2))
        t2 = "昨天已经把文件发送给何丽华了"
        s2, e2 = t2.index("何丽华"), t2.index("何丽华") + 3
        self.assertTrue(zh_names.has_extended_person_context(t2, s2, e2))

        # 2. 前置职务补漏 + 16 字角色窗
        t3 = "会计刘敏核对上月流水"
        self.assertTrue(zh_names.has_extended_person_context(t3, t3.index("刘敏"), t3.index("刘敏") + 2))
        t4 = "审核人周杰，复核人吴磊"
        self.assertTrue(zh_names.has_extended_person_context(t4, t4.index("吴磊"), t4.index("吴磊") + 2))

        # 3. 紧贴单字使令动词（仅跳空白引号；普通非紧贴句中位置不放行）
        t5 = "请把表结构发给项目经理看一下，让李娜确认一下排期"
        self.assertTrue(zh_names.has_extended_person_context(t5, t5.index("李娜"), t5.index("李娜") + 2))
        t6 = "那份材料说是李娜写的"
        self.assertFalse(zh_names.has_extended_person_context(t6, t6.index("李娜"), t6.index("李娜") + 2))

        # 4. 连词互证必须是「严格已确认伙伴」：回调拒绝时绝不搭车，回调确认时放行
        t7 = "张三和李四的资料"
        pos = t7.index("李四")
        self.assertFalse(zh_names.has_extended_person_context(
            t7, pos, pos + 2, partner_ok=lambda w: False))
        self.assertTrue(zh_names.has_extended_person_context(
            t7, pos, pos + 2, partner_ok=lambda w: w == "张三"))
        self.assertFalse(zh_names.has_extended_person_context(
            t7, pos, pos + 2, partner_ok=None))

        # 5. 反例词与跨界双字词护栏
        self.assertIn("项目", ("项目",))
        tp = "把项目发给客户那边看一下"   # 非人反例词，即使在紧贴/给予动词后也拦截
        self.assertFalse(zh_names.has_extended_person_context(tp, tp.index("项目"), tp.index("项目") + 2))
        tc = "把张三经理叫来确认一下"     # 碎片「张三经」后紧跟「理」，跨界双字词「经理」拦截
        self.assertFalse(zh_names.has_extended_person_context(tc, tc.index("张三经"), tc.index("张三经") + 3))
        tc2 = "请张三一下"              # 真名 span 是「张三」（后字「一」组成「三一」，不在跨界表）——只验放行不被误拦
        self.assertTrue(zh_names.has_extended_person_context(tc2, tc2.index("张三"), tc2.index("张三") + 2))


class ZhNameNaturalContextIntegrationTests(unittest.TestCase):
    """完整 tr.mask / tr.restore 链路集成测试（mock NER 提议，无需模型文件）。"""

    _KEYS = ("CUSTOM_WORDS", "BUILTIN_RULES", "NER_ENABLED", "FAIL_CLOSED",
             "UPSTREAMS", "TARGET_DOMAINS", "API_PATHS", "CAPTURE_MODE", "_DATA_ROOT")

    def setUp(self):
        self._saved = {k: getattr(tr, k) for k in self._KEYS}
        self._mtime = tr._cfg_mtime[0]
        self._dir = tempfile.mkdtemp(prefix="maskit-zhname-ctx-")
        cfg = {"sensitive": {}, "builtin_rules": {}, "ner_enabled": True,
               "target_domains": ["api.example.com"], "api_paths": ["/v1/messages"]}
        with open(os.path.join(self._dir, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, ensure_ascii=False)
        tr._DATA_ROOT = Path(self._dir)
        tr._cfg_mtime[0] = None
        tr._maybe_reload(force=True)
        tr.BUILTIN_RULES = {k: False for k in tr.DEFAULT_BUILTIN_RULES}
        tr.CUSTOM_WORDS = {}
        tr._CUSTOM_WORD_RX_CACHE.clear()
        tr._known_reset_for_tests()
        if hasattr(tr, "_leaf_cache_clear"):
            tr._leaf_cache_clear()

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(tr, k, v)
        tr._cfg_mtime[0] = self._mtime
        tr._CUSTOM_WORD_RX_CACHE.clear()
        tr._known_reset_for_tests()
        if hasattr(tr, "_leaf_cache_clear"):
            tr._leaf_cache_clear()
        shutil.rmtree(self._dir, ignore_errors=True)

    def _mask_with_ner(self, text, words, tag=""):
        """模拟 NER 模型只提出 words 中的词，跑完整管线并校验 100% 还原。"""
        ents = [_ner_span(text, w) for w in words if w in text]
        sid = f"s_ctx_{abs(hash((text, tuple(words), tag))) % 10_000_000}"
        tr._new_session(sid)
        with mock.patch.object(ner_engine, "is_ner_available", lambda: True), \
                mock.patch.object(ner_engine, "extract_entities", lambda t: list(ents)):
            out = tr.mask(text, sid)
        self.assertEqual(tr.restore(out, sid), text, "脱敏后必须能 100% 还原原文")
        return out

    def test_user_example_all_three_names_masked(self):
        text = "请把张三和李四的资料交给王五。"
        out = self._mask_with_ner(text, ["张三", "李四", "王五"])
        for name in ("张三", "李四", "王五"):
            self.assertNotIn(name, out, f"{name} 应当被脱敏")

    def test_give_verbs_and_titles_and_roles_masked(self):
        cases = [
            ("把报告发给陈静看一下", "陈静"),
            ("把样品送给赵磊带去测试", "赵磊"),
            ("麻烦把发票寄给孙晓梅", "孙晓梅"),
            ("把备用钥匙留给周敏", "周敏"),
            ("昨天已经把合同寄给刘志强了", "刘志强"),
            ("会计刘敏核对上月流水", "刘敏"),
            ("审核人周杰，复核人吴磊", "吴磊"),
            ("让李娜确认一下这个方案再上线", "李娜"),
            ("李娜反馈页面打不开的问题", "李娜"),
        ]
        for text, name in cases:
            with self.subTest(text=text):
                out = self._mask_with_ner(text, [name])
                self.assertNotIn(name, out, f"应救回人名：{name} in {text}")

    def test_normal_text_and_false_positive_redlines_preserved(self):
        """即使模型误把普通词片段标成 NAME，新规则与护栏也绝不让它们变成误遮。"""
        cases = [
            ("和同事商量一下怎么分工", "商量一"),
            ("最终回复简洁说明：改了什么、如何验证", "简洁"),
            ("其前提有误时直说并讲清影响", "时直"),
            ("改签名时怎么同步注释", "签名"),
            ("请高抬贵手，这次就算了", "高抬贵"),
            ("项目说今天要提测", "项目"),
            ("把字段加到返回结果里", "字段"),
            ("把参数传给后端接口处理", "参数"),
            ("把方案同步给大家看一下", "方案"),
            ("把任务和进度同步到群里", "进度"),
        ]
        for text, non_name in cases:
            with self.subTest(text=text):
                out = self._mask_with_ner(text, [non_name])
                self.assertIn(non_name, out, f"普通词不应被误遮：{non_name} in {text}")
                self.assertEqual(out, text, f"无有效打码时输出应与原文完全一致：{text}")

    def test_unconfirmed_neighbor_does_not_unlock_lian_ci(self):
        # 模型提出「陈远」与「林晓」，但「陈远」左侧无动词/角色证据未被遮（未确认），
        # 此时右侧的「林晓」不能靠连词互证搭车脱敏——避免把普通并列词成对误遮。
        text = "陈远和林晓一起讨论了需求"
        out = self._mask_with_ner(text, ["陈远", "林晓"])
        self.assertIn("陈远", out)
        self.assertIn("林晓", out)
        self.assertEqual(out, text)

    def test_cross_request_confirmation_unlocks_neighbor(self):
        # 先在强上下文里确认「林晓」，再让「林晓」出现在连词左侧作已确认伙伴，验证飞轮打通。
        t1 = "联系人：林晓"
        ents1 = [_ner_span(t1, "林晓")]
        with mock.patch.object(ner_engine, "is_ner_available", lambda: True), \
                mock.patch.object(ner_engine, "extract_entities", lambda t: list(ents1)):
            tr._new_session("s_first_ctx")
            out1 = tr.mask(t1, "s_first_ctx")
        self.assertNotIn("林晓", out1)
        self.assertTrue(tr._short_name_confirmed("林晓"))

        # 此时「把张伟和林晓一起叫过来」中张伟因紧贴「把」打码，林晓因紧贴右侧? 林晓左邻是和、左伙伴是已确认的张伟
        t2 = "把张伟和林晓一起叫过来"
        out2 = self._mask_with_ner(t2, ["张伟", "林晓"])
        self.assertNotIn("张伟", out2)
        self.assertNotIn("林晓", out2)

    def test_custom_words_and_non_name_labels_and_confirmed_exempt(self):
        # CUSTOM_WORDS 里的词永不因碎片护栏被跳过
        tr.CUSTOM_WORDS["商量一"] = "TERM"
        tr._CUSTOM_WORD_RX_CACHE.clear()
        self.assertFalse(tr._name_without_support("和同事商量一下分工", 3, 6, "商量一", "NAME"))
        self.assertFalse(tr._name_without_support("把商量一交给客户", 0, 3, "商量一", "NAME"))

        # 非 NAME 标签完全不受人名降噪影响
        self.assertFalse(tr._name_without_support("请把张三和李四的资料", 3, 5, "张三", "ADDR"))

        # 已确认的词豁免碎片护栏
        fake_frag = "商量一"
        try:
            tr._confirm_short_name(fake_frag)
            self.assertFalse(tr._name_without_support("和同事商量一下分工", 3, 6, fake_frag, "NAME"))
        finally:
            tr._CONFIRMED.pop(fake_frag, None)

    def test_leaf_cache_does_not_leak_unconfirmed_decision_across_sessions(self):
        """同一文本先以「未确认无强证据」跑、再确认后换新会话跑，缓存不得返回旧漏遮结果。"""
        # 文本1：张三未被确认时因紧贴「把」打码；换一句测试缓存隔离：用不紧贴动词的连词句
        text = "陈远和林晓一起讨论了需求"
        _ = self._mask_with_ner(text, ["陈远", "林晓"])   # 此叶子发生了 short_name_skips => dependent=True
        # 确认陈远后【换一个真正的新会话 sid】跑同文本：dependent=True 的缓存只限原 sid 复用，
        # 新会话必须重跑过滤并识别出陈远已被确认，从而通过互证放行林晓。
        tr._confirm_short_name("陈远")
        out_new = self._mask_with_ner(text, ["陈远", "林晓"], tag="after_confirm_fresh_sid")
        self.assertNotIn("林晓", out_new)


if __name__ == "__main__":
    unittest.main()

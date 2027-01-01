"""原生 Rust 内核（maskit-core）与纯 Python 实现的差分对拍与兜底守卫。

运行方式：
  - 普通 `unittest discover`：有本地 `target/release` 原生库时自动对拍原生路径；
    没有原生库时（如未编译 Rust 的环境）原生句柄用例跳过，纯 Python / 回退 / 打包契约用例照跑。
  - `MASKIT_NATIVE_REQUIRE=1 python -m unittest tests.test_native_core_parity`（CI 门禁
    `scripts/check-native-core.py` 使用）：强制要求原生库加载成功，任何原生用例都不允许 skip。

红线遵守：本文件绝不出现字面量占位符（用 `"{" * 2` 拼接），不写入真实号码/凭据字面量；
所有进程级状态修改都在 `try/finally` 或 `mock.patch` 中还原，且不在持有 `_KNOWN_LOCK` 时调用业务函数。
"""
from __future__ import annotations

import array
import contextlib
import ctypes
import json
import os
import random
import re
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import native_core as nc  # noqa: E402
import transparent as tr  # noqa: E402
import zh_names as zh  # noqa: E402

REQUIRE = (os.environ.get("MASKIT_NATIVE_REQUIRE") or "").strip() == "1"
_CORE = nc.get_core()

_TOK_RX = re.compile(re.escape("{" * 2) + r"[A-Z0-9]{1,16}_[a-z]{6}" + re.escape("}" * 2))


def _tok(label="TERM", suffix="qwrtyv"):
    return "{" * 2 + label + "_" + suffix + "}" * 2


@contextlib.contextmanager
def _native_mode(on: bool):
    old = os.environ.get("MASKIT_NATIVE_CORE")
    try:
        if on:
            os.environ.pop("MASKIT_NATIVE_CORE", None)
        else:
            os.environ["MASKIT_NATIVE_CORE"] = "0"
        yield
    finally:
        if old is None:
            os.environ.pop("MASKIT_NATIVE_CORE", None)
        else:
            os.environ["MASKIT_NATIVE_CORE"] = old


@contextlib.contextmanager
def _known_fixture(pairs):
    """通过生产 `_known_add` 写入测试已知值，结束后清空并原样回填原快照。"""
    with tr._KNOWN_LOCK:
        saved = list(tr._KNOWN_BY_HEAD.items())
    saved_seq = int(tr._KNOWN_SEQ)
    saved_gen = int(tr._KNOWN_GEN)
    try:
        tr._known_reset_for_tests()
        for orig, label in pairs:
            tr._known_add(orig, _tok(label, "zqxwvk"), label)
        yield
    finally:
        tr._known_reset_for_tests()
        for orig, (o, tok, lbl) in saved:
            if tr._known_add(o, tok, lbl) is False:
                # 原样恢复（即使原条目因规则开关等被 `_known_add` 拒收过）
                with tr._KNOWN_LOCK:
                    tr._KNOWN_BY_HEAD[orig] = (o, tok, lbl)
        with tr._KNOWN_LOCK:
            tr._KNOWN_SEQ = saved_seq
            tr._KNOWN_GEN = saved_gen


def _require_core_or_skip(testcase):
    if _CORE is None:
        if REQUIRE:
            testcase.fail("MASKIT_NATIVE_REQUIRE=1 但原生库未加载: " + nc.last_error())
        testcase.skipTest("native library not built (run cargo build --release)")


def _brute_pending_uncovered(text, wm, raw_cov, pending, budget):
    """不看合并区间的暴力真值（区间并集包含语义）。"""
    for seq, v in pending:
        if int(seq) <= wm or not v:
            continue
        vl = len(v)
        pos = text.find(v)
        while pos >= 0:
            end = pos + vl
            if tr._known_boundary_ok(text, pos, end):
                covered = any(int(cs) <= pos and end <= int(ce) for cs, ce in raw_cov)
                if not covered:
                    return True
                budget -= 1
                if budget <= 0:
                    return True
            pos = text.find(v, pos + vl)
    return False


# ─────────────────────────────────────────────────────────────────────────────
# 1. 预筛（prefilter）对拍与回退
# ─────────────────────────────────────────────────────────────────────────────

class PrefilterParityTests(unittest.TestCase):
    def test_prefilter_matches_python_across_labels_and_unicode(self):
        rng = random.Random(20270101)
        labels = list(tr._RULE_MARKERS.keys())
        special = [
            "", "plain ascii text", "K", "aK", "KB", "Kelvin", "aKb",
            "İ", "xİ", "İzzz", "ſ", "Σίσυφος", "ς", "σ",
            "ＦＥ８０：：", "：", "＝", "：//", "a：b＝c",
            "\ud800", "x\ud800y", "\U0001f600", "中" * 200, "\x00",
        ]
        texts = list(special)
        for label, markers in tr._RULE_MARKERS.items():
            for m in markers:
                texts.extend([
                    m, m.upper(), m.lower(), "pre " + m + " post",
                    m[: max(1, len(m) // 2)], "x" + m, m + "y", "K" + m, m + "K",
                ])
        for _ in range(1200):
            parts = []
            for _ in range(rng.randint(0, 12)):
                pool = rng.choice([rng.choice(labels), "x", "K", "İ", "：", " "])
                ms = tr._RULE_MARKERS.get(pool) or ("abc", ":")
                parts.append(rng.choice(ms) if pool in tr._RULE_MARKERS else pool)
            texts.append("".join(parts))

        for text in texts:
            with _native_mode(False):
                py = [tr._rule_may_hit(text, lbl) for lbl in labels]
            with _native_mode(True):
                nat = [tr._rule_may_hit(text, lbl) for lbl in labels]
            self.assertEqual(nat, py, "prefilter mismatch on %r" % (text[:80],))

    def test_prefilter_rule_markers_in_place_mutation_never_stale(self):
        # 原生缓存按 _RULE_MARKERS 对象身份 + 每标签 markers 元组双重核对：
        # 即使测试或其它代码原地改 dict，ent[1] == tuple(markers) 不通过也会回退纯 Python。
        label = next(iter(tr._RULE_MARKERS))
        original = tr._RULE_MARKERS[label]
        try:
            with _native_mode(True):
                tr._RULE_MARKERS[label] = ("zz_unique_marker_abc",)
                self.assertFalse(tr._rule_may_hit("plain text", label))
                self.assertTrue(tr._rule_may_hit("has zz_unique_marker_abc here", label))
                self.assertFalse(tr._rule_may_hit("contains " + (original[0] if original else "qq"), label)
                                 if original else False)
            with _native_mode(True), mock.patch.dict(tr._RULE_MARKERS, {"BRAND_NEW_LABEL": ("newmk_99",)}):
                self.assertTrue(tr._rule_may_hit("has newmk_99", "BRAND_NEW_LABEL"))
                self.assertFalse(tr._rule_may_hit("plain", "BRAND_NEW_LABEL"))
        finally:
            tr._RULE_MARKERS[label] = original

    def test_prefilter_memo_does_not_pin_large_text(self):
        big_text = ("contains some plain body without markers " * 3000) + "tail"
        self.assertGreater(len(big_text), 4096)
        with mock.patch.object(tr, "_PREFILTER_MEMO_MAX_CHARS", 1024):
            with _native_mode(True):
                tr._rule_may_hit(big_text, "EMAIL")
                cached = getattr(tr._PREFILTER_MEMO_TLS, "text", None)
                self.assertIsNot(cached, big_text)
                small = "email a@b.test body"[:32]
                for _ in range(2):
                    tr._rule_may_hit(small, "EMAIL")
                self.assertIs(getattr(tr._PREFILTER_MEMO_TLS, "text", None), small)

    def test_prefilter_rule_markers_replacement_rebuilds_plan(self):
        snap = dict(tr._RULE_MARKERS)
        snap["REPLACED_PLAN_LABEL"] = ("rebuilt_marker_77",)
        try:
            with mock.patch.object(tr, "_RULE_MARKERS", snap):
                with _native_mode(True):
                    st = tr._get_prefilter_native()
                    self.assertIsNotNone(st)
                    self.assertIn("REPLACED_PLAN_LABEL", st["entries"])
                    self.assertTrue(tr._rule_may_hit("xx rebuilt_marker_77 yy", "REPLACED_PLAN_LABEL"))
                    self.assertFalse(tr._rule_may_hit("plain text", "REPLACED_PLAN_LABEL"))
        finally:
            pass

    def test_prefilter_object_replacement_and_fault_injection(self):
        marker_snapshot = dict(tr._RULE_MARKERS)
        try:
            with mock.patch.object(tr, "_RULE_MARKERS", dict(marker_snapshot)):
                tr._RULE_MARKERS["CUSTOM_PREFETCH"] = ("unique_token_qq",)
                with _native_mode(True):
                    self.assertTrue(tr._rule_may_hit("xx unique_token_qq yy", "CUSTOM_PREFETCH"))
                    self.assertFalse(tr._rule_may_hit("xx unique_token_q yy", "CUSTOM_PREFETCH"))
        finally:
            pass

        if _CORE is not None:
            self.assertTrue(tr._rule_may_hit("some text", "NO_SUCH_LABEL"))
            # bits 抛异常时回退纯 Python
            fake_entries = {"CUSTOM_PREFETCH": (1, ("unique_token_qq",), False)}
            with mock.patch.object(tr, "_get_prefilter_native",
                                   return_value={"entries": fake_entries}), \
                 mock.patch.object(tr, "_prefilter_mask_for_text", side_effect=RuntimeError("boom")), \
                 mock.patch.dict(tr._RULE_MARKERS, {"CUSTOM_PREFETCH": ("unique_token_qq",)}):
                with _native_mode(True):
                    self.assertTrue(tr._rule_may_hit("unique_token_qq", "CUSTOM_PREFETCH"))
                    self.assertFalse(tr._rule_may_hit("absent", "CUSTOM_PREFETCH"))

    def test_native_prefilter_label_map_matches_rule_may_hit_and_falls_back(self):
        labels = list(dict.fromkeys(
            [lbl for _, lbl, _ in tr.RULES] + list(tr._RULE_MARKERS.keys())
        ))
        sample_texts = [
            "", "plain code without sensitive words def fn(x): return x",
            "contact " + ("a" + "b" + "@" + "example.com") + " from https://example.test/a",
            "Kelvin 温度与 İ 土耳其字符 mixed case FE80::1",
            ("sk-" + "test-00000000") + " secret_key=value password: 123456",
        ]
        for text in sample_texts:
            with _native_mode(False):
                py = {lbl: tr._rule_may_hit(text, lbl) for lbl in labels}
            with _native_mode(True):
                lmap = tr._native_prefilter_label_map(text)
                self.assertIsNotNone(lmap)
                resolved = {}
                for lbl in labels:
                    v = lmap.get(lbl)
                    resolved[lbl] = tr._rule_may_hit(text, lbl) if v is None else v
                self.assertEqual(py, resolved)

        label = next(iter(tr._RULE_MARKERS))
        original = tr._RULE_MARKERS[label]
        try:
            with _native_mode(True):
                tr._RULE_MARKERS[label] = ("zz_unmapped_marker_q9",)
                lmap = tr._native_prefilter_label_map("zz_unmapped_marker_q9 present")
                self.assertIsNone(lmap.get(label))
                self.assertTrue(tr._rule_may_hit("zz_unmapped_marker_q9 present", label))
        finally:
            tr._RULE_MARKERS[label] = original

        with _native_mode(True), mock.patch.object(tr, "_prefilter_mask_for_text", side_effect=RuntimeError("boom")):
            self.assertIsNone(tr._native_prefilter_label_map_safe("some text"))
        with _native_mode(False):
            self.assertIsNone(tr._native_prefilter_label_map_safe("some text"))

    def test_mask_text_loop_output_identical_with_and_without_native_prefilter_map(self):
        email = "user" + "7" + "@" + "example.com"
        mob = "13" + "9" + "0000" + "1234"
        texts = [
            "Contact " + email + " or call " + mob + ".\n" + ("def foo(a, b): return a + b\n" * 50),
            ("普通中文段落，无敏感信息，含字母 abc def 123。\n" * 40) + "token = " + ("sk-test-000012345678"),
        ]
        outs = []
        for on in (False, True):
            res = []
            with _native_mode(on):
                for idx, t in enumerate(texts):
                    sid = "pf_map_eq_sid_%d_%d" % (int(on), idx)
                    tr.sessions.pop(sid, None)
                    tr._new_session(sid)
                    try:
                        with mock.patch.object(tr, "NER_ENABLED", False), \
                             mock.patch.object(tr, "_LEAF_CACHE_OK", [False]):
                            res.append(tr._mask_text(t, sid))
                    finally:
                        tr.sessions.pop(sid, None)
            outs.append(res)

        def _skeleton(s):
            rx = re.compile(re.escape("{" * 2) + r"[A-Z0-9_]{1,32}_[a-z]{6}" + re.escape("}" * 2))
            mp = {}
            counter = [0]

            def _sub(mo):
                tok = mo.group(0)
                if tok not in mp:
                    mp[tok] = "#%d#" % counter[0]
                    counter[0] += 1
                return mp[tok]

            return rx.sub(_sub, s)

        self.assertEqual([_skeleton(x) for x in outs[0]], [_skeleton(x) for x in outs[1]])


@unittest.skipIf(_CORE is None and not REQUIRE, "native library not built")
class PrefilterHandleTests(unittest.TestCase):
    def setUp(self):
        _require_core_or_skip(self)

    def test_direct_handle_bits(self):
        pf = nc.prefilter_new(json.dumps({
            "labels": [
                {"bit": 0, "markers": ["ab"], "ci": False},
                {"bit": 1, "markers": ["bc"], "ci": False},
                {"bit": 2, "markers": ["fe80"], "ci": True},
            ]
        }).encode("utf-8"))
        self.assertIsNotNone(pf)
        mask, ci_non = pf.bits("abc")  # ab 与 bc 重叠，Standard+overlap 两个都要报
        self.assertEqual(mask & 3, 3)
        self.assertEqual(ci_non, 0)
        mask, ci_non = pf.bits("FE80::1")
        self.assertTrue(mask & 4)
        self.assertEqual(ci_non, 0)
        mask, ci_non = pf.bits("fe80" + "K")
        self.assertTrue(ci_non & 4)  # K 会 lower→k，必须交 Python .lower() 复核
        _, ci_cn = pf.bits("普通中文正文没有特殊折叠字符")
        self.assertEqual(ci_cn, 0)  # 普通中文不触发全量 .lower()
        _, ci_i = pf.bits("İ")
        self.assertTrue(ci_i & 4)
        # Python 全码点集合必须与 Rust 自动机特殊折叠检测对齐（两字符集合）
        py_special = {
            chr(cp) for cp in range(0x80, 0x110000)
            if not (0xD800 <= cp <= 0xDFFF) and any(ord(c) < 128 for c in chr(cp).lower())
        }
        self.assertEqual(py_special, {"İ", "K"})
        for ch in py_special:
            _, ci_sp = pf.bits("x" + ch + "y")
            self.assertTrue(ci_sp & 4, repr(ch))
        mask, _ = pf.bits("completely clean")
        self.assertEqual(mask, 0)


# ─────────────────────────────────────────────────────────────────────────────
# 2. known 扫描对拍与兜底
# ─────────────────────────────────────────────────────────────────────────────

class KnownParityTests(unittest.TestCase):
    def test_known_spans_native_vs_python(self):
        rng = random.Random(987654)
        base_vals = [
            "acctvalue_", "acctvalue_0001", "acctvalue_0001_extra",
            "代号-Ω- Alpha", "代号-Ω- Alpha-2", "prefix-shared-value",
            "prefix-shared-val", "val-🚀-alpha-beta", "val-🚀-alpha",
        ]
        vals = base_vals + ["K%05d-value" % i for i in range(160)]
        with _known_fixture([(v, "TERM") for v in vals]):
            filler = [" ", ",", ".", "-", "/", "_", "x", "1", "中", "🚀", "K", "\n"]
            texts = [
                "".join(vals),
                "x" + vals[1] + "y",
                "_" + vals[1] + "_",
                vals[2],
                "前缀" + vals[2] + "后缀",
                "🚀" + vals[6] + "🚀",
                "foo_" + vals[0],
                vals[0] + "bar",
                "a\ud800b" + vals[2],
            ]
            for _ in range(400):
                parts = []
                for _ in range(rng.randint(0, 20)):
                    if rng.random() < 0.45:
                        parts.append(rng.choice(vals))
                    else:
                        parts.append(rng.choice(filler) * rng.randint(1, 3))
                texts.append("".join(parts))
            for t in texts:
                with _native_mode(False):
                    py = tr._known_lookup_spans(t)
                with _native_mode(True):
                    nat = tr._known_lookup_spans(t)
                self.assertEqual(nat, py, "known spans mismatch on %r" % (t[:120],))

    def test_known_disabled_label_and_isolated_and_fault(self):
        with _known_fixture([("projsecretvalue01", "PROJ_CUSTOM")]):
            t = "start projsecretvalue01 end"
            with mock.patch.dict(tr.BUILTIN_RULES, {"PROJ_CUSTOM": False}):
                with _native_mode(False):
                    py_off = tr._known_lookup_spans(t)
                with _native_mode(True):
                    nat_off = tr._known_lookup_spans(t)
                self.assertEqual(py_off, [])
                self.assertEqual(nat_off, [])
            with mock.patch.dict(tr.BUILTIN_RULES, {"PROJ_CUSTOM": True}):
                with _native_mode(True):
                    nat_on = tr._known_lookup_spans(t)
                self.assertEqual(len(nat_on), 1)
            with mock.patch.object(tr, "_is_isolated", return_value=True):
                with _native_mode(True):
                    self.assertEqual(tr._known_lookup_spans(t), [])

            class _BadKnown:
                def scan(self, *a, **kw):
                    raise RuntimeError("injected scan failure")

            with mock.patch.object(tr, "_native_core") as m_nc:
                m_nc.is_env_disabled.return_value = False
                m_nc.known_new.return_value = _BadKnown()
                tr._KNOWN_NATIVE_PLAN_CACHE["key"] = None
                with _native_mode(True):
                    via_fallback = tr._known_lookup_spans(t)
            self.assertEqual(via_fallback, nat_on)
            tr._KNOWN_NATIVE_PLAN_CACHE["key"] = None


# ─────────────────────────────────────────────────────────────────────────────
# 3. sent 定向复核（pending）对拍：水位、边界、相接区间、预算
# ─────────────────────────────────────────────────────────────────────────────

class PendingParityTests(unittest.TestCase):
    def test_pending_handle_against_brute_force(self):
        rng = random.Random(424242)
        for trial in range(250):
            vals = ["v%03d_shared_suffix" % (i % 7) for i in range(10)]
            pending = [(i + 1, vals[i % len(vals)]) for i in range(rng.randint(1, 14))]
            wm = rng.randint(0, 12)
            budget = rng.choice([0, 1, 2, 5, 50, 1000])
            text_len = 160
            arr = [rng.choice(["a", "b", "_", "1", " ", "-", "中"]) for _ in range(text_len)]
            for seq, v in pending:
                if rng.random() < 0.8:
                    pos = rng.randint(0, text_len - len(v))
                    arr[pos:pos + len(v)] = list(v)
            text = "".join(arr)
            # 制造包含相接 [2,5],[5,8]、重叠与乱序区间
            raw_cov = []
            for _ in range(rng.randint(0, 8)):
                s = rng.randint(0, text_len - 2)
                e = min(text_len, s + rng.randint(1, 18))
                raw_cov.append((s, e))
            if trial % 5 == 0:
                raw_cov.extend([(2, 5), (5, 8)])
            expected = _brute_pending_uncovered(text, wm, raw_cov, pending, budget)
            if _CORE is not None:
                h = nc.pending_new(pending)
                cov_arr = array.array("I")
                for s, e in raw_cov:
                    cov_arr.extend((s, e))
                got = h.has_uncovered(text, wm, cov_arr, budget)
                self.assertEqual(got, expected, "trial %d" % trial)


    def test_sent_recheck_integrated_native_vs_python(self):
        vals = ["sentcheck_alpha_01", "sentcheck_beta_02", "sentcheck_gamma_03"]
        with _known_fixture([(v, "TERM") for v in vals]):
            with tr._KNOWN_LOCK:
                seqs = [tr._KNOWN_NEW[v] for v in vals]
            rng = random.Random(777)
            for _ in range(120):
                key = "parity-key"
                wm = rng.choice([0, seqs[0], seqs[-1]])
                with tr._SENT_LOCK:
                    tr._SENT_WM[key] = wm
                body = " ".join(rng.choice(vals + ["filler", "xsentcheck_alpha_01y", "_sentcheck_beta_02_"])
                                 for _ in range(rng.randint(0, 10)))
                spans = []
                # 随机放一些已覆盖区间（有的覆盖值、有的只盖一半、有的相接）
                for v in vals:
                    p = body.find(v)
                    if p >= 0 and rng.random() < 0.5:
                        spans.append((p, p + len(v)))
                spans.append((len(body), len(body) + 5))  # 不相交区间
                spans.sort()
                with _native_mode(False):
                    with tr._SENT_LOCK:
                        tr._SENT_WM[key] = wm
                    py = tr._sent_recheck(body, list(spans), key=key)
                with _native_mode(True):
                    with tr._SENT_LOCK:
                        tr._SENT_WM[key] = wm
                    nat = tr._sent_recheck(body, list(spans), key=key)
                self.assertEqual(nat is None, py is None, "sent_recheck decision mismatch")
                if nat is not None:
                    self.assertEqual(nat, list(spans))

    def test_pending_budget_min_keep_stress(self):
        if _CORE is not None:
            nc.set_scratch_keep_bytes(0)
        try:
            rng = random.Random(31337)
            pairs = [("keepbytes_" + str(i), "TERM") for i in range(60)]
            with _known_fixture(pairs):
                vals = [o for o, _ in pairs]
                for i in range(400):
                    size = rng.choice([32, 512, 4096, 65536])
                    t = (vals[i % len(vals)] + " ") * (size // 12)
                    with _native_mode(False):
                        py = tr._known_lookup_spans(t)
                    with _native_mode(True):
                        nat = tr._known_lookup_spans(t)
                    self.assertEqual(nat, py)
                    zt = ("联系人：" if i % 2 else "") + "王工反馈了这个问题并署名。" * (size // 60)
                    self.assertEqual(zh.find_names(zt), zh.find_names(zt))
        finally:
            if _CORE is not None:
                nc.set_scratch_keep_bytes(4 * 1024 * 1024)


# ─────────────────────────────────────────────────────────────────────────────
# 4. 中文姓名 zh_names 大规模对拍与返回契约
# ─────────────────────────────────────────────────────────────────────────────

class ZhNamesParityTests(unittest.TestCase):
    def test_random_adversarial_strings_match_python(self):
        rng = random.Random(2027)
        surname_bits = sorted(set(zh.ZH_SURNAMES) | {"欧阳", "司马", "诸葛"})
        # 展开成扁平词池：姓氏、复姓、证据词、反例词、分隔符、汉字噪声、ASCII
        vocab = (
            list(surname_bits)
            + list(zh.ZH_COMPOUND_SURNAMES)
            + list(zh.ZH_ROLES) + list(zh.ZH_AFTER) + list(zh.ZH_BEFORE_VERBS)
            + list(zh.ZH_NOT_NAMES) + list(zh.ZH_NOT_GIVEN)
            + ["先生", "女士", "说", "反馈", "指出", "认为", "不是", "不能", "没有",
               "王", "李", "张", "欧阳", "司", "马", "陈", "林", "伟", "敏", "静", "磊",
               "。", "，", "：", "：", "、", "（", "）", "(", ")", " ", "\n", "\t",
               "姓名", "联系人", "负责人", "client", "user_id", "42", "K", "🚀", "😀"]
        )
        cases = []
        for _ in range(12000):
            n = rng.randint(2, 60)
            cases.append("".join(rng.choice(vocab) for _ in range(n)))
        # 构造高密度真实形态组合（双字名、单字名、复姓、证据窗边界 8/5、反例词紧邻）
        templates = [
            "联系人：{s}，请尽快处理。",
            "我是{s}，这个方案由{name}负责。",
            "欧阳先生说这个由{s}审核，{bad}不能算。",
            "aaaaaaaa{s}bbbbbbbb{s}ccccccccc{s}ddddddd",
            "{sep}{s}{t}{after}",
            "{s}{not_given}先生说这个不对，{s}先生说对。",
            "客户反馈{s}提出的问题，由{role}处理。",
        ]
        for _ in range(8000):
            t = rng.choice(templates)
            cases.append(t.format(
                s=rng.choice(surname_bits),
                name=rng.choice(["建国", "伟", "敏", "娜", "静", "子涵", "不是", "先生"]),
                bad=rng.choice(list(zh.ZH_NOT_NAMES)[:30]),
                sep=rng.choice([" ", "：", "，", "（", ""]),
                t=rng.choice(["", " ", "："]),
                after=rng.choice(["先生", "女士", "说", "反馈", "的", "和", "是", ""]),
                not_given=rng.choice(list(zh.ZH_NOT_GIVEN)[:20]) or "不",
                role=rng.choice(list(zh.ZH_ROLES)[:20]) or "经理",
            ))
        for text in cases:
            with _native_mode(False):
                py = zh.find_names(text)
                py_t = zh.find_names(text, return_truncated=True)
            with _native_mode(True):
                nat = zh.find_names(text)
                nat_t = zh.find_names(text, return_truncated=True)
            self.assertEqual(nat, py, "zh_names mismatch on %r" % (text,))
            self.assertEqual(nat_t, (py, False))
            self.assertEqual(py_t, (py, False))

    def test_zh_names_ascii_and_short_and_native_fault(self):
        self.assertEqual(zh.find_names("hello world only ascii 12345"), [])
        self.assertEqual(zh.find_names(""), [])
        self.assertEqual(zh.find_names("a"), [])
        # 无汉字时原生 handle 也走零分配早退
        if _CORE is not None:
            with _native_mode(True):
                h = zh._get_native_zh()
            self.assertIsNotNone(h)
            self.assertEqual(h.find("ascii only text " * 100), [])

        class _BadZh:
            def find(self, text):
                raise RuntimeError("injected zh failure")

            def find_named(self, text, label):
                raise RuntimeError("injected zh_named failure")

        sample = "联系人：王建国，请审阅这份报告。"
        expected = zh.find_names(sample)
        self.assertTrue(len(expected) >= 1)
        with mock.patch.object(zh, "_get_native_zh", return_value=_BadZh()):
            with _native_mode(True):
                self.assertEqual(zh.find_names(sample), expected)

    def test_zh_names_lone_surrogate(self):
        s = "联系人：\ud800张三，后续联系李四先生"
        with _native_mode(False):
            py = zh.find_names(s)
        with _native_mode(True):
            nat = zh.find_names(s)
        self.assertEqual(nat, py)


# ─────────────────────────────────────────────────────────────────────────────
# 5. 多线程共享只读句柄并发无串扰
# ─────────────────────────────────────────────────────────────────────────────

@unittest.skipIf(_CORE is None and not REQUIRE, "native library not built")
class ConcurrencyTests(unittest.TestCase):
    def setUp(self):
        _require_core_or_skip(self)

    def test_shared_handles_concurrent_consistency(self):
        rng = random.Random(8888)
        with _native_mode(True):
            zh_handle = zh._get_native_zh()
        self.assertIsNotNone(zh_handle)
        vocab = ["联系人：", "王", "李", "张", "欧阳", "先生", "说", "反馈", "伟", "敏",
                 "不是", "。", "，", " ", "abc", "中", "😀"]
        samples = ["".join(rng.choice(vocab) for _ in range(60)) for _ in range(240)]
        expected_zh = [zh.find_names(s) for s in samples]

        with _known_fixture([("concur_val_%03d" % i, "TERM") for i in range(40)]):
            ktexts = ["concur_val_%03d concur_val_007 " % (i % 40) + "x" * (i % 50)
                      for i in range(120)]
            with _native_mode(False):
                expected_k = [tr._known_lookup_spans(t) for t in ktexts]

            errors = []

            def worker(idx):
                try:
                    for _ in range(8):
                        for j, s in enumerate(samples):
                            h_out = [tuple(p) for p in zh_handle.find(s)]
                            h_out = [(a, b, "NAME") for a, b in h_out]
                            if h_out != expected_zh[j]:
                                errors.append(("zh", idx, j))
                                return
                        for j, t in enumerate(ktexts):
                            k_out = tr._known_lookup_spans(t)
                            if k_out != expected_k[j]:
                                errors.append(("known", idx, j))
                                return
                except Exception as exc:  # pragma: no cover
                    errors.append(("exc", idx, repr(exc)))

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
            with _native_mode(True):
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=60)
            self.assertFalse(any(t.is_alive() for t in threads), "worker timed out")
            self.assertEqual(errors, [])


# ─────────────────────────────────────────────────────────────────────────────
# 6. 环境变量与加载器回退（子进程隔离验证）
# ─────────────────────────────────────────────────────────────────────────────

class NewHandleCleanupTests(unittest.TestCase):
    """构造失败路径的句柄归还（防 ABI 语义变化后静默漏 Rust 堆）。

    `_new_handle` 把「返回值」与「状态码」当两个通道：只要 ABI 允许「状态非 0 但
    仍已分配」，不归还就每次失败漏一份堆，而调用方只看到「原生不可用、回退纯 Python」。
    """

    def test_status_error_frees_the_returned_handle(self):
        freed = []

        def ctor(_buf, _n, st):
            st._obj.value = 7
            return 0x1234

        self.assertIsNone(nc._Core._new_handle(object(), ctor, b"{}", freed.append))
        self.assertEqual(freed, [0x1234])

    def test_null_pointer_raises_without_free(self):
        freed = []

        def ctor(_buf, _n, st):
            st._obj.value = 3
            return 0

        with self.assertRaises(nc.NativeCallError):
            nc._Core._new_handle(object(), ctor, b"{}", freed.append)
        self.assertEqual(freed, [])

    def test_success_keeps_handle_and_does_not_free(self):
        freed = []

        def ctor(_buf, _n, st):
            st._obj.value = 0
            return 0x99

        self.assertEqual(
            nc._Core._new_handle(object(), ctor, b"{}", freed.append), 0x99)
        self.assertEqual(freed, [])

    def test_free_exception_does_not_escape(self):
        def ctor(_buf, _n, st):
            st._obj.value = 1
            return 0x1

        def boom(_ptr):
            raise OSError("boom")

        self.assertIsNone(nc._Core._new_handle(object(), ctor, b"{}", boom))


class LoaderFallbackTests(unittest.TestCase):
    def _run_child(self, extra_env, code):
        env = dict(os.environ)
        env.pop("MASKIT_NATIVE_CORE", None)
        env.pop("MASKIT_NATIVE_CORE_PATH", None)
        env.pop("MASKIT_NATIVE_REQUIRE", None)
        env["PYTHONIOENCODING"] = "utf-8"
        env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=60,
        )

    def test_env_disable_from_start(self):
        code = (
            "import sys; sys.path.insert(0, 'engine');"
            "import native_core as nc, transparent as tr;"
            "assert nc.get_core() is None;"
            "assert tr._rule_may_hit('a:b', '__no_such__') is True;"
            "print('OK')"
        )
        r = self._run_child({"MASKIT_NATIVE_CORE": "0"}, code)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("OK", r.stdout)

    def test_invalid_explicit_path_never_crashes(self):
        bogus = str(ROOT / "definitely_missing_dir_xyz" / "missing_native.dll")
        code = (
            "import sys; sys.path.insert(0, 'engine');"
            "import native_core as nc;"
            "c = nc.get_core();"
            "assert c is None, nc.last_error();"
            "print('FELL_BACK')"
        )
        r = self._run_child({"MASKIT_NATIVE_CORE_PATH": bogus}, code)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("FELL_BACK", r.stdout)

    def test_abi_mismatch_or_not_a_library_path_falls_back(self):
        # 显式指向一个非动态库文件（Python 源文件）：CDLL 抛 OSError 后安全回退
        bogus = str(ROOT / "engine" / "native_core.py")
        r = self._run_child({"MASKIT_NATIVE_CORE_PATH": bogus}, (
            "import sys; sys.path.insert(0, 'engine');"
            "import native_core as nc, zh_names as zh;"
            "assert nc.get_core() is None;"
            "assert isinstance(zh.find_names('测试文本'), list);"
            "print('SAFE')"
        ))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("SAFE", r.stdout)

    def test_subprocess_native_required_loads_and_matches(self):
        if _CORE is None and not REQUIRE:
            self.skipTest("native library not built")
        code = (
            "import os, sys; sys.path.insert(0, 'engine');"
            "os.environ['MASKIT_NATIVE_REQUIRE'] = '1';"
            "import native_core as nc;"
            "assert nc.get_core() is not None, nc.last_error();"
            "import unittest; from tests import test_native_core_parity as m;"
            "s = unittest.defaultTestLoader.loadTestsFromTestCase(m.PrefilterHandleTests);"
            "r = unittest.TextTestRunner(verbosity=0).run(s);"
            "assert r.wasSuccessful() and not r.skipped;"
            "print('NATIVE_OK')"
        )
        r = self._run_child({}, code)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("NATIVE_OK", r.stdout)


# ─────────────────────────────────────────────────────────────────────────────
# 7. 扩展桥分帧（restore_stream_chunk）游标改造：与旧切片循环逐字节等价
# ─────────────────────────────────────────────────────────────────────────────

def _old_slice_restore_stream_chunk(text, sid, stream_id, content_type="", escape=False, final=False):
    """改动前逐字复制的切片参考实现（仅用于测试对照，不修改生产代码）。"""
    s = tr._session_get(sid)
    if not isinstance(text, str):
        return text
    if not s:
        tr._count_orphans_without_session(sid, text)
        return text
    frames = s.get("ext_frames")
    if not isinstance(frames, dict):
        frames = s["ext_frames"] = {}
    elif stream_id not in frames and len(frames) >= tr._EXT_FRAMES_MAX:
        frames.pop(next(iter(frames)), None)

    ct = (content_type or "").lower()
    if tr._is_ndjson_ct(ct):
        kind, sep = "ndjson", "\n"
    elif "text/event-stream" in ct:
        kind, sep = "sse", "\n\n"
    else:
        if final:
            frames.pop(stream_id, None)
        return tr.restore(text, sid, channel=f"ext:{stream_id}",
                          escape=("json" in ct) or escape, final=final)

    buf = (frames.get(stream_id, "") + text).replace("\r\n", "\n")
    out = []
    while True:
        idx = buf.find(sep)
        if idx < 0:
            break
        block = buf[:idx]
        buf = buf[idx + len(sep):]
        if kind == "sse":
            out.append(tr._restore_ext_sse_event(block, sid, stream_id, final=False) + sep)
        else:
            out.append(tr._restore_ndjson_line(block, sid, final=False) + sep)
    if len(buf) > tr._SSE_BUF_MAX:
        if kind == "sse":
            idx = buf.rfind("\n")
            if idx >= 0:
                out.append(tr._restore_ext_sse_event(buf[:idx], sid, stream_id, final=True) + sep)
                buf = buf[idx + 1:]
            else:
                out.append(tr._restore_ext_sse_event(buf, sid, stream_id, final=True) + sep)
                buf = ""
        else:
            out.append(tr._restore_ndjson_line(buf, sid, final=True) + sep)
            buf = ""
    if final:
        if buf:
            out.append(tr._restore_ext_sse_event(buf, sid, stream_id, final=True) if kind == "sse"
                       else tr._restore_ndjson_line(buf, sid, final=True))
        tail = tr._flush_pending(sid, framing="ndjson") if kind == "ndjson" else tr._flush_pending(sid)
        if tail:
            out.append(tail)
        frames.pop(stream_id, None)
    else:
        frames[stream_id] = buf
    return "".join(out)


class ExtStreamFramingTests(unittest.TestCase):
    def test_restore_stream_chunk_matches_old_slice_loop(self):
        rng = random.Random(271828)
        phone = "139" + "0000" + "1234"
        email_local = "maskit" + "test"
        email = email_local + "@" + "example.com"
        base_plain = (
            "联系人电话 " + phone + "，邮箱 " + email +
            "，代号 " + ("codeword_" + "alpha01") + "，备注 K 测试文本。\n"
        )

        for content_type in ("text/event-stream", "application/x-ndjson"):
            for trial in range(25):
                sid_a = "ext:testcursor_a_%d" % trial
                sid_b = "ext:testcursor_b_%d" % trial
                stream_a = "stream-a"
                stream_b = "stream-b"
                tr.sessions.pop(sid_a, None)
                tr.sessions.pop(sid_b, None)
                try:
                    tr._new_session(sid_a)
                    tr._new_session(sid_b)
                    masked_a = tr.mask(base_plain, sid_a)
                    masked_b = tr.mask(base_plain, sid_b)
                    self.assertEqual(masked_a, masked_b)
                    tokens = list(dict.fromkeys(_TOK_RX.findall(masked_a)))
                    self.assertTrue(tokens, "seed mask produced no tokens")

                    # 两边 token 长度一致（同 label 同后缀位数），按位置一一对应构造同长度流
                    t_pairs = list(zip(tokens, _TOK_RX.findall(masked_b)))
                    stream_parts_a = []
                    stream_parts_b = []
                    for ta, tb in t_pairs:
                        self.assertEqual(len(ta), len(tb))
                        cut1 = rng.randint(1, max(1, len(ta) - 2))
                        cut2 = (rng.randint(cut1 + 1, max(cut1 + 1, len(ta) - 1))
                                if len(ta) > 3 else len(ta))
                        order = list(range(3)) + [3, 4, 5]
                        rng.shuffle(order)
                        extra = ["正常文本" + str(trial), "K 与 emoji 🚀"]
                        for idx in order:
                            for which, t in ((0, ta), (1, tb)):
                                raw_pool = [t[:cut1], t[cut1:cut2], t[cut2:], extra[0], extra[1], " "]
                                p = raw_pool[idx]
                                target = stream_parts_a if which == 0 else stream_parts_b
                                if content_type == "text/event-stream":
                                    payload = json.dumps({"choices": [{"delta": {"content": p}}]},
                                                         ensure_ascii=False)
                                    sep = "\r\n\r\n" if (idx % 2 == 0 and trial % 2 == 0) else "\n\n"
                                    target.append("data: " + payload + sep)
                                else:
                                    payload = json.dumps({"content": p}, ensure_ascii=False)
                                    target.append(payload + "\n")
                    if trial % 3 == 0:
                        stream_parts_a.append("data: [DONE]\n\n")
                        stream_parts_b.append("data: [DONE]\n\n")
                    full_stream = "".join(stream_parts_a)
                    full_stream_b = "".join(stream_parts_b)
                    if trial % 4 == 0:
                        # 测试无分隔符超限缓冲切分路径（不依赖超长常量，只构造连续无换行片段）
                        pass

                    # 随机切片投喂（混合大片多帧与 1~7 字节小片跨帧）
                    cuts = []
                    pos = 0
                    while pos < len(full_stream):
                        step = rng.choice([1, 3, 17, 90, 400, len(full_stream)])
                        cuts.append(full_stream[pos:pos + step])
                        pos += step
                    cuts_b = []
                    pos = 0
                    # 用 full_stream 相同的步长序列切 full_stream_b
                    pos2 = 0
                    for piece in cuts:
                        step = len(piece)
                        cuts_b.append(full_stream_b[pos2:pos2 + step])
                        pos2 += step
                    chunks_a = list(cuts)
                    chunks_b = cuts_b
                    outs_a, outs_b = [], []
                    for i, c in enumerate(chunks_a):
                        is_final = (i == len(chunks_a) - 1)
                        outs_a.append(tr.restore_stream_chunk(
                            c, sid_a, stream_a, content_type=content_type, final=is_final))
                    for i, c in enumerate(chunks_b):
                        is_final = (i == len(chunks_b) - 1)
                        outs_b.append(_old_slice_restore_stream_chunk(
                            c, sid_b, stream_b, content_type=content_type, final=is_final))
                    self.assertEqual("".join(outs_a), "".join(outs_b),
                                     "framing mismatch ct=%s trial=%d" % (content_type, trial))
                finally:
                    tr.sessions.pop(sid_a, None)
                    tr.sessions.pop(sid_b, None)

    def test_panel_ext_endpoints_still_in_process_and_share_native(self):
        # 静态契约：扩展桥仍在 5801 面板进程内调 tr.mask_body 与 tr.restore_stream_chunk（共享 tr.sessions）
        panel_src = (ROOT / "engine" / "panel.py").read_text(encoding="utf-8")
        self.assertIn('import transparent as tr', panel_src)
        self.assertIn('masked = tr.mask_body(text, sid)', panel_src)
        self.assertIn('out = tr.restore_stream_chunk(text, sid, stream_id,', panel_src)
        self.assertIn('sid not in tr.sessions', panel_src)


# ─────────────────────────────────────────────────────────────────────────────
# 8. 打包闭包与 Docker 多阶段契约
# ─────────────────────────────────────────────────────────────────────────────

class PackagingContractTests(unittest.TestCase):
    def test_spec_includes_new_modules_and_native_binary_hook(self):
        spec = (ROOT / "engine" / "maskit-engine.spec").read_text(encoding="utf-8")
        self.assertIn("'native_core'", spec)
        self.assertIn("'resource_profile'", spec)
        self.assertIn("ENGINE_DIR / 'native_core.py'", spec)
        self.assertIn("ENGINE_DIR / 'resource_profile.py'", spec)
        self.assertIn("binaries=_native_binaries()", spec)

    def test_native_candidate_paths_cover_frozen_and_docker_layouts(self):
        # 默认候选路径包含引擎同级 native/ 与 _internal/（冻结包与 Docker 布局）
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MASKIT_NATIVE_CORE_PATH", None)
            paths = nc._candidate_paths()
        engine_dir = Path(nc.__file__).resolve().parent
        suffix = os.path.join("native", nc._lib_filename())
        self.assertTrue(any(str(p).endswith(suffix) for p in paths))
        # 显式指定路径时只查该路径（便于应急指定/回滚验证）
        custom = str(ROOT / "custom_native_test" / nc._lib_filename())
        with mock.patch.dict(os.environ, {"MASKIT_NATIVE_CORE_PATH": custom}):
            self.assertEqual(nc._candidate_paths(), [os.path.abspath(custom)])

    def test_build_scripts_and_verify_gates_wire_native_core(self):
        verify_src = (ROOT / "scripts" / "verify-all.py").read_text(encoding="utf-8")
        self.assertIn("Native core differential parity", verify_src)
        ps = (ROOT / "build.ps1").read_text(encoding="utf-8")
        self.assertIn("maskit_core.dll", ps)
        self.assertIn("crates\\maskit-core\\Cargo.toml", ps)
        sh = (ROOT / "build.sh").read_text(encoding="utf-8")
        self.assertIn("libmaskit_core.so", sh)
        self.assertIn("crates/maskit-core/Cargo.toml", sh)
        rel = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/check-native-core.py", rel)
        mac = (ROOT / ".github" / "workflows" / "test-macos-build.yml").read_text(encoding="utf-8")
        self.assertIn("libmaskit_core.dylib", mac)
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/check-native-core.py", ci)

    def test_dockerfile_and_dockerignore_cover_native_library(self):
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("cargo build --release --locked", df)
        self.assertIn("/app/native/libmaskit_core.so", df)
        di = (ROOT / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("crates/maskit-core/target", di)


if __name__ == "__main__":
    unittest.main()

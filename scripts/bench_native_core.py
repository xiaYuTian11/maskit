"""原生加速内核与 M0 优化的量化基准（纯 stdlib 合成数据，不触碰网络与用户数据）。

用法：
  python scripts/bench_native_core.py [--out report.json]

公平性约定：
- 所有 A/B 对比在同一进程、同一份语料上做 ABBA 交替（OFF, ON, ON, OFF ...），取中位数；
- 冷路径 `_mask_text` 关闭叶子缓存（`_leaf_cache_enabled` 返回 False）、关闭 NER（`NER_ENABLED=False`）、
  每次新建 sid 防 sent 冻结命中，隔离确定性规则 / 预筛 / known / sent 热路径；
- 内存对比在**独立子进程**里分别测（避免分配器跨场景复用 arena 掩盖差异）。
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import json
import os
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BENCH_TMP = tempfile.mkdtemp(prefix="maskit-native-bench-")
sys.dont_write_bytecode = True

for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(key, None)
os.environ["LLM_SHIELD_DATA_DIR"] = BENCH_TMP
os.environ["HOME"] = BENCH_TMP
os.environ["USERPROFILE"] = BENCH_TMP
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["NO_PROXY"] = "127.0.0.1,localhost"
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))
CWD_ORIG = os.getcwd()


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


def _fake_e(i):
    return "user%d@" % (i % 1000) + "example.com"


def _rss_mb():
    try:
        if sys.platform == "win32":
            import ctypes

            class _PMC(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            pmc = _PMC()
            pmc.cb = ctypes.sizeof(pmc)
            k32 = ctypes.windll.kernel32
            k32.GetCurrentProcess.restype = ctypes.c_void_p
            psapi = ctypes.windll.psapi
            psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong]
            if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
                return (round(pmc.WorkingSetSize / (1024 * 1024), 2),
                        round(pmc.PeakWorkingSetSize / (1024 * 1024), 2))
            return None, None
        with open("/proc/self/statm", "r", encoding="ascii") as f:
            parts = f.read().split()
        return round(int(parts[1]) * os.sysconf("SC_PAGE_SIZE") / (1024 * 1024), 2), None
    except Exception:
        return None, None


def _run_child_mem(mode):
    from unittest import mock
    import native_core as nc
    import transparent as tr
    import zh_names as zh

    assert (nc.get_core() is not None) == (mode == "on"), (mode, nc.last_error())
    rng = random.Random(12345)
    with mock.patch.object(tr, "NER_ENABLED", False):
        for _ in range(40):
            t = ("正文 text body code def fn(x): return x + 1 " + "张" + "三" + "，") * 200
            zh.find_names(t)
            for lbl in ("EMAIL", "PHONE", "IPV6_PRIVATE", "ACCESS_KEY"):
                tr._rule_may_hit(t, lbl)
        rss0, _ = _rss_mb()
        for i in range(160):
            size = [16384, 65536, 262144, 524288, 1048576][i % 5]
            unit = (
                f"def handle_{i}(ctx): return ctx.get('key', 0)\n"
                "项目成员 张三先生讨论了接口联调安排，"
                "contact " + _fake_e(i) + " 与手机号尾段记录。\n"
            )
            text = (unit * (size // len(unit) + 2))[:size] + str(rng.random())
            zh.find_names(text)
            for lbl in ("EMAIL", "PHONE", "IPV6_PRIVATE", "ACCESS_KEY"):
                tr._rule_may_hit(text, lbl)
            del text, unit
        rss1, peak_rss = _rss_mb()
        print("CHILD_MEM_JSON " + json.dumps({
            "mode": mode,
            "rss_before_mb": rss0,
            "rss_after_mb": rss1,
            "rss_delta_mb": round(rss1 - rss0, 2) if (rss0 is not None and rss1 is not None) else None,
            "peak_rss_mb": peak_rss,
        }))


def _abba(fn, rounds):
    seq = []
    for _ in range(rounds):
        seq.extend([False, True, True, False])
    ts = []
    for on in seq:
        with _native_mode(on):
            t0 = time.perf_counter()
            fn()
            ts.append((on, (time.perf_counter() - t0) * 1000.0))
    off = [d for on, d in ts if not on]
    onl = [d for on, d in ts if on]
    m_off, m_on = statistics.median(off), statistics.median(onl)
    return {
        "off_median_ms": round(m_off, 3),
        "on_median_ms": round(m_on, 3),
        "speedup_x": round(m_off / max(m_on, 1e-6), 2),
        "off_runs_ms": [round(x, 2) for x in off],
        "on_runs_ms": [round(x, 2) for x in onl],
    }


def _bench_framing_pair(tr, n_events, max_bytes, tag):
    from tests.test_native_core_parity import _old_slice_restore_stream_chunk, _tok

    sid0 = "bench_frame_seed_" + tag
    tr.sessions.pop(sid0, None)
    tr._new_session(sid0)
    orig_email = "frame" + "user" + "@" + "example.com"
    masked0 = tr.mask("prefix " + orig_email + " suffix", sid0)
    tok_rx = re.compile(re.escape("{" * 2) + r"[A-Z0-9]{1,16}_[a-z]{6}" + re.escape("}" * 2))
    toks = list(dict.fromkeys(tok_rx.findall(masked0)))
    tok = toks[0] if toks else _tok("EMAIL", "qwrtyv")

    events = []
    for i in range(n_events):
        piece = tok[: 4 + (i % 10)] if i % 2 == 0 else tok[4 + (i % 10):]
        payload = json.dumps({"choices": [{"delta": {"content": piece or "ok"}}]}, ensure_ascii=False)
        events.append("data: " + payload + "\n\n")
    chunk = "".join(events)[:max_bytes]
    chunk = chunk[: chunk.rfind("\n\n") + 2]

    template = {k: (copy.deepcopy(v) if isinstance(v, (dict, list)) else v)
                for k, v in tr.sessions[sid0].items() if not callable(v)}
    tr.sessions.pop(sid0, None)
    template_items = template

    def run_once(use_old, native_on):
        sid = "bench_frame_batch_" + tag
        tr.sessions[sid] = copy.deepcopy(template_items)
        try:
            with _native_mode(native_on):
                t1 = time.perf_counter()
                if use_old:
                    out = _old_slice_restore_stream_chunk(
                        chunk, sid, "sf", content_type="text/event-stream", final=True)
                else:
                    out = tr.restore_stream_chunk(
                        chunk, sid, "sf", content_type="text/event-stream", final=True)
                dt = (time.perf_counter() - t1) * 1000.0
        finally:
            tr.sessions.pop(sid, None)
        return dt, out

    _, ref_old = run_once(True, True)
    _, ref_new = run_once(False, True)
    assert ref_old == ref_new, "cursor vs legacy slice framing outputs differ"

    res = {
        "chunk_bytes": len(chunk.encode("utf-8")),
        "output_equal": True,
    }
    for label, use_old, native_on in (
        ("legacy_slice", True, True),
        ("cursor_off", False, False),
        ("cursor_on", False, True),
    ):
        ts = [run_once(use_old, native_on)[0] for _ in range(5)]
        res[label + "_median_ms"] = round(statistics.median(ts), 3)
        res[label + "_min_ms"] = round(min(ts), 3)
    res["legacy_over_cursor_on_speedup_x"] = round(
        res["legacy_slice_median_ms"] / max(res["cursor_on_median_ms"], 1e-6), 2)
    return {("framing_" + tag): res}


def _bench_framing(tr):
    out = {}
    out.update(_bench_framing_pair(tr, 4000, 1 << 30, "4000_ev"))
    out.update(_bench_framing_pair(tr, 18000, 2 << 20, "18000_ev_1M"))
    return out


def main():
    from unittest import mock
    import native_core as nc
    import transparent as tr
    import zh_names as zh
    from tests.test_native_core_parity import _tok

    assert nc.get_core() is not None, "native library must be built first: " + nc.last_error()
    rng = random.Random(20270101)
    results = {}

    fake_mobile = "13" + "7" + "12340000"
    fake_email = "dev" + "1234" + "@" + "example.com"
    code_unit = (
        "def process_order(order_id, user_ctx):\n"
        "    # dispatch payload to queue handler with retry policy\n"
        "    headers = {'X-Request-Trace': trace_id, 'Content-Type': 'application/json'}\n"
        "    return service.dispatch(order_id, headers, timeout=30)\n"
    )
    dense_unit = (
        "联系人邮件 " + fake_email + " 备用邮箱 notify1@" + "example.org" +
        " IPv6 fe80::1 私网地址与普通中文句子混合，末尾 " + fake_mobile + "。\n"
    )

    def make_code_text(target_chars):
        parts, n = [], 0
        while n < target_chars:
            parts.append(code_unit)
            n += len(code_unit)
        return "".join(parts)[:target_chars]

    with mock.patch.object(tr, "NER_ENABLED", False), \
         mock.patch.object(tr, "_LEAF_CACHE_OK", [False]):
        for name, text in (
            ("cold_mask_code_256K", make_code_text(256 * 1024)),
            ("cold_mask_code_1M", make_code_text(1024 * 1024)),
            ("cold_mask_dense_256K", (dense_unit * 2500)[: 256 * 1024]),
        ):
            def run_cold(t=text):
                sid = "bench_cold_tmp_sid"
                tr.sessions.pop(sid, None)
                tr._new_session(sid)
                try:
                    tr._mask_text(t, sid)
                finally:
                    tr.sessions.pop(sid, None)

            results[name] = _abba(run_cold, rounds=4)

        kvals = ["projsecretcode_%05d" % i for i in range(1500)]
        from tests.test_native_core_parity import _known_fixture
        try:
            tr._known_reset_for_tests()
            for v in kvals:
                tr._known_add(v, _tok("TERM", "zqxwvk"), "TERM")
            parts, total = [], 0
            while total < 256 * 1024:
                p1 = "normal log line with no needles here 0123456789 abcdefghij "
                p2 = rng.choice(kvals)
                parts.extend([p1, p2])
                total += len(p1) + len(p2)
            ktext = "".join(parts)[: 256 * 1024]
            results["known_1500_on_256K"] = _abba(lambda: tr._known_lookup_spans(ktext), rounds=5)
        finally:
            tr._known_reset_for_tests()

    pf_text = (code_unit * 120 + "中文项目联调说明与普通正文段落，没有特殊符号。\n" * 200)[: 256 * 1024]
    pf_labels = list(tr._RULE_MARKERS.keys())

    def run_pf():
        for lbl in pf_labels:
            tr._rule_may_hit(pf_text, lbl)

    results["prefilter_all_labels_on_code_zh_256K"] = _abba(run_pf, rounds=5)

    prose_unit = "今天我们围绕系统架构的演进方向进行了充分讨论大家一致认为应当优先保证数据安全与用户隐私保护"
    zh_prose_text = (prose_unit * 3000)[: 256 * 1024]

    def run_pf_zh():
        for lbl in pf_labels:
            tr._rule_may_hit(zh_prose_text, lbl)

    results["prefilter_all_labels_on_zh_prose_256K"] = _abba(run_pf_zh, rounds=5)

    with mock.patch.object(tr, "NER_ENABLED", False):
        one_val = "sent_recheck_value_" + ("a7" * 42)  # 102 字符 × 6000 ≈ 61.8 万字符
        path_text = (one_val + " ") * 6000
        path_spans = [(0, len(path_text))]
        with _known_fixture([(one_val, "TERM")]):
            with _native_mode(True):
                assert tr._sent_recheck(path_text, list(path_spans), key="bm_k") == path_spans
            with _native_mode(False):
                assert tr._sent_recheck(path_text, list(path_spans), key="bm_k") == path_spans

            def run_recheck():
                with tr._SENT_LOCK:
                    tr._SENT_WM["bm_k"] = 0
                tr._sent_recheck(path_text, list(path_spans), key="bm_k")

            results["sent_recheck_covered_618k_chars"] = _abba(run_recheck, rounds=4)

            covering_legacy = [(i * 400, i * 400 + 10) for i in range(200)] + [(0, len(path_text))]

            def legacy_recheck():
                for orig, _seq in list(tr._KNOWN_NEW.items()):
                    pos = path_text.find(orig)
                    while pos >= 0:
                        end = pos + len(orig)
                        if tr._known_boundary_ok(path_text, pos, end):
                            covered = False
                            for s0, e0 in covering_legacy:
                                if s0 <= pos and end <= e0:
                                    covered = True
                                    break
                            if not covered:
                                return None
                        pos = path_text.find(orig, pos + len(orig))
                return path_spans

            lt = []
            for _ in range(3):
                t0 = time.perf_counter()
                legacy_recheck()
                lt.append((time.perf_counter() - t0) * 1000.0)
            results["sent_recheck_legacy_pre_m0_reference_ms"] = round(statistics.median(lt), 1)

    zh_unit = (
        "项目讨论纪要：" + "王" + "建" + "国" + "先生提出意见，由" + "李" + "敏" + "负责跟进，"
        "后续联系欧阳" + "明" + "远" + "核实细节。普通叙述句用来填充窗口上下文边界，"
        "张三不是人名反例测试词一起出现，" + "陈" + "静" + "女士补充说明。"
    )
    ztext = (zh_unit * 3000)[: 256 * 1024]
    with _native_mode(True):
        exp_zh = zh.find_names(ztext)
    with _native_mode(False):
        got_zh = zh.find_names(ztext)
    assert exp_zh == got_zh and len(exp_zh) > 100, (len(exp_zh), len(got_zh))
    results["zh_names_256K_dense"] = _abba(lambda: zh.find_names(ztext), rounds=5)
    results["zh_names_256K_hits"] = len(exp_zh)

    results.update(_bench_framing(tr))

    mem_results = {}
    for mode in ("off", "on"):
        e = dict(os.environ)
        if mode == "off":
            e["MASKIT_NATIVE_CORE"] = "0"
        else:
            e.pop("MASKIT_NATIVE_CORE", None)
        p = subprocess.run(
            [sys.executable, "-B", __file__, "--child-mem", mode],
            cwd=str(ROOT), env=e, capture_output=True, text=True, timeout=300,
        )
        found = None
        for line in p.stdout.splitlines():
            if line.startswith("CHILD_MEM_JSON "):
                found = json.loads(line[len("CHILD_MEM_JSON "):])
        if found is None:
            found = {"error": p.stderr[-2000:], "returncode": p.returncode}
        mem_results[mode] = found
    results["memory_child_process"] = mem_results

    return {
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "note": ("ABBA interleaved median on identical corpus; OFF = MASKIT_NATIVE_CORE=0 (pure Python fallback). "
                 "cold _mask_text disables leaf cache & NER and creates a fresh sid per call."),
        "results": results,
    }


if __name__ == "__main__":
    try:
        ap = argparse.ArgumentParser()
        ap.add_argument("--out")
        ap.add_argument("--child-mem", choices=["on", "off"])
        args = ap.parse_args()
        if args.child_mem:
            try:
                _run_child_mem(args.child_mem)
            finally:
                os.chdir(CWD_ORIG)
                shutil.rmtree(BENCH_TMP, ignore_errors=True)
            raise SystemExit(0)
        report = main()
        if args.out:
            Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
    finally:
        os.chdir(CWD_ORIG)
        shutil.rmtree(BENCH_TMP, ignore_errors=True)

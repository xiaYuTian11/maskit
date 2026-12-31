"""跨进程共享 NER 推理服务（engine/ner_rpc.py）契约与隔离测试。

验证 10 项核心不变量：
1. 仅绑定回环地址 127.0.0.1 与随机空闲端口；
2. 缺失/错误令牌返回 403，超 512 KiB 请求体返回 413；
3. 识别结果与本地直调一致，且响应仅含 spans 坐标（零原文回传）；
4. L1 客户端缓存命中后不再发起 RPC；
5. 两个独立 RPC 客户端共享同一服务端 L2 缓存，底层推理只跑 1 次；
6. 真实子进程走 RPC 识别时绝不导入 onnxruntime / numpy / tokenizers；
7. 服务端不可达时记 rpc_unavailable（degraded / 阻断语义 / skip_epoch 自增），且不偷载本地模型；
8. RPC 超时记 deadline；
9. /warmup 委托给服务端；
10. panel._child_env_for_mitmdump 仅在共享服务运行时注入环境变量，shutdown 后清理。
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import inspection  # noqa: E402
import ner_engine  # noqa: E402
import ner_rpc  # noqa: E402
import panel  # noqa: E402

_TOK_A = "甲乙丙"
_TOK_B = "丙丁戊"


class SharedNerRpcTests(unittest.TestCase):
    def setUp(self):
        ner_rpc.close_client_connections()
        with ner_engine._CACHE_LOCK:
            self._saved_cache = dict(ner_engine._CACHE)
            self._saved_chars = ner_engine._CACHE_CHARS
            ner_engine._CACHE.clear()
            ner_engine._CACHE_CHARS = 0
        with ner_engine._SKIP_LOCK:
            self._saved_skips = dict(ner_engine._SKIP_STATS)
        self._saved_epoch = ner_engine._SKIP_EPOCH

    def tearDown(self):
        ner_rpc.close_client_connections()
        with ner_engine._CACHE_LOCK:
            ner_engine._CACHE.clear()
            ner_engine._CACHE.update(self._saved_cache)
            ner_engine._CACHE_CHARS = self._saved_chars
        with ner_engine._SKIP_LOCK:
            ner_engine._SKIP_STATS.clear()
            ner_engine._SKIP_STATS.update(self._saved_skips)
        ner_engine._SKIP_EPOCH = self._saved_epoch

    def _fake_extract(self, text: str, calls: list):
        calls.append(text)
        idx = text.find(_TOK_A)
        if idx >= 0:
            return [{"type": "NAME", "start": idx, "end": idx + len(_TOK_A), "text": _TOK_A}], True
        return [], True

    def test_loopback_auth_and_oversize(self):
        srv = ner_rpc.NerRpcServer()
        url = srv.start()
        self.addCleanup(srv.stop)
        self.assertTrue(url.startswith("http://127.0.0.1:"))
        self.assertTrue(ner_rpc._quick_wait_ready(url, srv.token, timeout_s=1.0))

        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
        self.addCleanup(conn.close)
        conn.request("GET", "/healthz")
        r = conn.getresponse()
        r.read()
        self.assertEqual(r.status, 403)

        conn2 = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
        self.addCleanup(conn2.close)
        conn2.request("POST", "/extract", body=b'{"text":"hi"}',
                      headers={"Content-Type": "application/json", "X-Maskit-Ner-Token": "bad"})
        r2 = conn2.getresponse()
        r2.read()
        self.assertEqual(r2.status, 403)

        conn3 = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=2.0)
        self.addCleanup(conn3.close)
        big = b"a" * (ner_rpc.MAX_RPC_BODY_BYTES + 16)
        conn3.request("POST", "/extract", body=big,
                      headers={"Content-Type": "application/json", "X-Maskit-Ner-Token": srv.token})
        r3 = conn3.getresponse()
        r3.read()
        self.assertEqual(r3.status, 413)

        # 403 大请求体（64 KiB）不得因未读 body 触发 RST；404 带 body 后 keep-alive 不得污染下一请求
        conn4 = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5.0)
        self.addCleanup(conn4.close)
        conn4.request("POST", "/extract", body=b'{"text":"' + b"b" * 65536 + b'"}',
                      headers={"Content-Type": "application/json", "X-Maskit-Ner-Token": "bad"})
        r4 = conn4.getresponse()
        r4.read()
        self.assertEqual(r4.status, 403)

        conn5 = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5.0)
        self.addCleanup(conn5.close)
        with mock.patch.object(ner_engine, "warmup", return_value=True):
            for _ in range(3):
                conn5.request("POST", "/unknown_endpoint", body=b"x" * 8192,
                              headers={"Content-Type": "application/json", "X-Maskit-Ner-Token": srv.token})
                r404 = conn5.getresponse()
                r404.read()
                self.assertEqual(r404.status, 404)
                conn5.request("POST", "/warmup", body=b"{}",
                              headers={"Content-Type": "application/json", "X-Maskit-Ner-Token": srv.token})
                r200 = conn5.getresponse()
                body200 = json.loads(r200.read().decode("utf-8"))
                self.assertEqual(r200.status, 200)
                self.assertTrue(body200.get("ok"))

    def test_extract_parity_no_plaintext_and_l1_l2_cache(self):
        calls = []
        srv_cache = {}
        srv_lock = threading.Lock()

        def fake_single(text: str):
            with srv_lock:
                if text in srv_cache:
                    return list(srv_cache[text]), True
            ents, complete = self._fake_extract(text, calls)
            with srv_lock:
                srv_cache[text] = list(ents)
            return ents, complete

        srv = ner_rpc.NerRpcServer()
        url = srv.start()
        self.addCleanup(srv.stop)

        sample = f"请把合同发给{_TOK_A}确认一下"
        with mock.patch.object(ner_engine, "_extract_single_for_rpc", side_effect=fake_single):
            raw = ner_rpc.rpc_extract(url, srv.token, sample, backend="builtin", budget_s=5.0)
            self.assertEqual(raw["spans"], [[6, 9, "NAME"]])
            self.assertNotIn(_TOK_A, json.dumps(raw, ensure_ascii=False))
            self.assertNotIn("合同", json.dumps(raw, ensure_ascii=False))
            self.assertEqual(len(calls), 1)

            raw2 = ner_rpc.rpc_extract(url, srv.token, sample, backend="builtin", budget_s=5.0)
            self.assertEqual(raw2["spans"], [[6, 9, "NAME"]])
            self.assertEqual(len(calls), 1)

            with mock.patch.dict(os.environ, {
                "MASKIT_NER_RPC_URL": url,
                "MASKIT_NER_RPC_TOKEN": srv.token,
                "MASKIT_NER_SHARED": "1",
            }):
                with mock.patch.object(ner_rpc, "rpc_extract", wraps=ner_rpc.rpc_extract) as spy:
                    ents1 = ner_engine.extract_entities(sample)
                    ents2 = ner_engine.extract_entities(sample)
                    self.assertEqual(spy.call_count, 1)
                    self.assertEqual(ents1, [{"type": "NAME", "start": 6, "end": 9, "text": _TOK_A}])
                    self.assertEqual(ents2, ents1)

    def test_client_subprocess_never_imports_ml_libraries(self):
        srv = ner_rpc.NerRpcServer()
        url = srv.start()
        self.addCleanup(srv.stop)
        sample = f"联系人{_TOK_A}在测试楼办公"
        with mock.patch.object(
            ner_engine, "_extract_single_for_rpc",
            side_effect=lambda txt: ([{"type": "NAME", "start": 3, "end": 6, "text": _TOK_A}], True),
        ):
            code = (
                "import json, sys\n"
                f"sys.path.insert(0, {str(ROOT / 'engine')!r})\n"
                "import ner_engine\n"
                f"ents = ner_engine.extract_entities({sample!r})\n"
                "loaded = [m for m in ('onnxruntime', 'numpy', 'tokenizers') if m in sys.modules]\n"
                "print(json.dumps({'ents': ents, 'loaded': loaded}, ensure_ascii=False))\n"
            )
            env = dict(os.environ)
            env["MASKIT_NER_RPC_URL"] = url
            env["MASKIT_NER_RPC_TOKEN"] = srv.token
            env["MASKIT_NER_SHARED"] = "1"
            proc = subprocess.run(
                [sys.executable, "-c", code],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertEqual(out["loaded"], [], f"RPC 客户端子进程不应导入重依赖: {out['loaded']}")
            self.assertEqual(out["ents"], [{"type": "NAME", "start": 3, "end": 6, "text": _TOK_A}])

    def test_unreachable_and_timeout_degrade_fail_closed(self):
        self.assertEqual(inspection.reason_category("rpc_unavailable"), "degraded")
        self.assertTrue(inspection.has_blocking_reason({"rpc_unavailable": 1}))

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]
        dead_url = f"http://127.0.0.1:{dead_port}"

        epoch0 = ner_engine.skip_epoch()
        ner_engine.begin_budget(3.0)
        try:
            with mock.patch.dict(os.environ, {
                "MASKIT_NER_RPC_URL": dead_url,
                "MASKIT_NER_RPC_TOKEN": "tok",
                "MASKIT_NER_SHARED": "1",
                "MASKIT_NER_RPC_FALLBACK_LOCAL": "0",
            }), mock.patch.object(ner_engine, "_init_ner", side_effect=AssertionError("不得偷载本地模型")):
                ents = ner_engine.extract_entities(f"请联系{_TOK_A}处理")
            skips = ner_engine.request_skips(reset=True)
        finally:
            ner_engine.end_budget()
        self.assertEqual(ents, [])
        self.assertGreaterEqual(skips.get("rpc_unavailable", 0), 1)
        self.assertGreater(ner_engine.skip_epoch(), epoch0)

        ner_engine.begin_budget(1.0)
        try:
            with mock.patch.dict(os.environ, {
                "MASKIT_NER_RPC_URL": dead_url,
                "MASKIT_NER_RPC_TOKEN": "tok",
                "MASKIT_NER_SHARED": "1",
            }), mock.patch.object(ner_rpc, "rpc_extract", side_effect=TimeoutError("boom")):
                ents_t = ner_engine.extract_entities(f"请联系{_TOK_B}核对")
            skips_t = ner_engine.request_skips(reset=True)
        finally:
            ner_engine.end_budget()
        self.assertEqual(ents_t, [])
        self.assertGreaterEqual(skips_t.get("deadline", 0), 1)

    def test_warmup_delegates_to_server(self):
        warmed = []
        srv = ner_rpc.NerRpcServer()
        url = srv.start()
        self.addCleanup(srv.stop)
        old_warmed = ner_engine._WARMED
        old_init = ner_engine._INITIALIZED
        ner_engine._WARMED = False
        ner_engine._INITIALIZED = False
        self.addCleanup(lambda: (setattr(ner_engine, "_WARMED", old_warmed), setattr(ner_engine, "_INITIALIZED", old_init)))
        with mock.patch.object(ner_engine, "warmup", side_effect=lambda timeout_s=60.0: (warmed.append(timeout_s) or True)):
            resp = ner_rpc.rpc_warmup(url, srv.token, backend="builtin", timeout_s=5.0)
            self.assertTrue(resp["warmed"])
        self.assertEqual(len(warmed), 1)

    def test_extract_single_for_rpc_never_self_loops(self):
        sample = f"请联系{_TOK_A}处理"
        ner_engine.begin_budget(1.0)
        try:
            with mock.patch.dict(os.environ, {
                "MASKIT_NER_RPC_URL": "http://127.0.0.1:9",
                "MASKIT_NER_RPC_TOKEN": "tok",
                "MASKIT_NER_SHARED": "1",
            }), mock.patch.object(
                ner_engine, "_extract_via_rpc", side_effect=AssertionError("服务端不得自环调用 RPC"),
            ), mock.patch.object(
                ner_engine, "_extract_uncached",
                return_value=[{"type": "NAME", "start": 3, "end": 6, "text": _TOK_A}],
            ) as local_mock:
                ents, complete = ner_engine._extract_single_for_rpc(sample)
        finally:
            ner_engine.end_budget()
        self.assertEqual(local_mock.call_count, 1)
        self.assertEqual(ents, [{"type": "NAME", "start": 3, "end": 6, "text": _TOK_A}])
        self.assertTrue(complete)
        self.assertFalse(getattr(ner_engine._local, "force_local", False))

    def test_panel_child_env_injection_and_cleanup(self):
        panel._stop_ner_rpc_server()
        env_off = panel._child_env_for_mitmdump()
        self.assertNotIn("MASKIT_NER_RPC_URL", env_off)
        self.assertNotIn("MASKIT_NER_RPC_TOKEN", env_off)

        srv = panel._start_ner_rpc_server()
        self.assertIsNotNone(srv)
        try:
            env_on = panel._child_env_for_mitmdump()
            self.assertEqual(env_on.get("MASKIT_NER_RPC_URL"), srv.url)
            self.assertEqual(env_on.get("MASKIT_NER_RPC_TOKEN"), srv.token)
        finally:
            panel._stop_ner_rpc_server()
        env_after = panel._child_env_for_mitmdump()
        self.assertNotIn("MASKIT_NER_RPC_URL", env_after)
        self.assertNotIn("MASKIT_NER_RPC_TOKEN", env_after)


if __name__ == "__main__":
    unittest.main()

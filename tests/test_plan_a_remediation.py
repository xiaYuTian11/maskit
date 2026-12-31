"""方案 A（2026-12-31）专项回归测试。

覆盖本轮核心 P0/P1 修复与 Stage 2 性能减负契约：
- P0-1: ACCESS_KEY 预检覆盖 ASIA STS 临时凭据与混合大小写 Aws_Secret_Access_Key；
- P0-2: /api/ext/mask-image 与 /api/ext/mask-file 不盲信未注册的 ext:* sid，强制重签；
- P0-4: OpenAI Responses custom_tool_call_input / mcp_call_arguments / code_interpreter_call_code 槽位；
- P1-3: upstream_sidecar import os 恢复 MASKIT_ENGINE_DEADLINE_S 读取；
- P1-5: Windows .cmd chcp 65001 防中文路径乱码、.ps1/.sh 捕获既有会话 CA（含 CODEX_CA_CERTIFICATE）；
- P1-7: config.example.json 现代密钥前缀与 claude/codex profiles 对齐；
- Stage 2: Win32 GetExtendedTcpTable 精准识别监听 PID、extract_usage 快筛与 NER 关闭 CPU Arena。
"""
from __future__ import annotations

import base64
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

import panel  # noqa: E402
import shield_defaults as sd  # noqa: E402
import transparent as tr  # noqa: E402
import upstream_sidecar  # noqa: E402
import ws_protocol as wsp  # noqa: E402


def _fake_asia_key() -> str:
    return "ASIA" + "Q2W3E4R5T6Y7U8I9"


class PlanASecurityAndProtocolTests(unittest.TestCase):
    def test_access_key_precheck_covers_asia_and_mixed_case_aws_secret(self):
        asia = _fake_asia_key()
        self.assertTrue(tr._rule_may_hit(asia, "ACCESS_KEY"), "ASIA 临时凭据必须通过预检")
        mixed = "Aws_Secret_Access_Key=" + ("a1B2/" * 8)
        self.assertTrue(tr._rule_may_hit(mixed, "ACCESS_KEY"), "混合大小写 Aws_Secret_Access_Key 必须通过预检")
        orig_rules = dict(tr.BUILTIN_RULES)
        self.addCleanup(lambda: setattr(tr, "BUILTIN_RULES", orig_rules))
        tr.BUILTIN_RULES = dict(tr.DEFAULT_BUILTIN_RULES)
        tr.BUILTIN_RULES["ACCESS_KEY"] = True
        sid = "plan-a-asia-test"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))
        masked = tr.mask(f"cred={asia}", sid)
        self.assertNotIn(asia, masked, "ASIA 临时凭据必须被脱敏")

    def test_encrypted_private_key_regex_present(self):
        src = (ROOT / "engine" / "transparent.py").read_text(encoding="utf-8")
        self.assertIn("OPENSSH |PGP |ENCRYPTED ", src)

    def test_responses_new_tool_delta_slots_and_ws_events(self):
        for ev in (
            "response.custom_tool_call_input.delta",
            "response.custom_tool_call_input.done",
            "response.mcp_call_arguments.delta",
            "response.mcp_call_arguments.done",
            "response.code_interpreter_call_code.delta",
            "response.code_interpreter_call_code.done",
        ):
            self.assertIn(ev, wsp.RESPONSES_TEXT_EVENTS)

        s_custom = tr._sse_text_slots({"type": "response.custom_tool_call_input.delta", "output_index": 0, "delta": "abc"})
        self.assertEqual(len(s_custom), 1)
        self.assertFalse(s_custom[0][3])
        self.assertTrue(tr._sse_terminal_prefixes({"type": "response.custom_tool_call_input.done", "output_index": 0}))

        s_mcp = tr._sse_text_slots({"type": "response.mcp_call_arguments.delta", "output_index": 1, "delta": '{"a":'})
        self.assertEqual(len(s_mcp), 1)
        self.assertTrue(s_mcp[0][3], "MCP JSON 参数delta 必须 escape=True")
        self.assertTrue(tr._sse_terminal_prefixes({"type": "response.mcp_call_arguments.done", "output_index": 1}))

        s_ci = tr._sse_text_slots({"type": "response.code_interpreter_call_code.delta", "output_index": 2, "delta": "x=1"})
        self.assertEqual(len(s_ci), 1)
        self.assertFalse(s_ci[0][3])
        self.assertTrue(tr._sse_terminal_prefixes({"type": "response.code_interpreter_call_code.done", "output_index": 2}))

    def test_upstream_sidecar_reads_deadline_env(self):
        with mock.patch.dict(os.environ, {"MASKIT_ENGINE_DEADLINE_S": "45"}):
            self.assertEqual(upstream_sidecar._env_float("MASKIT_ENGINE_DEADLINE_S", 120.0), 45.0)

    def test_zh_names_typo_fixed(self):
        src = (ROOT / "engine" / "zh_names.py").read_text(encoding="utf-8")
        self.assertNotIn('"申请人 是"', src)
        self.assertIn('"申请人是"', src)

    def test_forged_unregistered_sid_resigned_on_mask_image_and_file(self):
        forged = "ext:forgeddeadbeef"
        cfg = dict(panel.load_config())
        cfg["ext_bridge_enabled"] = True
        cfg["multimodal_vision"] = True
        client = panel.app.test_client()
        headers = {"X-Shield-Token": panel.API_TOKEN, "Origin": "chrome-extension://lifbdjlbpgcmbaakbjncjhekbgbkonfo"}
        with mock.patch.object(panel, "load_config", return_value=cfg):
            panel._ext_cfg_state["ext_bridge_enabled"] = True
            panel._ext_cfg_state["multimodal_vision"] = True
            with mock.patch("visual_redactor.redact_image_bytes", return_value={
                "mode": "CLEAN_IMAGE", "bytes": b"\x89PNG\r\n\x1a\n", "mime": "image/png", "stats": {},
            }):
                r_img = client.post(
                    "/api/ext/mask-image",
                    json={"base64": base64.b64encode(b"\x89PNG\r\n\x1a\n").decode(), "sid": forged},
                    headers=headers,
                )
            self.assertEqual(r_img.status_code, 200, r_img.get_data(as_text=True))
            body_img = r_img.get_json()
            self.assertNotEqual(body_img.get("sid"), forged, "未注册的伪造 ext:* sid 必须被服务端强制重签")
            self.assertTrue(str(body_img.get("sid") or "").startswith("ext:"))

            with mock.patch.object(panel, "mask_document_bytes", return_value=(b"ok", 0)):
                r_file = client.post(
                    "/api/ext/mask-file",
                    json={"filename": "a.docx", "base64": base64.b64encode(b"PK\x03\x04").decode(), "sid": forged},
                    headers=headers,
                )
            self.assertEqual(r_file.status_code, 200, r_file.get_data(as_text=True))
            body_file = r_file.get_json()
            self.assertNotEqual(body_file.get("sid"), forged, "未注册的伪造 ext:* sid 必须被服务端强制重签")


class PlanACliAndPerfTests(unittest.TestCase):
    def test_wrapper_scripts_preserve_utf8_and_session_ca(self):
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td) / "中文目录"
            tdir.mkdir()
            real = tdir / "codex.exe"
            real.write_bytes(b"")
            ca = tdir / "combined-ca.pem"
            ca.write_text("dummy", encoding="utf-8")
            specs = panel._wrapper_file_specs(tdir, str(real), ca, cli="codex")
            sh_content = next(v for k, v in specs.items() if k.name == "codex")
            self.assertIn("__maskit_prev_codex_ca", sh_content)
            self.assertIn("CODEX_CA_CERTIFICATE", sh_content)
            if sys.platform == "win32":
                cmd_content = next(v for k, v in specs.items() if k.name == "codex.cmd")
                self.assertIn("chcp 65001", cmd_content)
                self.assertIn("__MASKIT_CP", cmd_content)
                ps1_content = next(v for k, v in specs.items() if k.name == "codex.ps1")
                self.assertIn("$__maskitExtraCas", ps1_content)
                self.assertIn("CODEX_CA_CERTIFICATE", ps1_content)

    def test_config_example_aligned_with_defaults(self):
        ex = json.loads((ROOT / "engine" / "config.example.json").read_text(encoding="utf-8"))
        self.assertIn("sk-ant-", ex["secret_prefixes"])
        self.assertIn("sk-proj-", ex["secret_prefixes"])
        self.assertIn("claude", ex["subscription_proxy"]["profiles"])
        self.assertIn("codex", ex["subscription_proxy"]["profiles"])
        self.assertTrue(sd.DEFAULT_BUILTIN_RULES["PRIVATE_KEY"])
        self.assertTrue(sd.DEFAULT_BUILTIN_RULES["ACCESS_KEY"])
        self.assertTrue(sd.DEFAULT_BUILTIN_RULES["JWT"])
        self.assertTrue(sd.DEFAULT_BUILTIN_RULES["TOKEN"])

    def test_extract_usage_fast_path_and_accuracy(self):
        self.assertEqual(sd.extract_usage('data: {"choices":[{"delta":{"content":"hello world"}}]}'), {})
        u_oa = sd.extract_usage('data: {"usage":{"prompt_tokens":12,"completion_tokens":8}}')
        self.assertEqual(u_oa["prompt_tokens"], 12)
        self.assertEqual(u_oa["completion_tokens"], 8)
        u_an = sd.extract_usage('data: {"type":"message_start","message":{"usage":{"input_tokens":5,"output_tokens":3}}}')
        self.assertEqual(u_an["prompt_tokens"], 5)
        u_gm = sd.extract_usage('{"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4}}')
        self.assertEqual(u_gm["prompt_tokens"], 10)
        self.assertEqual(u_gm["completion_tokens"], 4)

    @unittest.skipUnless(sys.platform == "win32", "Windows-only GetExtendedTcpTable check")
    def test_win32_listening_port_pids_detects_local_listener(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            found, ok = panel._win32_listening_port_pids({port})
            self.assertTrue(ok)
            self.assertIn(os.getpid(), found.get(port, set()))

    @unittest.skipUnless(sys.platform == "win32", "Windows-only full snapshot cache check")
    def test_listening_port_pids_win32_full_snapshot_no_subset_poison(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s1, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s2:
            s1.bind(("127.0.0.1", 0))
            s1.listen(1)
            s2.bind(("127.0.0.1", 0))
            s2.listen(1)
            p1, p2 = s1.getsockname()[1], s2.getsockname()[1]
            with panel._netstat_cache_lock:
                old_cache = {k: (set(v) if isinstance(v, set) else dict(v) if isinstance(v, dict) else v)
                             for k, v in panel._netstat_cache.items()}
                panel._netstat_cache.update({"ts": 0.0, "data": {}, "full": False, "covered": set()})
            try:
                r1 = panel._listening_port_pids({p1}, fresh=True)
                self.assertIn(os.getpid(), r1.get(p1, set()))
                r2 = panel._listening_port_pids({p1, p2})
                self.assertIn(os.getpid(), r2.get(p1, set()))
                self.assertIn(os.getpid(), r2.get(p2, set()))
            finally:
                with panel._netstat_cache_lock:
                    panel._netstat_cache.clear()
                    panel._netstat_cache.update(old_cache)

    def test_ner_cpu_arena_disabled_by_default(self):
        src = (ROOT / "engine" / "ner_engine.py").read_text(encoding="utf-8")
        self.assertIn("opts.enable_cpu_mem_arena = False", src)
        self.assertIn("MASKIT_NER_MEM_ARENA", src)


if __name__ == "__main__":
    unittest.main()

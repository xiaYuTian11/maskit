"""CLI 代理接入（agy / Claude Code / Codex）阶段 A 回归测试。

覆盖：D2 默认态与顶层不变量、P0-2 订阅 WS 早退封堵、D7 五入口风险确认收口、
D8 NO_PROXY 保留追加与 profile 级 env/wrapper、D9 目录隔离/漂移检测/PATH 优先级。
"""

import asyncio
import copy
import json
import os
import subprocess
import sys
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "engine") not in sys.path:
    sys.path.insert(0, str(ROOT / "engine"))

import panel  # noqa: E402
import shield_defaults as sd  # noqa: E402
import transparent as tr  # noqa: E402
from tests.test_subscription_proxy import _drive_request, _isolate_panel_and_db  # noqa: E402


class ProfileDefaultsAndRoutingTests(unittest.TestCase):
    """D2 默认态/旧配置迁移/路由判据。"""

    def test_defaults_example_template_and_normalize_fallback(self):
        self.assertEqual(
            list(sd.DEFAULT_SUBSCRIPTION_PROFILES), ["antigravity", "claude", "codex"]
        )
        for pid, meta in sd.DEFAULT_SUBSCRIPTION_PROFILES.items():
            self.assertIs(meta["enabled"], False, pid)
        self.assertEqual(sd.SUBSCRIPTION_RISK_ACK_VERSION, 1)

        example = json.loads((ROOT / "engine" / "config.example.json").read_text(encoding="utf-8"))
        self.assertEqual(
            sd.normalize_subscription_proxy_config(example["subscription_proxy"]),
            sd.normalize_subscription_proxy_config(None),
        )
        norm_cfg = panel.normalize_config(panel.default_config())
        for pid in ("antigravity", "claude", "codex"):
            self.assertIs(norm_cfg["subscription_proxy"]["profiles"][pid]["enabled"], False, pid)
        self.assertEqual(norm_cfg["subscription_proxy"]["risk_acks"], {})

    def test_old_config_migration_and_top_level_invariant(self):
        norm = sd.normalize_subscription_proxy_config
        # 旧配置：仅顶层 enabled=True（无 profiles.antigravity.enabled）→ 迁移为 agy 启用
        m1 = norm({"enabled": True})
        self.assertTrue(m1["profiles"]["antigravity"]["enabled"])
        self.assertFalse(m1["profiles"]["claude"]["enabled"])
        self.assertFalse(m1["profiles"]["codex"]["enabled"])
        # 已启用老用户显式值原样保留
        m2 = norm({"enabled": True, "profiles": {"antigravity": {"enabled": True}}})
        self.assertTrue(m2["profiles"]["antigravity"]["enabled"])
        # 显式关闭保持关闭
        m3 = norm({"enabled": True, "profiles": {"antigravity": {"enabled": False}}})
        self.assertFalse(m3["profiles"]["antigravity"]["enabled"])
        # 存量未启用老用户（旧模板 enabled=false + antigravity.enabled=true）→ D2 全关
        m4 = norm({"enabled": False, "profiles": {"antigravity": {"enabled": True}}})
        for pid in ("antigravity", "claude", "codex"):
            self.assertIs(m4["profiles"][pid]["enabled"], False, pid)
        # 顶层关闭且缺省 profile → 全关
        m5 = norm({"enabled": False})
        for pid in ("antigravity", "claude", "codex"):
            self.assertIs(m5["profiles"][pid]["enabled"], False, pid)
        # 顶层开启时 claude/codex 缺省仍为 False（显式 antigravity=false）
        m6 = norm({
            "enabled": True,
            "profiles": {"antigravity": {"enabled": False}, "claude": {"enabled": True}},
        })
        self.assertFalse(m6["profiles"]["antigravity"]["enabled"])
        self.assertTrue(m6["profiles"]["claude"]["enabled"])
        self.assertFalse(m6["profiles"]["codex"]["enabled"])

        # risk_acks 仅接受严格整数版本（排除 bool / 字符串）
        m7 = norm({
            "enabled": False,
            "risk_acks": {
                "claude": {"version": 1, "at": 12},
                "codex": {"version": True, "at": 1},
                "antigravity": {"version": "1", "at": 1},
                "nope": {"version": 1, "at": 1},
            },
        })
        self.assertEqual(m7["risk_acks"], {"claude": {"version": 1, "at": 12}})

    def test_risk_ack_validator_strict_int(self):
        self.assertTrue(sd.is_valid_subscription_risk_ack_version(1))
        for bad in (None, True, False, 0, 2, "1", 1.0, [], {}):
            self.assertFalse(sd.is_valid_subscription_risk_ack_version(bad), repr(bad))

    def test_cold_start_profile_isolation_hosts_and_paths(self):
        norm = sd.normalize_subscription_proxy_config
        # 仅启用 claude（新模板三 profile 显式声明）：不激活 agy 白名单
        sub_claude = norm({
            "enabled": True,
            "profiles": {
                "antigravity": {"enabled": False},
                "claude": {"enabled": True},
                "codex": {"enabled": False},
            },
        })
        self.assertEqual(sd.subscription_mitm_hosts(sub_claude), ["api.anthropic.com"])
        self.assertNotIn("daily-cloudcode-pa.googleapis.com", sd.subscription_mitm_hosts(sub_claude))
        self.assertFalse(sub_claude["profiles"]["antigravity"]["enabled"])
        # 停用后顶层关闭
        sub_off = norm({
            "enabled": False,
            "profiles": {
                "antigravity": {"enabled": False},
                "claude": {"enabled": True},
                "codex": {"enabled": False},
            },
        })
        self.assertFalse(sub_off["enabled"])
        self.assertEqual(sd.subscription_mitm_hosts(sub_off), [])

        # 仅启用 codex：默认只有 chatgpt.com；手动添加 api.openai.com 后生效
        sub_codex = norm({
            "enabled": True,
            "profiles": {
                "antigravity": {"enabled": False},
                "claude": {"enabled": False},
                "codex": {"enabled": True, "mitm_hosts": ["chatgpt.com", "api.openai.com"]},
            },
        })
        self.assertEqual(sd.subscription_mitm_hosts(sub_codex), ["chatgpt.com", "api.openai.com"])
        sub_codex_default = norm({
            "enabled": True,
            "profiles": {
                "antigravity": {"enabled": False},
                "claude": {"enabled": False},
                "codex": {"enabled": True},
            },
        })
        self.assertEqual(sd.subscription_mitm_hosts(sub_codex_default), ["chatgpt.com"])

        # match_subscription_profile：启用命中 / 未启用返回 None
        all_on = norm({
            "enabled": True,
            "profiles": {
                "antigravity": {"enabled": True},
                "claude": {"enabled": True},
                "codex": {"enabled": True},
            },
        })
        self.assertEqual(
            sd.match_subscription_profile(all_on, "api.anthropic.com")["id"], "claude")
        self.assertEqual(
            sd.match_subscription_profile(all_on, "chatgpt.com")["id"], "codex")
        self.assertEqual(
            sd.match_subscription_profile(all_on, "daily-cloudcode-pa.googleapis.com")["id"],
            "antigravity",
        )
        self.assertIsNone(sd.match_subscription_profile(sub_claude, "chatgpt.com"))
        self.assertIsNone(sd.match_subscription_profile(sub_claude, "api.openai.com"))

    def test_classify_paths_minimal_prefixes(self):
        claude = sd.DEFAULT_SUBSCRIPTION_PROFILES["claude"]
        for p in ("/v1/messages", "/v1/messages?beta=true", "/v1/messages/count_tokens"):
            self.assertEqual(sd.classify_subscription_path(claude, p), "inference", p)
        for p in ("/api/oauth/usage", "/api/claude_code/policy_limits"):
            self.assertEqual(sd.classify_subscription_path(claude, p), "control", p)
        for p in ("/api/claude_code/unknown_write", "/v1/completions"):
            self.assertEqual(sd.classify_subscription_path(claude, p), "other", p)
        codex = sd.DEFAULT_SUBSCRIPTION_PROFILES["codex"]
        for p in ("/backend-api/codex/responses", "/v1/responses"):
            self.assertEqual(sd.classify_subscription_path(codex, p), "inference", p)
        self.assertEqual(
            sd.classify_subscription_path(codex, "/backend-api/wham/usage"), "control")
        self.assertEqual(sd.classify_subscription_path(codex, "/backend-api/unknown"), "other")

    def test_http2_effective_only_forced_off_for_ws_profile(self):
        base = panel.default_config()
        base["http2"] = True
        base["subscription_proxy"]["enabled"] = True
        self.assertTrue(panel._subscription_http2_effective(base))

        claude_cfg = copy.deepcopy(base)
        claude_cfg["subscription_proxy"]["profiles"]["claude"]["enabled"] = True
        self.assertTrue(panel._subscription_http2_effective(claude_cfg))

        codex_cfg = copy.deepcopy(base)
        codex_cfg["subscription_proxy"]["profiles"]["codex"]["enabled"] = True
        self.assertFalse(panel._subscription_http2_effective(codex_cfg))
        sig = panel._subscription_restart_signature(codex_cfg, resolved_url="")
        self.assertEqual(len(sig), 6)
        self.assertIs(sig[-1], False)
        claude_sig = panel._subscription_restart_signature(claude_cfg, resolved_url="")
        self.assertIs(claude_sig[-1], True)


class SubscriptionPipelineAndWsTests(unittest.TestCase):
    """P0-2 WS 早退封堵 + Claude/Codex 订阅管线。"""

    def _setup_sub(self, with_openai=False):
        tmp = _isolate_panel_and_db(self)
        self.addCleanup(self._clear_ws)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        for pid in ("antigravity", "claude", "codex"):
            cfg["subscription_proxy"]["profiles"][pid]["enabled"] = True
        if with_openai:
            cfg["subscription_proxy"]["profiles"]["codex"]["mitm_hosts"].append("api.openai.com")
        cfg["capture_mode"] = "reverse"
        cfg["stream_response"] = True
        cfg["filter_enabled"] = True
        cfg["fail_closed"] = True
        cfg["sensitive"] = {"INTERNAL": ["SECRET_WORD_77"]}
        (tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        tr._SUBSCRIPTION_SIDECAR = True
        tr._maybe_reload(force=True)
        return tmp

    def _clear_ws(self):
        try:
            with tr._WS_LOCK:
                tr._WS_CONNS.clear()
        except Exception:
            pass

    def _flow(self, path, method="POST", host="api.anthropic.com", body=None, headers=None):
        raw = b"" if body is None else json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs = {"content-type": "application/json"}
        if headers:
            hdrs.update(headers)
        return SimpleNamespace(
            request=SimpleNamespace(
                pretty_host=host, host=host, path=path, method=method, scheme="https",
                port=443, headers=hdrs, content=raw,
            ),
            response=None,
            metadata={},
            client_conn=SimpleNamespace(sockname=("127.0.0.1", 5803)),
            id="flow-" + path,
        )

    def _run(self, flow, events):
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))), \
             mock.patch.object(tr, "FAIL_CLOSED", True), \
             mock.patch.object(tr, "FILTER_ENABLED", True), \
             mock.patch.object(tr, "WS_ENABLED", True):
            _drive_request(flow)

    def test_ws_upgrade_on_control_and_readonly_paths_is_blocked_not_bypassed(self):
        self._setup_sub()
        cases = [
            ("api.anthropic.com", "/api/oauth/usage"),   # Claude control_paths
            ("chatgpt.com", "/backend-api/wham/usage"),  # Codex control_paths
            ("chatgpt.com", "/v1/realtime"),             # 非声明 WS 协议路径
            ("chatgpt.com", "/backend-api/ws"),          # 未声明 WS 路径
        ]
        for host, path in cases:
            events = []
            f = self._flow(path, method="GET", host=host, headers={
                "upgrade": "websocket",
                "connection": "Upgrade",
                "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
                "sec-websocket-version": "13",
            })
            self._run(f, events)
            self.assertIsNotNone(f.response, f"{host}{path} 不应提前放行")
            self.assertEqual(f.response.status_code, 403, f"{host}{path}")
            body = json.loads(f.response.content.decode("utf-8"))
            self.assertEqual(body["error"]["code"], "shield_ws_blocked", f"{host}{path}")
            self.assertEqual(body["error"]["reason"], "ws_unsupported_protocol", f"{host}{path}")
            types = [t for t, _ in events]
            self.assertNotIn("BYPASS", types, f"{host}{path} 不得走控制面 BYPASS")
            self.assertNotIn("SKIP", types, f"{host}{path} 不得走只读 SKIP")
            self.assertIn("BLOCK", types, f"{host}{path}")

    def test_ws_declared_codex_path_accepted_and_http2_ws_rejected(self):
        self._setup_sub()
        events = []
        f = self._flow("/backend-api/codex/responses", method="GET", host="chatgpt.com", headers={
            "upgrade": "websocket", "connection": "Upgrade",
        })
        self._run(f, events)
        self.assertIsNone(f.response)
        self.assertTrue(f.metadata.get("shield_ws"))
        self.assertEqual(f.metadata.get("shield_ws_mode"), "responses")
        self.assertEqual(f.metadata.get("shield_upstream"), "codex")
        self.assertEqual(f.metadata.get("shield_subscription_profile"), "codex")

        # RFC 8441 extended CONNECT 仍被明确拒绝（不能绕过逐帧脱敏）
        events2 = []
        f2 = self._flow("/backend-api/codex/responses", method="CONNECT", host="chatgpt.com", headers={
            ":protocol": "websocket",
        })
        self._run(f2, events2)
        self.assertIsNotNone(f2.response)
        self.assertEqual(f2.response.status_code, 403)
        self.assertEqual(
            json.loads(f2.response.content.decode("utf-8"))["error"]["reason"],
            "ws_http2_unsupported",
        )

    def test_claude_and_codex_inference_masked_control_bypass_and_unknown_post(self):
        self._setup_sub()
        # Claude inference
        events = []
        body = {
            "model": "claude-sonnet-4-5",
            "max_tokens": 32,
            "messages": [{"role": "user", "content": "请处理 SECRET_WORD_77 这段内容"}],
        }
        f = self._flow("/v1/messages?beta=true", host="api.anthropic.com", body=body)
        self._run(f, events)
        self.assertNotIn("SECRET_WORD_77", f.request.content.decode("utf-8"))
        mask_evs = [kw for t, kw in events if t == "MASK"]
        self.assertEqual(len(mask_evs), 1)
        self.assertEqual(mask_evs[0]["upstream"], "claude")

        # Claude control GET/POST → BYPASS；未知 GET → SKIP；未知 POST → fail-closed 脱敏
        events.clear()
        f = self._flow("/api/oauth/usage", method="GET", host="api.anthropic.com")
        self._run(f, events)
        self.assertIsNone(f.response)
        self.assertEqual(events[0][0], "BYPASS")
        self.assertEqual(events[0][1]["upstream"], "claude")

        events.clear()
        f = self._flow("/api/claude_code/unknown_get", method="GET", host="api.anthropic.com")
        self._run(f, events)
        self.assertIsNone(f.response)
        self.assertEqual(events[0][1]["reason"], "passthrough_unlisted_path")
        self.assertEqual(events[0][1]["upstream"], "claude")
        self.assertNotIn(events[0][0], ("BYPASS", "MASK"))

        events.clear()
        f = self._flow("/api/claude_code/unknown_write", method="POST", host="api.anthropic.com",
                       body={"payload": "SECRET_WORD_77"})
        self._run(f, events)
        self.assertNotIn("SECRET_WORD_77", f.request.content.decode("utf-8"))
        self.assertNotIn("BYPASS", [t for t, _ in events])
        self.assertIn("MASK", [t for t, _ in events])

        # Codex inference POST（SSE）+ control 放行
        events.clear()
        codex_body = {
            "model": "gpt-5",
            "stream": True,
            "input": [{"role": "user", "content": "请处理 SECRET_WORD_77"}],
        }
        f = self._flow("/backend-api/codex/responses", host="chatgpt.com", body=codex_body)
        self._run(f, events)
        self.assertNotIn("SECRET_WORD_77", f.request.content.decode("utf-8"))
        codex_masks = [kw for t, kw in events if t == "MASK"]
        self.assertEqual(len(codex_masks), 1)
        self.assertEqual(codex_masks[0]["upstream"], "codex")

        events.clear()
        f = self._flow("/backend-api/wham/usage", method="GET", host="chatgpt.com")
        self._run(f, events)
        self.assertIsNone(f.response)
        self.assertEqual(events[0][0], "BYPASS")
        self.assertEqual(events[0][1]["upstream"], "codex")

    def test_claude_and_codex_inference_response_restores_placeholders(self):
        """订阅推理请求打码后，Claude / Codex 形态的响应占位符都能还原为原文。"""
        self._setup_sub()
        cases = [
            (
                "claude", "api.anthropic.com", "/v1/messages?beta=true",
                {"model": "claude-sonnet-4-5", "max_tokens": 32,
                 "messages": [{"role": "user", "content": "请处理 SECRET_WORD_77"}]},
                lambda ph: {"id": "msg_test", "type": "message", "role": "assistant",
                            "content": [{"type": "text", "text": "结果是 " + ph}]},
            ),
            (
                "codex", "chatgpt.com", "/backend-api/codex/responses",
                {"model": "gpt-5", "stream": False,
                 "input": [{"role": "user", "content": "请处理 SECRET_WORD_77"}]},
                lambda ph: {"id": "resp_test", "object": "response",
                            "output": [{"type": "message", "role": "assistant",
                                        "content": [{"type": "output_text", "text": "结果是 " + ph}]}]},
            ),
        ]
        import re
        for upstream, host, path, req_body, make_resp in cases:
            events = []
            f = self._flow(path, host=host, body=req_body)
            self._run(f, events)
            masked_text = f.request.content.decode("utf-8")
            self.assertNotIn("SECRET_WORD_77", masked_text, upstream)
            m = re.search(r"\{\{INTERNAL_[A-Za-z0-9]{6}\}\}", masked_text)
            self.assertIsNotNone(m, masked_text)
            placeholder = m.group(0)
            f.response = SimpleNamespace(
                status_code=200,
                headers={"content-type": "application/json"},
                content=json.dumps(make_resp(placeholder), ensure_ascii=False).encode("utf-8"),
            )
            resp_events = []
            with mock.patch.object(tr, "_maybe_reload", lambda: None), \
                 mock.patch.object(tr, "_emit", lambda typ, **kw: resp_events.append((typ, kw))), \
                 mock.patch.object(tr, "FAIL_CLOSED", True), \
                 mock.patch.object(tr, "FILTER_ENABLED", True), \
                 mock.patch.object(tr, "WS_ENABLED", True):
                asyncio.run(tr.response(f))
            out = f.response.content.decode("utf-8")
            self.assertIn("SECRET_WORD_77", out, upstream)
            self.assertNotIn(placeholder, out, upstream)
            restore_events = [kw for t, kw in resp_events if t == "RESTORE"]
            self.assertTrue(restore_events, upstream)
            self.assertEqual(restore_events[0].get("upstream"), upstream)

    def test_claude_and_codex_inference_sse_restores_placeholders(self):
        """订阅推理走 SSE 流式（Claude / Codex 真实主链路）时占位符跨 chunk 仍能还原。"""
        self._setup_sub()
        cases = [
            (
                "claude", "api.anthropic.com", "/v1/messages?beta=true",
                {"model": "claude-sonnet-4-5", "max_tokens": 32, "stream": True,
                 "messages": [{"role": "user", "content": "请处理 SECRET_WORD_77"}]},
                'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,'
                '"delta":{"type":"text_delta","text":"结果是 __PH__"}}\n\n',
            ),
            (
                "codex", "chatgpt.com", "/backend-api/codex/responses",
                {"model": "gpt-5", "stream": True,
                 "input": [{"role": "user", "content": "请处理 SECRET_WORD_77"}]},
                'event: response.output_text.delta\ndata: {"type":"response.output_text.delta",'
                '"delta":"结果是 __PH__"}\n\n',
            ),
        ]
        import re
        for upstream, host, path, req_body, template in cases:
            events = []
            f = self._flow(path, host=host, body=req_body)
            self._run(f, events)
            masked_text = f.request.content.decode("utf-8")
            m = re.search(r"\{\{INTERNAL_[A-Za-z0-9]{6}\}\}", masked_text)
            self.assertIsNotNone(m, masked_text)
            placeholder = m.group(0)
            sid = f.metadata["session_id"]
            f.response = SimpleNamespace(
                status_code=200,
                headers={"content-type": "text/event-stream"},
                content=b"",
                stream=None,
            )
            raw = template.replace("__PH__", placeholder).encode("utf-8")
            cut = raw.index(placeholder.encode("utf-8")) + 5  # 故意把占位符劈成两半
            resp_events = []
            with mock.patch.object(tr, "_maybe_reload", lambda: None), \
                 mock.patch.object(tr, "_emit", lambda typ, **kw: resp_events.append((typ, kw))), \
                 mock.patch.object(tr, "FAIL_CLOSED", True), \
                 mock.patch.object(tr, "FILTER_ENABLED", True), \
                 mock.patch.object(tr, "WS_ENABLED", True):
                stream = tr._sse_stream_factory(f, sid, host, "POST", path, {})
                acc = ""
                for part in (raw[:cut], raw[cut:]):
                    out = stream(part)
                    if isinstance(out, bytes):
                        acc += out.decode("utf-8")
                    elif out:
                        acc += b"".join(out).decode("utf-8")
                tail = stream(b"")
                if isinstance(tail, bytes):
                    acc += tail.decode("utf-8")
                elif tail:
                    acc += b"".join(tail).decode("utf-8")
            self.assertIn("结果是 SECRET_WORD_77", acc, f"{upstream}: {acc!r}")
            self.assertNotIn(placeholder, acc, upstream)
            restore_events = [kw for t, kw in resp_events if t == "RESTORE"]
            self.assertTrue(restore_events, upstream)
            self.assertEqual(restore_events[0].get("upstream"), upstream)

    def test_tls_clienthello_scoped_to_enabled_profile_hosts(self):
        tmp = self._setup_sub()
        cfg = panel.load_config()
        cfg["subscription_proxy"]["profiles"]["codex"]["enabled"] = False
        (tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        tr._maybe_reload(force=True)

        def _hello(sni):
            data = SimpleNamespace(client_hello=SimpleNamespace(sni=sni))
            tr.tls_clienthello(data)
            return bool(getattr(data, "ignore_connection", False))

        self.assertFalse(_hello("api.anthropic.com"))
        self.assertTrue(_hello("chatgpt.com"))   # codex 已禁用 → 不再 MITM
        self.assertTrue(_hello("claude.ai"))

        cfg["subscription_proxy"]["profiles"]["codex"]["enabled"] = True
        (tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        tr._maybe_reload(force=True)
        self.assertFalse(_hello("chatgpt.com"))
        self.assertFalse(_hello("api.anthropic.com"))


class EnvWrapperAndDetectionTests(unittest.TestCase):
    """D8/D9 env 片段、wrapper 生成与生命周期、漂移/查找。"""

    def test_env_profiles_no_proxy_preserve_inject_all_and_codex_ca(self):
        ca = "C:/tmp dir/combined-ca.pem" if sys.platform == "win32" else "/tmp dir/combined-ca.pem"
        with mock.patch.dict(os.environ, {
            "NO_PROXY": "internal.corp,10.0.0.0/8",
            "no_proxy": "internal.corp,10.0.0.0/8",
        }, clear=False):
            env_agy, snip_agy = panel._build_subscription_env(ca, cli="agy")
            env_claude, snip_claude = panel._build_subscription_env(ca, cli="claude")
            env_codex, snip_codex = panel._build_subscription_env(ca, cli="codex")
            # 兼容历史默认 cli=None
            env_default, _ = panel._build_subscription_env(ca)

        self.assertIn("ALL_PROXY", env_agy)
        self.assertIn("all_proxy", env_agy)
        self.assertEqual(env_default["ALL_PROXY"], env_agy["ALL_PROXY"])
        for env, snip in ((env_claude, snip_claude), (env_codex, snip_codex)):
            self.assertNotIn("ALL_PROXY", env)
            self.assertNotIn("all_proxy", env)
            for shell in ("powershell", "cmd", "bash"):
                self.assertNotIn("ALL_PROXY", snip[shell], shell)
                self.assertNotIn("all_proxy", snip[shell].lower(), shell)

        # NO_PROXY / no_proxy 保留追加，不覆盖企业内网清单
        for env in (env_agy, env_claude, env_codex):
            self.assertTrue(env["NO_PROXY"].startswith("internal.corp,10.0.0.0/8"))
            self.assertIn("127.0.0.1", env["NO_PROXY"])
            self.assertIn("localhost", env["NO_PROXY"])
            self.assertIn("::1", env["NO_PROXY"])
            self.assertTrue(env["no_proxy"].startswith("internal.corp,10.0.0.0/8"))
        self.assertIn('NO_PROXY="${NO_PROXY:+${NO_PROXY},}${no_proxy:+${no_proxy},}127.0.0.1,localhost,::1"', snip_claude["bash"])
        self.assertIn('no_proxy="${no_proxy:+${no_proxy},}${NO_PROXY:+${NO_PROXY},}127.0.0.1,localhost,::1"', snip_claude["bash"])
        self.assertIn("if defined NO_PROXY", snip_claude["cmd"])
        self.assertIn("if ($env:NO_PROXY)", snip_claude["powershell"])
        # env_preview 两侧合并口径须与 Shell 片段一致（POSIX 仅设小写时大写键也不能丢清单）
        for env in (env_agy, env_claude, env_codex):
            self.assertEqual(env["NO_PROXY"], env["no_proxy"])
        if sys.platform != "win32":
            with mock.patch.dict(os.environ, {
                "NO_PROXY": "", "no_proxy": "onlylower.corp",
            }, clear=False):
                env_lower, _ = panel._build_subscription_env(ca, cli="claude")
            self.assertIn("onlylower.corp", env_lower["NO_PROXY"])
            self.assertEqual(env_lower["NO_PROXY"], env_lower["no_proxy"])

        # Codex 额外 CA 环境变量在 env 与三种片段中均存在
        self.assertEqual(env_codex["CODEX_CA_CERTIFICATE"], ca)
        for shell in ("powershell", "cmd", "bash"):
            self.assertIn("CODEX_CA_CERTIFICATE", snip_codex[shell], shell)
        self.assertNotIn("CODEX_CA_CERTIFICATE", env_claude)
        self.assertNotIn("CODEX_CA_CERTIFICATE", env_agy)

    def test_wrapper_file_specs_profiles_no_proxy_and_js_node(self):
        with mock.patch.object(panel, "_subscription_port", return_value=5803):
            ca = "C:/ca/combined-ca.pem" if sys.platform == "win32" else "/ca/combined-ca.pem"
            # claude .exe 目标
            real_claude = "C:/npm/claude.exe" if sys.platform == "win32" else "/usr/bin/claude"
            claude_files = panel._wrapper_file_specs(Path("/tmp/bin"), real_claude, ca, cli="claude")
            claude_sh = claude_files[Path("/tmp/bin/claude")]
            self.assertIn("CLAUDE_PROXY", claude_sh)
            self.assertIn("set -f", claude_sh)
            self.assertIn('__maskit_np="$(', claude_sh)
            self.assertIn('export NO_PROXY="$__maskit_np" no_proxy="$__maskit_np"', claude_sh)
            self.assertNotIn("${NO_PROXY:+${NO_PROXY},}", claude_sh)
            self.assertNotIn("ALL_PROXY", claude_sh)
            self.assertNotIn("all_proxy", claude_sh)

            # codex .js 目标 → 需要 node；缺失时返回 node_not_found
            real_codex_js = "C:/npm/codex.js" if sys.platform == "win32" else "/usr/lib/codex.js"
            with mock.patch.object(panel, "_resolve_node_binary", return_value=""):
                with self.assertRaises(ValueError) as ctx:
                    panel._wrapper_file_specs(Path("/tmp/bin"), real_codex_js, ca, cli="codex")
                self.assertIn("node_not_found", str(ctx.exception))
            node_bin = "C:/node/node.exe" if sys.platform == "win32" else "/usr/bin/node"
            with mock.patch.object(panel, "_resolve_node_binary", return_value=node_bin):
                codex_files = panel._wrapper_file_specs(Path("/tmp/bin"), real_codex_js, ca, cli="codex")
            codex_sh = codex_files[Path("/tmp/bin/codex")]
            self.assertIn("CODEX_PROXY", codex_sh)
            self.assertIn("CODEX_CA_CERTIFICATE", codex_sh)
            self.assertNotIn("ALL_PROXY", codex_sh)
            self.assertIn("exec ", codex_sh)
            self.assertIn("codex.js", codex_sh)

            if sys.platform == "win32":
                claude_cmd = claude_files[Path("/tmp/bin/claude.cmd")]
                self.assertIn("setlocal", claude_cmd)
                self.assertIn("set CLAUDE_REAL=", claude_cmd)
                self.assertNotIn("ALL_PROXY", claude_cmd)
                lines = claude_cmd.splitlines()
                for label in ("np_u_new", "np_u_done", "np_l_new", "np_l_done"):
                    self.assertEqual(sum(1 for ln in lines if ln == ":" + label), 1, label)
                    if label.endswith("_new"):
                        self.assertEqual(sum(1 for ln in lines if ln.endswith("goto :" + label)), 1, label)
                codex_cmd = codex_files[Path("/tmp/bin/codex.cmd")]
                self.assertIn("set CODEX_CA_CERTIFICATE=", codex_cmd)
                self.assertIn("set NODE_EXE=", codex_cmd)
                self.assertIn('"%NODE_EXE%" "%CODEX_REAL%" %*', codex_cmd)

                # PowerShell 同目录 .ps1 封装：保留托管标记、作用域 env、原样 @args 透传
                claude_ps1 = claude_files[Path("/tmp/bin/claude.ps1")]
                self.assertTrue(claude_ps1.startswith("\ufeff"))
                self.assertIn(panel._WRAPPER_MARKER, claude_ps1)
                self.assertIn("$env:CLAUDE_PROXY = $CLAUDE_PROXY", claude_ps1)
                self.assertIn("$env:SSL_CERT_FILE =", claude_ps1)
                self.assertNotIn("ALL_PROXY", claude_ps1)
                self.assertIn("& $CLAUDE_REAL @args", claude_ps1)
                self.assertIn("exit $LASTEXITCODE", claude_ps1)
                codex_ps1 = codex_files[Path("/tmp/bin/codex.ps1")]
                self.assertIn("$env:CODEX_CA_CERTIFICATE =", codex_ps1)
                self.assertIn("& $nodeBin $CODEX_REAL @args", codex_ps1)
                self.assertIn("$env:NO_PROXY = $np", codex_ps1)

            # .cmd 目标使用 call
            if sys.platform == "win32":
                shim = "C:/npm/claude.cmd"
                files = panel._wrapper_file_specs(Path("/tmp/bin"), shim, ca, cli="claude")
                cmd_text = files[Path("/tmp/bin/claude.cmd")]
                self.assertIn('call "%CLAUDE_REAL%" %*', cmd_text)

    def test_cmd_snippet_and_wrapper_preserve_no_proxy_special_chars(self):
        if sys.platform != "win32":
            self.skipTest("Windows cmd specific")
        tmp = _isolate_panel_and_db(self)
        with mock.patch.object(panel, "_subscription_port", return_value=5803):
            _env, snippets = panel._build_subscription_env(tmp / "ca.pem", cli="claude")
        snippet = snippets["cmd"].replace(
            "__MASKIT_CLI__",
            "echo CLI_RAN & echo HP=!HTTP_PROXY! & echo NP=!NO_PROXY!",
        )
        batch = tmp / "run_snippet.cmd"
        batch.write_text(
            '@echo off\r\nset "NO_PROXY=legacy (corp),a&b,10.0.0.0/8"\r\n'
            + snippet + "\r\n",
            encoding="ascii", newline="",
        )
        child_env = {k: v for k, v in os.environ.items() if k.lower() != "no_proxy"}
        r = subprocess.run(
            ["cmd.exe", "/d", "/c", str(batch)],
            capture_output=True, text=True, timeout=20, env=child_env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("CLI_RAN", r.stdout)
        self.assertIn("HP=http://127.0.0.1:5803", r.stdout)
        self.assertIn(
            "NP=legacy (corp),a&b,10.0.0.0/8,127.0.0.1,localhost,::1",
            r.stdout,
        )

        # 生成 wrapper 也须保留带 & / 括号 / 空格的 NO_PROXY，并正确透传含 ! 的参数，
        # 且目标路径/CA 路径含 & 与括号时仍能定位并启动。
        special = tmp / "dir & (x)"
        special.mkdir(parents=True)
        probe = tmp / "probe.py"
        probe.write_text(
            "import json,os,sys\n"
            "print(json.dumps({'argv':sys.argv[1:],'NP':os.environ.get('NO_PROXY'),"
            "'CA':os.environ.get('SSL_CERT_FILE'),'HP':os.environ.get('HTTPS_PROXY')}))\n",
            encoding="utf-8",
        )
        real = special / "fake cli.cmd"
        real.write_text(
            f'@echo off\r\n"{sys.executable}" "{probe}" %*\r\nexit /b %ERRORLEVEL%\r\n',
            encoding="ascii",
        )
        out = tmp / "bin"
        out.mkdir()
        specs = panel._wrapper_file_specs(out, real, tmp / "ca & (x)" / "ca.pem", cli="claude")
        for p, c in specs.items():
            p.write_text(c, encoding="utf-8", newline="")
        child_env["NO_PROXY"] = "legacy (corp),a&b,10.0.0.0/8"
        r2 = subprocess.run(
            ["cmd.exe", "/d", "/c", str(out / "claude.cmd"), "hello world", "bang!here"],
            capture_output=True, text=True, timeout=20, env=child_env,
        )
        self.assertEqual(r2.returncode, 0, r2.stderr)
        payload = json.loads(r2.stdout.strip().splitlines()[-1])
        self.assertEqual(payload["argv"], ["hello world", "bang!here"])
        self.assertEqual(
            payload["NP"],
            "legacy (corp),a&b,10.0.0.0/8,127.0.0.1,localhost,::1",
        )
        self.assertEqual(payload["CA"], str(tmp / "ca & (x)" / "ca.pem"))
        self.assertEqual(payload["HP"], "http://127.0.0.1:5803")

    def test_install_uninstall_lifecycle_three_clis_with_backup(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        native_dir = tmp / "native"
        native_dir.mkdir(parents=True, exist_ok=True)
        ca_info = {"path": str(tmp / "combined-ca.pem"), "sha256": "0" * 64, "size": 1}

        for cli in ("agy", "claude", "codex"):
            real_exe = native_dir / (f"{cli}.exe" if sys.platform == "win32" else cli)
            real_exe.write_bytes(b"fake-native")
            with mock.patch.object(panel.Path, "home", return_value=fake_home), \
                 mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
                 mock.patch.object(panel, "_emit_log", lambda _m: None):
                target = panel._default_wrapper_dir()
                target.mkdir(parents=True, exist_ok=True)
                unmanaged = target / (panel._SUBSCRIPTION_CLI_SPECS[cli]["cmd_name"]
                                      if sys.platform == "win32" else cli)
                unmanaged.write_text("custom-unmanaged", encoding="utf-8")
                payload, code = panel._install_cli_wrapper(cli, target, overwrite=False, ca_info=ca_info)
                self.assertEqual(code, 409, cli)
                self.assertEqual(payload["error"], "existing_unmanaged_wrapper", cli)

                payload, code = panel._install_cli_wrapper(cli, target, overwrite=True, ca_info=ca_info)
                self.assertEqual(code, 200, cli)
                self.assertTrue(payload["ok"], cli)
                self.assertIn(panel._WRAPPER_MARKER, unmanaged.read_text(encoding="utf-8"))
                bak = target / (unmanaged.name + ".maskit.bak")
                self.assertTrue(bak.is_file(), cli)
                self.assertEqual(bak.read_text(encoding="utf-8"), "custom-unmanaged", cli)
                st = panel._subscription_cli_status(cli, target)
                self.assertTrue(st["installed"], cli)

                payload, code = panel._uninstall_cli_wrapper(cli, target)
                self.assertEqual(code, 200, cli)
                self.assertTrue(payload["restored"], cli)
                self.assertEqual(unmanaged.read_text(encoding="utf-8"), "custom-unmanaged", cli)
                self.assertFalse(bak.exists(), cli)
                self.assertFalse(panel._subscription_cli_status(cli, target)["installed"], cli)

    def test_custom_target_dir_status_and_uninstall_cleanup(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        real_exe = tmp / "native" / ("claude.exe" if sys.platform == "win32" else "claude")
        real_exe.parent.mkdir(parents=True, exist_ok=True)
        real_exe.write_bytes(b"fake-native")
        ca_info = {"path": str(tmp / "combined-ca.pem"), "sha256": "0" * 64, "size": 1}
        with mock.patch.object(panel.Path, "home", return_value=fake_home), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            custom = fake_home / "scripts"
            payload, code = panel._install_cli_wrapper(
                "claude", custom, overwrite=True, ca_info=ca_info)
            self.assertEqual(code, 200, payload)
            # 未显式传目录时，状态应回读登记表中记录的自定义目录
            st = panel._subscription_cli_status("claude")
            self.assertEqual(Path(st["target_dir"]), custom)
            self.assertTrue(st["installed"])
            self.assertFalse(st["wrapper_tampered"])
            # 停用时即使只给默认目录，也必须清理登记表中记录的自定义目录
            payload_u, code_u = panel._uninstall_cli_wrapper(
                "claude", panel._default_wrapper_dir())
            self.assertEqual(code_u, 200, payload_u)
            for name in panel._expected_wrapper_names("claude"):
                self.assertFalse((custom / name).exists(), name)
            self.assertFalse(panel._subscription_cli_status("claude")["installed"])

    def test_drift_detection_tampered_and_target_missing(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        real_exe = tmp / "native" / ("claude.exe" if sys.platform == "win32" else "claude")
        real_exe.parent.mkdir(parents=True, exist_ok=True)
        real_exe.write_bytes(b"fake-native")
        ca_info = {"path": str(tmp / "combined-ca.pem"), "sha256": "0" * 64, "size": 1}
        with mock.patch.object(panel.Path, "home", return_value=fake_home), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            target = panel._default_wrapper_dir()
            payload, code = panel._install_cli_wrapper("claude", target, overwrite=True, ca_info=ca_info)
            self.assertEqual(code, 200, payload)
            st = panel._subscription_cli_status("claude", target)
            self.assertFalse(st["wrapper_tampered"])
            self.assertFalse(st["target_missing"])
            # CLI 自动更新覆盖托管封装（marker 丢失）→ wrapper_tampered
            (target / "claude").write_text("#!/bin/sh\necho replaced-by-updater\n", encoding="utf-8")
            st2 = panel._subscription_cli_status("claude", target)
            self.assertTrue(st2["wrapper_tampered"])
            self.assertFalse(st2["installed"])
            # 原生目标被升级迁移 → target_missing
            real_exe.unlink()
            st3 = panel._subscription_cli_status("claude", target)
            self.assertTrue(st3["target_missing"])

    def test_wrapper_dir_and_legacy_posix(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(panel.Path, "home", return_value=fake_home):
            default = panel._default_wrapper_dir()
            if sys.platform == "win32":
                self.assertEqual(default, fake_home / "bin")
                self.assertIsNone(panel._legacy_wrapper_dir("agy"))
                return
            self.assertEqual(default, fake_home / ".maskit" / "bin")
            self.assertEqual(panel._legacy_wrapper_dir("agy"), fake_home / ".local" / "bin")
            self.assertIsNone(panel._legacy_wrapper_dir("claude"))

            # 旧 ~/.local/bin/agy 托管封装仍被识别，并可通过停用卸载清理
            legacy_dir = fake_home / ".local" / "bin"
            legacy_dir.mkdir(parents=True, exist_ok=True)
            legacy_file = legacy_dir / "agy"
            legacy_file.write_text(f"#!/usr/bin/env bash\n# {panel._WRAPPER_MARKER}\n", encoding="utf-8")
            real_bin = tmp / "native" / "agy"
            real_bin.parent.mkdir(parents=True, exist_ok=True)
            real_bin.write_text("#!/bin/sh\necho real\n", encoding="utf-8")
            with mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_bin)), \
                 mock.patch.object(panel, "_emit_log", lambda _m: None):
                st = panel._subscription_cli_status("agy")
                self.assertEqual(Path(st["target_dir"]), legacy_dir)
                self.assertTrue(st["installed"])
                payload, code = panel._uninstall_cli_wrapper("agy", default)
                self.assertEqual(code, 200, payload)
                self.assertFalse(legacy_file.exists())

    def test_find_real_cli_and_path_priority(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        native_dir = tmp / "native"
        native_dir.mkdir(parents=True, exist_ok=True)
        wrapper_dir = fake_home / "wrapper_bin"
        wrapper_dir.mkdir(parents=True, exist_ok=True)

        if sys.platform == "win32":
            appdata = tmp / "appdata"
            npm_root = appdata / "npm"
            claude_pkg = npm_root / "node_modules" / "@anthropic-ai" / "claude-code" / "bin"
            claude_pkg.mkdir(parents=True, exist_ok=True)
            claude_exe = claude_pkg / "claude.exe"
            claude_exe.write_bytes(b"MZ-claude")
            (npm_root / "claude.cmd").write_text(
                '@ECHO off\r\n"%~dp0\\node_modules\\@anthropic-ai\\claude-code\\bin\\claude.exe" %*\r\n',
                encoding="utf-8",
            )
            env = {
                "PATH": os.pathsep.join([str(npm_root), str(native_dir), str(wrapper_dir)]),
                "APPDATA": str(appdata),
                "LOCALAPPDATA": str(tmp / "localappdata"),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                found = panel._find_real_cli_binary("claude", skip_dirs=(wrapper_dir,))
                self.assertEqual(Path(found), claude_exe.resolve())

                # Codex：优先 bin/codex.js（需 node），无 node 时回退 hoisted 原生 exe
                codex_js = npm_root / "node_modules" / "@openai" / "codex" / "bin" / "codex.js"
                codex_js.parent.mkdir(parents=True, exist_ok=True)
                codex_js.write_text("// codex entry\n", encoding="utf-8")
                with mock.patch.object(panel, "_resolve_node_binary", return_value="C:/node/node.exe"):
                    found_codex = panel._find_real_cli_binary("codex", skip_dirs=(wrapper_dir,))
                self.assertEqual(Path(found_codex), codex_js.resolve())
                codex_js.unlink()
                hoisted = (npm_root / "node_modules" / "@openai" / "codex-win32-x64" / "vendor"
                           / "x86_64-pc-windows-msvc" / "bin" / "codex.exe")
                hoisted.parent.mkdir(parents=True, exist_ok=True)
                hoisted.write_bytes(b"MZ-codex")
                with mock.patch.object(panel, "_resolve_node_binary", return_value=""):
                    found_hoisted = panel._find_real_cli_binary("codex", skip_dirs=(wrapper_dir,))
                self.assertEqual(Path(found_hoisted), hoisted.resolve())

            # PATH 优先级与 System PATH 压制（native claude.exe 位于系统级 PATH）
            (native_dir / "claude.exe").write_bytes(b"MZ-native")
            with mock.patch.dict(os.environ, {
                "PATH": os.pathsep.join([str(wrapper_dir), str(native_dir)]),
            }, clear=False), \
                 mock.patch.object(panel, "_windows_system_path_entries", return_value=[str(native_dir)]):
                info = panel._path_priority_info(wrapper_dir, str(claude_exe), cli="claude")
                self.assertTrue(info["wrapper_in_path"])
                self.assertTrue(info["precedes_native"])
                self.assertEqual(info["native_shim_dir"], str(native_dir))
                self.assertTrue(info["native_in_system_path"])

            with mock.patch.dict(os.environ, {
                "PATH": os.pathsep.join([str(native_dir), str(wrapper_dir)]),
            }, clear=False), \
                 mock.patch.object(panel, "_windows_system_path_entries", return_value=[]):
                info2 = panel._path_priority_info(wrapper_dir, str(claude_exe), cli="claude")
                self.assertFalse(info2["precedes_native"])
                self.assertFalse(info2["native_in_system_path"])
        else:
            # POSIX：~/.local/bin/claude 不被 ~/.maskit/bin 托管目录误跳过
            local_claude = fake_home / ".local" / "bin" / "claude"
            local_claude.parent.mkdir(parents=True, exist_ok=True)
            local_claude.write_text("#!/bin/sh\necho real\n", encoding="utf-8")
            wrapper_file = wrapper_dir / "claude"
            wrapper_file.write_text(f"#!/usr/bin/env bash\n# {panel._WRAPPER_MARKER}\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {
                "PATH": os.pathsep.join([str(wrapper_dir), str(local_claude.parent)]),
            }, clear=False):
                found = panel._find_real_cli_binary("claude", skip_dirs=(wrapper_dir,))
                self.assertEqual(Path(found), local_claude.resolve())
                info = panel._path_priority_info(wrapper_dir, str(local_claude), cli="claude")
                self.assertTrue(info["wrapper_in_path"])
                # 封装目录排在原生 claude 之前，应当压制原生入口
                self.assertTrue(info["precedes_native"])
                self.assertFalse(info["native_in_system_path"])
            with mock.patch.dict(os.environ, {
                "PATH": os.pathsep.join([str(local_claude.parent), str(wrapper_dir)]),
            }, clear=False):
                info2 = panel._path_priority_info(wrapper_dir, str(local_claude), cli="claude")
                self.assertTrue(info2["wrapper_in_path"])
                self.assertFalse(info2["precedes_native"])
                self.assertFalse(info2["native_in_system_path"])

    def test_ps1_wrapper_preserves_quotes_and_multiline_in_pwsh(self):
        if sys.platform != "win32":
            self.skipTest("Windows PowerShell wrapper specific")
        import base64
        pwsh = None
        for cand in ("pwsh.exe", "pwsh"):
            try:
                r = subprocess.run([cand, "-NoProfile", "-NonInteractive", "-Command", "$PSVersionTable.PSVersion.Major"],
                                   capture_output=True, text=True, timeout=15)
                if r.returncode == 0:
                    pwsh = cand
                    break
            except Exception:
                continue
        if not pwsh:
            self.skipTest("pwsh not available")
        tmp = _isolate_panel_and_db(self)
        out = tmp / "bin"
        out.mkdir()
        specs = panel._wrapper_file_specs(out, sys.executable, tmp / "ca.pem", cli="claude")
        for p, c in specs.items():
            p.write_text(c, encoding="utf-8", newline="")
        prompt = 'a & b | c < d > e ^ f ! g 100% "双引号" \'单引号\'\n第二行'
        driver = tmp / "drive.ps1"
        code = "import sys,json;print(json.dumps(sys.argv[1:], ensure_ascii=True))"
        driver.write_text(
            "\ufeff$ErrorActionPreference = 'Stop'\r\n"
            f"$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base64.b64encode(prompt.encode()).decode()}'))\r\n"
            f"$code = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{base64.b64encode(code.encode()).decode()}'))\r\n"
            f"$env:PATH = '{out}' + [IO.Path]::PathSeparator + $env:PATH\r\n"
            "& claude -c $code $p\r\n"
            "exit $LASTEXITCODE\r\n",
            encoding="utf-8", newline="",
        )
        r = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", str(driver)],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        self.assertTrue(lines, r.stdout + r.stderr)
        self.assertEqual(json.loads(lines[-1]), [prompt])

    def test_ps1_legacy_agy_wrapper_and_tamper_detection(self):
        if sys.platform != "win32":
            self.skipTest("Windows wrapper specific")
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        target = fake_home / "bin"
        target.mkdir(parents=True)
        real_exe = tmp / "native" / "agy.exe"
        real_exe.parent.mkdir(parents=True)
        real_exe.write_bytes(b"fake-native")
        # 旧版仅含 POSIX + .cmd 的托管封装（无 .ps1）必须继续识别为已安装且不报漂移
        (target / "agy").write_text("#!/bin/sh\n# " + panel._WRAPPER_MARKER + "\n", encoding="utf-8")
        (target / "agy.cmd").write_text("@echo off\r\nrem " + panel._WRAPPER_MARKER + "\r\n", encoding="utf-8")
        with mock.patch.object(panel.Path, "home", return_value=fake_home), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            st = panel._subscription_cli_status("agy", target)
            self.assertTrue(st["installed"])
            self.assertFalse(st["wrapper_tampered"])
            self.assertFalse(st["files"]["agy.ps1"]["exists"])
            # 重新安装会补齐 .ps1 并登记；此后 .ps1 被删/篡改必须判定漂移
            payload, code = panel._install_cli_wrapper("agy", target, overwrite=True, ca_info={
                "path": str(tmp / "ca.pem"), "sha256": "0" * 64, "size": 1})
            self.assertEqual(code, 200, payload)
            self.assertTrue((target / "agy.ps1").is_file())
            (target / "agy.ps1").unlink()
            st2 = panel._subscription_cli_status("agy", target)
            self.assertTrue(st2["wrapper_tampered"])
            self.assertFalse(st2["installed"])
            # 非托管同名 .ps1 抢跑也不得视为已安装
            (target / "agy.ps1").write_text("Write-Output hijacked\r\n", encoding="utf-8")
            st3 = panel._subscription_cli_status("agy", target)
            self.assertTrue(st3["wrapper_tampered"])
            self.assertFalse(st3["installed"])

    def test_profiles_payload_scoped_env_verify_args_and_ps_function(self):
        tmp = _isolate_panel_and_db(self)
        comb = tmp / "combined-ca.pem"
        sub = sd.normalize_subscription_proxy_config({
            "enabled": True,
            "profiles": {"claude": {"enabled": True}, "codex": {"enabled": True}},
        })
        with mock.patch.object(panel, "_find_real_cli_binary", return_value=None):
            profiles, wrappers = panel._subscription_profiles_payload(sub, comb, include_env=True)
        by_id = {p["id"]: p for p in profiles}
        self.assertEqual(set(by_id), {"antigravity", "claude", "codex"})
        self.assertEqual(set(wrappers), {"agy", "claude", "codex"})
        self.assertEqual(by_id["claude"]["verify_args"], ["-p", "{prompt}"])
        self.assertEqual(by_id["codex"]["verify_args"], ["exec", "{prompt}"])
        self.assertEqual(by_id["antigravity"]["verify_args"], ["-p", "{prompt}"])
        self.assertFalse(by_id["claude"]["inject_all_proxy"])
        self.assertFalse(by_id["codex"]["inject_all_proxy"])
        self.assertTrue(by_id["antigravity"]["inject_all_proxy"])
        self.assertNotIn("ALL_PROXY", by_id["claude"]["env_preview"])
        self.assertNotIn("ALL_PROXY", by_id["codex"]["env_preview"])
        self.assertIn("ALL_PROXY", by_id["antigravity"]["env_preview"])
        self.assertEqual(by_id["codex"]["env_preview"]["CODEX_CA_CERTIFICATE"], str(comb))
        self.assertIn("CODEX_CA_CERTIFICATE", by_id["codex"]["snippets"]["bash"])
        self.assertNotIn("CODEX_CA_CERTIFICATE", by_id["claude"]["snippets"]["bash"])
        if sys.platform == "win32":
            for pid in ("antigravity", "claude", "codex"):
                self.assertIn("powershell_function", by_id[pid]["snippets"], pid)
            self.assertIn("claude.ps1", by_id["claude"]["snippets"]["powershell_function"])


class RiskAckApiTests(unittest.TestCase):
    """D7 五入口风险确认收口与配置回滚条件剥离。"""

    def _prepare_api(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        native_dir = tmp / "native"
        native_dir.mkdir(parents=True, exist_ok=True)
        bins = {}
        for cli in ("agy", "claude", "codex"):
            p = native_dir / (f"{cli}.exe" if sys.platform == "win32" else cli)
            p.write_bytes(b"fake-native")
            bins[cli] = str(p)
        panel.CA_CERT.write_text(
            "-----BEGIN CERTIFICATE-----\nTEST_RISK_ACK_CA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(mock.patch.object(panel.Path, "home", return_value=fake_home))
        stack.enter_context(mock.patch.object(panel, "_emit_log", lambda _m: None))
        stack.enter_context(mock.patch.object(panel, "_ensure_ca_cert", return_value=(True, "")))
        stack.enter_context(mock.patch.object(panel, "_probe_tcp_reachable", return_value=True))
        stack.enter_context(mock.patch.object(panel, "_schedule_restart_for_ports", return_value=False))
        stack.enter_context(mock.patch.object(
            panel, "_find_real_cli_binary", side_effect=lambda cli="agy", skip_dirs=(): bins.get(cli)))
        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}
        return tmp, fake_home, bins, client, hdrs

    def test_status_and_toggle_ack_gate_and_cold_start(self):
        tmp, fake_home, bins, client, hdrs = self._prepare_api()
        st = client.get("/api/subscription/status", headers={"X-Shield-Token": panel.API_TOKEN}).get_json()
        self.assertEqual(st["risk_ack_version"], sd.SUBSCRIPTION_RISK_ACK_VERSION)
        self.assertEqual([p["id"] for p in st["profiles"]], ["antigravity", "claude", "codex"])
        for p in st["profiles"]:
            self.assertFalse(p["enabled"])
            self.assertFalse(p["active"])

        # 缺省 / 旧版本 / bool / 字符串 / float 一律 400 risk_ack_required，且无任何副作用
        bad_acks = [None, 0, 2, True, False, "1", 1.0]
        for ack in bad_acks:
            body = {"profile_id": "claude", "enabled": True, "confirm": True}
            if ack is not None:
                body["risk_ack_version"] = ack
            r = client.post("/api/subscription/toggle", headers=hdrs, json=body)
            self.assertEqual(r.status_code, 400, repr(ack))
            self.assertEqual(r.get_json()["error"], "risk_ack_required", repr(ack))
        self.assertFalse(panel.load_config()["subscription_proxy"]["enabled"])
        self.assertEqual(self._subscription_sync_calls, [])
        self.assertIsNone(panel._subscription["p"])
        wrapper_dir = panel._default_wrapper_dir()
        self.assertFalse((wrapper_dir / "claude").exists())
        if sys.platform == "win32":
            self.assertFalse((wrapper_dir / "claude.cmd").exists())

        # 正确 ack → 200，仅 claude 启用，不激活 agy，写 risk_acks
        r = client.post("/api/subscription/toggle", headers=hdrs, json={
            "profile_id": "claude", "enabled": True, "confirm": True, "risk_ack_version": 1,
        })
        self.assertEqual(r.status_code, 200, r.get_json())
        d = r.get_json()
        self.assertTrue(d["ok"])
        self.assertEqual(d["wrapper_state"], "installed")
        cfg = panel.load_config()
        sub = cfg["subscription_proxy"]
        self.assertTrue(sub["enabled"])
        self.assertTrue(sub["profiles"]["claude"]["enabled"])
        self.assertFalse(sub["profiles"]["antigravity"]["enabled"])
        self.assertFalse(sub["profiles"]["codex"]["enabled"])
        ack = sub["risk_acks"]["claude"]
        self.assertEqual(ack["version"], 1)
        self.assertIsInstance(ack["at"], int)
        self.assertGreater(ack["at"], 0)
        self.assertEqual(sd.subscription_mitm_hosts(sub), ["api.anthropic.com"])

        # 停用不要求 risk_ack_version
        r_off = client.post("/api/subscription/toggle", headers=hdrs, json={
            "profile_id": "claude", "enabled": False, "confirm": True,
        })
        self.assertEqual(r_off.status_code, 200)
        cfg2 = panel.load_config()
        self.assertFalse(cfg2["subscription_proxy"]["enabled"])
        for pid in ("antigravity", "claude", "codex"):
            self.assertFalse(cfg2["subscription_proxy"]["profiles"][pid]["enabled"], pid)
        self.assertIn("claude", cfg2["subscription_proxy"]["risk_acks"])

    def test_config_and_patch_gate_enabling_transitions(self):
        tmp, fake_home, bins, client, hdrs = self._prepare_api()
        cfg = panel.default_config()
        sub_cfg = cfg["subscription_proxy"]
        sub_cfg["enabled"] = True
        sub_cfg["profiles"]["claude"]["enabled"] = True
        r = client.post("/api/config", headers=hdrs, json=cfg)
        self.assertEqual(r.status_code, 400, r.get_json())
        self.assertEqual(r.get_json()["error"], "risk_ack_required")
        self.assertFalse(panel.load_config()["subscription_proxy"]["enabled"])

        # 仅顶层 False→True 也拒绝
        cfg_top = panel.default_config()
        cfg_top["subscription_proxy"]["enabled"] = True
        r_top = client.post("/api/config", headers=hdrs, json=cfg_top)
        self.assertEqual(r_top.status_code, 400, r_top.get_json())
        self.assertEqual(r_top.get_json()["error"], "risk_ack_required")

        # /api/config/patch set 顶层
        r_patch = client.post("/api/config/patch", headers=hdrs, json={
            "key": "subscription_proxy", "op": "set", "path": ["enabled"], "value": True,
        })
        self.assertEqual(r_patch.status_code, 400, r_patch.get_json())
        self.assertEqual(r_patch.get_json()["error"], "risk_ack_required")

        # 顶层已启用（全部 profile false）时，patch set/merge 单个 profile false→true 拒绝
        saved = panel.default_config()
        saved["subscription_proxy"]["enabled"] = True
        with mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel.save_config(saved)
        self.assertTrue(panel.load_config()["subscription_proxy"]["enabled"])
        r_set = client.post("/api/config/patch", headers=hdrs, json={
            "key": "subscription_proxy", "op": "set",
            "path": ["profiles", "claude", "enabled"], "value": True,
        })
        self.assertEqual(r_set.status_code, 400, r_set.get_json())
        self.assertEqual(r_set.get_json()["error"], "risk_ack_required")
        r_merge = client.post("/api/config/patch", headers=hdrs, json={
            "key": "subscription_proxy", "op": "merge", "path": ["profiles"],
            "value": {"codex": {"enabled": True}},
        })
        self.assertEqual(r_merge.status_code, 400, r_merge.get_json())
        self.assertEqual(r_merge.get_json()["error"], "risk_ack_required")
        after = panel.load_config()["subscription_proxy"]
        self.assertFalse(after["profiles"]["claude"]["enabled"])
        self.assertFalse(after["profiles"]["codex"]["enabled"])

    def test_wrapper_ack_and_restore_strips_enabled_state_conditionally(self):
        tmp, fake_home, bins, client, hdrs = self._prepare_api()
        # wrapper install 必须带严格 ack；uninstall 不要求
        for ack in (None, True, "1", 0):
            body = {"action": "install", "confirm": True, "cli": "codex"}
            if ack is not None:
                body["risk_ack_version"] = ack
            r = client.post("/api/subscription/wrapper", headers=hdrs, json=body)
            self.assertEqual(r.status_code, 400, repr(ack))
            self.assertEqual(r.get_json()["error"], "risk_ack_required", repr(ack))
        r_inst = client.post("/api/subscription/wrapper", headers=hdrs, json={
            "action": "install", "confirm": True, "cli": "codex", "risk_ack_version": 1,
        })
        self.assertEqual(r_inst.status_code, 200, r_inst.get_json())
        r_uninst = client.post("/api/subscription/wrapper", headers=hdrs, json={
            "action": "uninstall", "confirm": True, "cli": "codex",
        })
        self.assertEqual(r_uninst.status_code, 200, r_uninst.get_json())

        # 备份 1：含启用态 + risk_acks → 恢复后强制全停用、条件告警、保留 risk_acks
        bak_on = panel.default_config()
        bak_on["subscription_proxy"]["enabled"] = True
        bak_on["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        bak_on["subscription_proxy"]["profiles"]["claude"]["enabled"] = True
        bak_on["subscription_proxy"]["risk_acks"] = {"claude": {"version": 1, "at": 123}}
        (tmp / "config.json.bak-20260101-000001").write_text(
            json.dumps(bak_on, ensure_ascii=False), encoding="utf-8")
        r_on = client.post("/api/config/restore", headers=hdrs, json={"file": "config.json.bak-20260101-000001"})
        self.assertEqual(r_on.status_code, 200, r_on.get_json())
        d_on = r_on.get_json()
        self.assertTrue(d_on["ok"])
        restored_sub = d_on["config"]["subscription_proxy"]
        self.assertFalse(restored_sub["enabled"])
        for pid in ("antigravity", "claude", "codex"):
            self.assertFalse(restored_sub["profiles"][pid]["enabled"], pid)
        self.assertEqual(restored_sub["risk_acks"], {"claude": {"version": 1, "at": 123}})
        self.assertTrue(any("已停用 CLI 代理接入" in w for w in d_on["warnings"]), d_on["warnings"])
        self.assertIsNone(panel._subscription["p"])
        self.assertTrue(self._subscription_sync_calls)
        self.assertFalse(self._subscription_sync_calls[-1]["subscription_proxy"]["enabled"])

        # 随后经 toggle 带 ack 才可重新启用
        r_reenable = client.post("/api/subscription/toggle", headers=hdrs, json={
            "profile_id": "claude", "enabled": True, "confirm": True, "risk_ack_version": 1,
        })
        self.assertEqual(r_reenable.status_code, 200, r_reenable.get_json())
        self.assertTrue(panel.load_config()["subscription_proxy"]["profiles"]["claude"]["enabled"])

        # 备份 2：本来全停用的普通备份 → 无多余停用告警
        bak_off = panel.default_config()
        bak_off["session_ttl"] = 777
        (tmp / "config.json.bak-20260101-000002").write_text(
            json.dumps(bak_off, ensure_ascii=False), encoding="utf-8")
        r_off = client.post("/api/config/restore", headers=hdrs, json={"file": "config.json.bak-20260101-000002"})
        self.assertEqual(r_off.status_code, 200, r_off.get_json())
        d_off = r_off.get_json()
        self.assertFalse(any("已停用 CLI 代理接入" in w for w in d_off["warnings"]), d_off["warnings"])
        self.assertEqual(d_off["config"]["session_ttl"], 777)
        self.assertFalse(d_off["config"]["subscription_proxy"]["enabled"])

        # 备份 3：顶层关闭但旧模板 profile 显式 true → 仍按原有启用态剥离并给出告警
        bak_legacy = panel.default_config()
        bak_legacy["subscription_proxy"]["enabled"] = False
        bak_legacy["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        (tmp / "config.json.bak-20260101-000003").write_text(
            json.dumps(bak_legacy, ensure_ascii=False), encoding="utf-8")
        r_legacy = client.post(
            "/api/config/restore", headers=hdrs,
            json={"file": "config.json.bak-20260101-000003"})
        self.assertEqual(r_legacy.status_code, 200, r_legacy.get_json())
        d_legacy = r_legacy.get_json()
        self.assertFalse(d_legacy["config"]["subscription_proxy"]["enabled"])
        self.assertFalse(d_legacy["config"]["subscription_proxy"]["profiles"]["antigravity"]["enabled"])
        self.assertTrue(any("已停用 CLI 代理接入" in w for w in d_legacy["warnings"]), d_legacy["warnings"])


if __name__ == "__main__":
    unittest.main()
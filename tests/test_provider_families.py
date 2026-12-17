"""Provider-family protocol coverage: Gemini, Responses extras, domestic SSE.

这些用例只调用透明层的纯函数（_sse_text_slots / _restore_sse_body /
_restore_sse_data），不启动 mitmproxy，也不访问网络。
"""
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
import transparent as tr


TOKEN = "{" + "{NAME_bcdfgh" + "}" + "}"
ORIGINAL = "Alice Example"


def sse(*events):
    return ("\n\n".join("data: " + json.dumps(e, ensure_ascii=False) for e in events)
            + "\n\n").encode("utf-8")


class ProviderFamilyTests(unittest.TestCase):
    def setUp(self):
        patchers = [
            mock.patch.object(tr, "sessions", {}),
            mock.patch.object(tr, "_RECENT_FWD", {}),
            mock.patch.object(tr, "_RECENT_REV", {}),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)
        self.sid = "provider-family-test"
        tr._new_session(self.sid)
        tr.sessions[self.sid]["fwd"][ORIGINAL] = TOKEN
        tr.sessions[self.sid]["rev"][TOKEN] = ORIGINAL

    def restore_body(self, raw):
        return tr._restore_sse_body(raw, self.sid).decode("utf-8")

    def test_default_routes_include_gemini_public_api(self):
        old = (tr.CAPTURE_MODE, tr.TARGET_DOMAINS, tr.API_PATHS)
        tr.CAPTURE_MODE = "explicit"
        tr.TARGET_DOMAINS = list(tr.DEFAULT_DOMAINS)
        tr.API_PATHS = list(tr.DEFAULT_PATHS)
        try:
            self.assertTrue(tr.is_target(
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.5-flash:streamGenerateContent"))
            self.assertTrue(tr.is_target(
                "generativelanguage.googleapis.com",
                "/v1beta/models/gemini-2.5-pro:generateContent"))
            self.assertTrue(tr.is_target(
                "generativelanguage.googleapis.com",
                "/v1beta/openai/chat/completions"))
            self.assertTrue(tr.is_target(
                "api.anthropic.com", "/v1/messages/count_tokens"))
            self.assertTrue(tr.is_target(
                "api.openai.com", "/v1/threads/thread_123/runs"))
            self.assertTrue(tr.is_target(
                "api.openai.com", "/v1/assistants"))
        finally:
            tr.CAPTURE_MODE, tr.TARGET_DOMAINS, tr.API_PATHS = old

    def test_gemini_candidates_split_across_chunks_restore(self):
        raw = sse(
            {"candidates": [{"content": {"parts": [{"text": TOKEN[:7]}]}}]},
            {"candidates": [{"content": {"parts": [{"text": TOKEN[7:]}]}}]},
            {"candidates": [{"content": {"parts": [{"text": " done"}]},
                             "finishReason": "STOP"}]},
        )
        out = self.restore_body(raw)
        self.assertIn(ORIGINAL, out)
        self.assertNotIn(TOKEN[:7], out)

    def test_gemini_full_json_restore(self):
        body = json.dumps({"candidates": [{"content": {"parts": [{"text": TOKEN}]}}]})
        out = tr._restore_json_body(
            body.encode("utf-8"), self.sid, "generativelanguage.googleapis.com",
            "POST", "/v1beta/models/gemini-2.5-flash:generateContent",
            "application/json")
        self.assertIn(ORIGINAL, out.decode("utf-8"))
        self.assertNotIn(TOKEN, out.decode("utf-8"))

    def test_dashscope_nested_output_choices_restore(self):
        raw = sse(
            {"output": {"choices": [{"index": 0, "delta": {"content": TOKEN[:7]}}]}},
            {"output": {"choices": [{"index": 0, "delta": {"content": TOKEN[7:]}}]}},
            {"output": {"choices": [{"index": 0, "delta": {},
                                     "finish_reason": "stop"}]}},
        )
        out = self.restore_body(raw)
        self.assertIn(ORIGINAL, out)
        self.assertNotIn(TOKEN[:7], out)

    def test_spark_text_array_restore(self):
        raw = sse(
            {"payload": {"choices": {"text": [{"content": TOKEN[:7]}]}}},
            {"payload": {"choices": {"text": [{"content": TOKEN[7:]}]}}},
            {"payload": {"choices": {"status": 2, "text": []}}},
        )
        out = self.restore_body(raw)
        self.assertIn(ORIGINAL, out)
        self.assertNotIn(TOKEN[:7], out)

    def test_ernie_result_restore(self):
        raw = sse(
            {"result": TOKEN[:7], "is_end": False},
            {"result": TOKEN[7:], "is_end": True},
        )
        out = self.restore_body(raw)
        self.assertIn(ORIGINAL, out)
        self.assertNotIn(TOKEN[:7], out)

    def test_assistants_object_delta_restore(self):
        # 真实 SSE 的 event: 行不在 JSON 里；只认 data.event 会漏掉这条通道。
        raw = sse(
            {"object": "thread.message.delta",
             "delta": {"content": [{"index": 0, "type": "text",
                                    "text": {"value": TOKEN[:7]}}]}},
            {"object": "thread.message.delta",
             "delta": {"content": [{"index": 0, "type": "text",
                                    "text": {"value": TOKEN[7:]}}]}},
            {"object": "thread.message.completed",
             "data": {"object": "thread.message", "content": [
                 {"type": "text", "text": {"value": TOKEN}}]}},
        )
        out = self.restore_body(raw)
        self.assertIn(ORIGINAL, out)
        self.assertNotIn(TOKEN[:7], out)

    def test_responses_reasoning_summary_and_refusal_restore(self):
        for kind, field in (("reasoning_summary_text", "delta"), ("refusal", "delta")):
            with self.subTest(kind=kind):
                raw = sse(
                    {"type": f"response.{kind}.delta", "output_index": 0,
                     field: TOKEN[:7]},
                    {"type": f"response.{kind}.delta", "output_index": 0,
                     field: TOKEN[7:]},
                    {"type": f"response.{kind}.done", "output_index": 0,
                     "text" if kind.startswith("reasoning") else "refusal": ORIGINAL},
                )
                out = self.restore_body(raw)
                self.assertIn(ORIGINAL, out)
                self.assertNotIn(TOKEN[:7], out)

    def test_choices_of_tolerates_malformed_and_nested(self):
        self.assertEqual(tr._choices_of({"choices": True}), [])
        self.assertEqual(tr._choices_of({"choices": 1}), [])
        nested = [{"index": 0}]
        self.assertEqual(tr._choices_of({"output": {"choices": nested}}), nested)

    def test_get_polling_mapping_round_trip(self):
        with mock.patch.object(tr, "_POLL_SESSIONS", {}):
            tr._register_poll_ids(
                {"id": "resp_test123", "object": "response", "status": "in_progress"},
                self.sid, "/v1/responses", client_fp="fp-app-a")
            self.assertEqual(
                tr._poll_sid_for_path("/v1/responses/resp_test123", client_fp="fp-app-a"),
                self.sid)
            self.assertTrue(tr.sessions[self.sid].get("poll_live"))

    def test_poll_session_routes_background_response_by_resource_id(self):
        sid = "poll-http"
        tr._new_session(sid)
        tr._register_poll_ids(
            {"id": "resp_123", "status": "in_progress"}, sid, "/v1/responses",
            client_fp="fp-app-a")
        self.assertEqual(
            tr._poll_sid_for_path("/v1/responses/resp_123", client_fp="fp-app-a"), sid)
        self.assertTrue(tr.sessions[sid].get("poll_live"))

        # 已完成的普通响应不进入 24h 保留池；后续 GET 仍按常规会话生命周期处理。
        sid2 = "poll-done"
        tr._new_session(sid2)
        tr._register_poll_ids(
            {"id": "resp_done", "status": "completed"}, sid2, "/v1/responses",
            client_fp="fp-app-a")
        self.assertNotEqual(
            tr._poll_sid_for_path("/v1/responses/resp_done", client_fp="fp-app-a"), sid2)

    def test_poll_lookup_ignores_non_resource_paths(self):
        self.assertIsNone(tr._poll_sid_for_path("/v1/responses"))
        self.assertIsNone(tr._poll_sid_for_path("/v1/models"))

    # ── 来源绑定（2026-12-16 审计必修）───────────────────────────────────
    # 资源 ID 命中不再等于「可以还原」：同一台机器上共用同一把上游 key 的另一个
    # 应用只要 GET 到这个 ID，原先就能拿回别人会话里的明文。

    def test_poll_mapping_denies_other_principal(self):
        sid = "poll-owner"
        tr._new_session(sid)
        with mock.patch.object(tr, "_POLL_SESSIONS", {}), \
             mock.patch.object(tr, "_POLL_DENY_SEEN", {}), \
             mock.patch.object(tr, "_emit_skip") as emit_skip:
            tr._register_poll_ids({"id": "resp_x", "status": "in_progress"},
                                  sid, "/v1/responses", client_fp="fp-app-a")
            self.assertIsNone(
                tr._poll_sid_for_path("/v1/responses/resp_x", client_fp="fp-app-b"))
            # 拒绝必须留痕：否则用户只看到「占位符没还原」而没有任何线索。
            self.assertTrue(emit_skip.called)
            self.assertEqual(emit_skip.call_args.kwargs.get("reason"),
                             "poll_principal_mismatch")
            # 同一来源照常还原。
            self.assertEqual(
                tr._poll_sid_for_path("/v1/responses/resp_x", client_fp="fp-app-a"), sid)

    def test_poll_mapping_requires_known_principal(self):
        sid = "poll-unknown"
        tr._new_session(sid)
        with mock.patch.object(tr, "_POLL_SESSIONS", {}), \
             mock.patch.object(tr, "_POLL_DENY_SEEN", {}), \
             mock.patch.object(tr, "_emit_skip"):
            # 登记时拿不到来源指纹 → 无法证明是同一个来源 → 一律不还原。
            tr._register_poll_ids({"id": "resp_y", "status": "in_progress"},
                                  sid, "/v1/responses")
            self.assertIsNone(
                tr._poll_sid_for_path("/v1/responses/resp_y", client_fp="fp-app-a"))
            self.assertIsNone(tr._poll_sid_for_path("/v1/responses/resp_y"))

    def test_poll_mapping_loose_mode_keeps_legacy_behaviour(self):
        sid = "poll-loose"
        tr._new_session(sid)
        with mock.patch.object(tr, "_POLL_SESSIONS", {}), \
             mock.patch.object(tr, "_POLL_BIND", "loose"):
            tr._register_poll_ids({"id": "resp_z", "status": "in_progress"},
                                  sid, "/v1/responses", client_fp="fp-app-a")
            self.assertEqual(
                tr._poll_sid_for_path("/v1/responses/resp_z", client_fp="fp-app-b"), sid)

    def test_poll_client_fp_separates_apps_sharing_one_key(self):
        base = {"authorization": "Bearer shared-key", "user-agent": "app-a/1.0"}
        a = tr._poll_client_fp(_FakeFlow(headers=base))
        b = tr._poll_client_fp(_FakeFlow(headers={**base, "user-agent": "app-b/1.0"}))
        other_ip = tr._poll_client_fp(_FakeFlow(ip="10.0.0.9", headers=base))
        again = tr._poll_client_fp(_FakeFlow(headers=dict(base)))
        self.assertTrue(a)
        self.assertNotEqual(a, b, "同机同 key 的另一个应用必须被判为不同来源")
        self.assertNotEqual(a, other_ip)
        self.assertEqual(a, again)
        # 指纹是摘要，不能把凭据原文带进事件/日志。
        self.assertNotIn("shared-key", a)
        # 完全拿不到来源时返回空串（调用方按「无法证明」处理）。
        self.assertEqual(tr._poll_client_fp(_FakeFlow(ip="", headers={})), "")

    def test_poll_client_fp_reads_gemini_header_and_query_key(self):
        """Gemini 的凭据可能在 `x-goog-api-key` 头或 `?key=` 查询串里，两处都要认。

        认不到就会退化成「IP + UA」——同机同 UA 的两个应用会被当成同一来源，
        来源绑定在这个供应商下形同虚设。
        """
        hdr = tr._poll_client_fp(_FakeFlow(headers={"x-goog-api-key": "gem-key"}))
        qs = tr._poll_client_fp(_FakeFlow(
            headers={}, path="/v1beta/models/gemini:generateContent?key=gem-key"))
        self.assertTrue(hdr)
        self.assertTrue(qs)
        self.assertEqual(hdr, qs, "同一把 key 放头里与放查询串应归为同一来源")
        other = tr._poll_client_fp(_FakeFlow(headers={"x-goog-api-key": "other"}))
        self.assertNotEqual(hdr, other)
        self.assertNotIn("gem-key", qs, "查询串里的 key 不得原样进指纹")
        self.assertNotEqual(tr._poll_client_fp(_FakeFlow(headers={"user-agent": "x"})), qs)

    def test_poll_client_fp_ignores_ephemeral_peername_port(self):
        """mitmproxy 12 Client 没有 ipaddress 属性，只有 (ip, port) 的 peername：不同源端口必须归为同一来源。"""
        base = {"authorization": "Bearer shared-key", "user-agent": "codex/1.0"}
        flow1 = _PeerFlow(peername=("127.0.0.1", 54321), headers=base)
        flow2 = _PeerFlow(peername=("127.0.0.1", 54322), headers=base)
        flow_other_ip = _PeerFlow(peername=("10.0.0.9", 54321), headers=base)
        fp1 = tr._poll_client_fp(flow1)
        fp2 = tr._poll_client_fp(flow2)
        self.assertTrue(fp1)
        self.assertEqual(fp1, fp2, "同一本机客户端换新 TCP 连接后，源端口变化不应打断轮询还原")
        self.assertNotEqual(fp1, tr._poll_client_fp(flow_other_ip))

    def test_poll_prefixed_reverse_path_and_aux_offload_round_trip(self):
        """反向代理路径改写 + _aux_snapshot offload 后，跨连接 GET 轮询仍能命中并还原。"""
        import asyncio
        from types import SimpleNamespace

        sid = "poll-offload-rt"
        tr._new_session(sid)
        tok = "{{" + "NAME_qzxtmv}}"
        s = tr._session_get(sid)
        s["fwd"]["测试用户"] = tok
        s["rev"][tok] = "测试用户"
        s["labels"]["测试用户"] = "NAME"

        post_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("127.0.0.1", 50001)),
            request=SimpleNamespace(
                method="POST",
                host="relay.example.com",
                pretty_host="relay.example.com",
                port=443,
                path="/openai/v1/responses",
                headers=_FakeHeaders({"authorization": "Bearer k1", "user-agent": "sdk/1.0"}),
                raw_content=b"{}",
            ),
            response=SimpleNamespace(
                status_code=200,
                headers=_FakeHeaders({"content-type": "application/json"}),
                raw_content=json.dumps({
                    "id": "resp_prefixed_1",
                    "status": "in_progress",
                }).encode("utf-8"),
                content=json.dumps({
                    "id": "resp_prefixed_1",
                    "status": "in_progress",
                }).encode("utf-8"),
            ),
            metadata={
                "session_id": sid,
                "shield_orig_path": "/v1/responses",
                "shield_upstream": "relay",
                "shield_upstream_host": "relay.example.com",
            },
        )
        get_body = json.dumps({
            "id": "resp_prefixed_1",
            "status": "completed",
            "output_text": f"联系人：{tok}",
        }).encode("utf-8")
        get_flow = SimpleNamespace(
            client_conn=SimpleNamespace(peername=("127.0.0.1", 50002)),
            request=SimpleNamespace(
                method="GET",
                host="relay.example.com",
                pretty_host="relay.example.com",
                port=443,
                path="/openai/v1/responses/resp_prefixed_1",
                headers=_FakeHeaders({"authorization": "Bearer k1", "user-agent": "sdk/1.0"}),
            ),
            response=SimpleNamespace(
                status_code=200,
                headers=_FakeHeaders({"content-type": "application/json"}),
                raw_content=get_body,
                content=get_body,
            ),
            metadata={
                "shield_orig_path": "/v1/responses/resp_prefixed_1",
                "shield_upstream": "relay",
                "shield_upstream_host": "relay.example.com",
            },
        )
        with mock.patch.object(tr, "_POLL_SESSIONS", {}), \
             mock.patch.object(tr, "_POLL_DENY_SEEN", {}), \
             mock.patch.object(tr, "CAPTURE_MODE", "reverse"), \
             mock.patch.object(tr, "_emit"):
            asyncio.run(tr.response(post_flow))
            self.assertTrue(tr.aux_drain(5.0))
            self.assertIsNotNone(tr._session_get(sid), "poll_live 会话不得被 aux done 回调提前清理")
            self.assertEqual(tr._poll_sid_for_flow(get_flow), sid)
            asyncio.run(tr.response(get_flow))
            self.assertTrue(tr.aux_drain(5.0))
            restored = json.loads(get_flow.response.content.decode("utf-8"))
            self.assertEqual(restored["output_text"], "联系人：测试用户")


class _PeerFlow:
    def __init__(self, peername, headers=None, path=""):
        class _PeerConn:
            def __init__(self, p):
                self.peername = p
        self.client_conn = _PeerConn(peername)
        self.request = _FakeRequest(_FakeHeaders(headers or {}), path=path)


class _FakeHeaders(dict):
    def get(self, key, default=""):
        for k, v in self.items():
            if k.lower() == str(key).lower():
                return v
        return default


class _FakeRequest:
    def __init__(self, headers, path=""):
        self.headers = headers
        self.path = path


class _FakeConn:
    def __init__(self, ip):
        self.ipaddress = ip


class _FakeFlow:
    def __init__(self, ip="127.0.0.1", headers=None, path=""):
        self.client_conn = _FakeConn(ip)
        self.request = _FakeRequest(_FakeHeaders(headers or {}), path=path)


if __name__ == "__main__":
    unittest.main()
"""Transparent WS hook tests with a fake mitmproxy flow/message."""
import asyncio
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
import transparent as tr


TOKEN = "{" + "{NAME_bcdfgh" + "}" + "}"
ORIGINAL = "Alice Example"


class FakeMessage:
    def __init__(self, payload, from_client=True, is_text=True):
        self.content = payload if isinstance(payload, bytes) else json.dumps(
            payload, ensure_ascii=False).encode("utf-8")
        self.from_client = from_client
        self.is_text = is_text
        self.injected = False
        self.dropped = False

    def drop(self):
        self.dropped = True


def make_flow(path="/v1/responses"):
    flow = SimpleNamespace(
        id="flow-1",
        request=SimpleNamespace(
            method="GET",
            headers={"upgrade": "websocket", "connection": "Upgrade"},
            path=path, pretty_host="api.openai.com", host="api.openai.com",
            content=b"",
        ),
        response=None,
        metadata={},
        websocket=SimpleNamespace(messages=[]),
    )
    return flow


class WebSocketTransparentTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.patches = [
            mock.patch.object(tr, "sessions", {}),
            mock.patch.object(tr, "_RECENT_FWD", {}),
            mock.patch.object(tr, "_RECENT_REV", {}),
            mock.patch.object(tr, "_WS_CONNS", {}),
            mock.patch.object(tr, "_emit", side_effect=lambda typ, **kw: self.events.append((typ, kw))),
            mock.patch.object(tr, "_ws_inject_error", side_effect=lambda *a, **k: None),
            mock.patch.object(tr, "FILTER_ENABLED", True),
            mock.patch.object(tr, "FAIL_CLOSED", True),
            mock.patch.object(tr, "WS_ENABLED", True),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    async def fake_mask(self, raw, sid):
        token = TOKEN.encode()
        masked = raw.replace(b"Alice", token)
        s = tr._session_get(sid) or {}
        s.setdefault("fwd", {})[ORIGINAL] = TOKEN
        s.setdefault("rev", {})[TOKEN] = ORIGINAL
        s.setdefault("labels", {})[ORIGINAL] = "NAME"
        return ({
            "masked": masked, "changed": masked != raw,
            "new_origs": {ORIGINAL}, "hit_origs": {ORIGINAL},
            "count": 1, "new_count": 1, "scan_scope": {"roles": {}},
            "role_texts": {}, "ner_skips": {}, "ner_metrics": {},
            "before_restored": 0, "before_tokens": 0, "before_unresolved": 0,
        }, "")

    def test_handshake_creates_session_and_mask_then_restore(self):
        flow = make_flow()
        self.assertTrue(tr._ws_handle_handshake(
            flow, "api.openai.com", "/v1/responses", "/v1/responses",
            "openai", {"client_ip": "127.0.0.1"}))
        self.assertIn("session_id", flow.metadata)
        sid = flow.metadata["session_id"]
        tr.websocket_start(flow)

        create = FakeMessage({"type": "response.create", "model": "gpt-5",
                              "input": "Alice"})
        flow.websocket.messages.append(create)
        with mock.patch.object(tr, "_ws_mask_payload", side_effect=self.fake_mask):
            asyncio.run(tr.websocket_message(flow))
        self.assertFalse(create.dropped)
        self.assertIn(TOKEN.encode(), create.content)
        self.assertTrue(any(t == "MASK" for t, _ in self.events))

        first = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                             "delta": TOKEN[:7]}, from_client=False)
        flow.websocket.messages.append(first)
        asyncio.run(tr.websocket_message(flow))
        self.assertNotIn(TOKEN[:7].encode(), first.content)

        second = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                              "delta": TOKEN[7:] + "!"}, from_client=False)
        flow.websocket.messages.append(second)
        asyncio.run(tr.websocket_message(flow))
        self.assertIn(ORIGINAL.encode(), second.content)

        done = FakeMessage({
            "type": "response.completed",
            "response": {"id": "resp_1", "status": "completed",
                         "usage": {"total_tokens": 9}},
        }, from_client=False)
        flow.websocket.messages.append(done)
        asyncio.run(tr.websocket_message(flow))
        self.assertTrue(any(t == "RESTORE" for t, _ in self.events))
        self.assertEqual(tr.sessions[sid]["pending"], {})
        restore = [kw for t, kw in self.events if t == "RESTORE"][-1]
        self.assertEqual(restore["ws_turn"], 1)
        self.assertIn("completed", restore["ws_status"])

        tr.websocket_end(flow)
        self.assertNotIn(sid, tr.sessions)

    def test_real_worker_masks_phone_and_restores_it(self):
        sid = "ws-real-worker"
        tr._new_session(sid)
        old_rules = tr.BUILTIN_RULES
        tr.BUILTIN_RULES = {k: True for k in tr.DEFAULT_BUILTIN_RULES}
        self.addCleanup(lambda: setattr(tr, "BUILTIN_RULES", old_rules))
        raw = json.dumps({
            "type": "response.create", "model": "gpt-5",
            "input": "call 13800138000",
        }, ensure_ascii=False).encode("utf-8")
        result = tr._ws_mask_worker(raw, sid, None, None)
        self.assertIn(b"{" + b"{PHONE_", result["masked"])
        self.assertNotIn(b"13800138000", result["masked"])
        token = next(iter(tr.sessions[sid]["rev"]))
        self.assertIn(token, result["masked"].decode("utf-8"))

    def test_invalid_client_frame_blocks_and_drops(self):
        flow = make_flow()
        tr._ws_handle_handshake(flow, "api.openai.com", "/v1/responses",
                                "/v1/responses", "openai", {})
        tr.websocket_start(flow)
        bad = FakeMessage(b"not-json")
        flow.websocket.messages.append(bad)
        asyncio.run(tr.websocket_message(flow))
        self.assertTrue(bad.dropped)
        self.assertTrue(tr._WS_CONNS[flow.id].blocked)
        self.assertTrue(any(t == "BLOCK" for t, _ in self.events))

    def test_orphan_frame_after_session_reclaim_is_dropped(self):
        # 连接被 12h 硬回收 / error 收尾后，TCP 可能还没断；此时绝不能再
        # 懒建一个空连接把后续帧当“普通 WS”放过去。
        flow = make_flow()
        flow.metadata["shield_ws"] = True
        flow.metadata["session_id"] = "ws-already-gone"
        late = FakeMessage(b'{"type":"response.output_text.delta","delta":"x"}',
                           from_client=False)
        flow.websocket.messages.append(late)
        asyncio.run(tr.websocket_message(flow))
        self.assertTrue(late.dropped)

    def test_unsupported_ws_path_is_blocked_by_default(self):
        flow = make_flow("/v1/realtime")
        self.assertTrue(tr._ws_handle_handshake(
            flow, "api.openai.com", "/v1/realtime", "/v1/realtime", "openai", {}))
        self.assertEqual(flow.response.status_code, 403)
        self.assertNotIn("session_id", flow.metadata)
        self.assertTrue(any(t == "BLOCK" for t, _ in self.events))

    # ── 2026-12-16 审计必修：WS 双向出口复检 / 响应扫描 ────────────────────

    def _leaky_mask(self, raw, sid):
        """模拟「脱敏漏了一个值」：映射登记了原文，但上行字节里原文还在。"""
        s = tr._session_get(sid) or {}
        s.setdefault("fwd", {})[ORIGINAL] = TOKEN
        s.setdefault("rev", {})[TOKEN] = ORIGINAL
        s.setdefault("labels", {})[ORIGINAL] = "NAME"
        return ({
            "masked": raw,            # 原文原样上行 = 漏遮
            "changed": False,
            "new_origs": {ORIGINAL}, "hit_origs": {ORIGINAL},
            "count": 1, "new_count": 1, "scan_scope": {"roles": {}},
            "role_texts": {}, "ner_skips": {}, "ner_metrics": {},
            "before_restored": 0, "before_tokens": 0, "before_unresolved": 0,
        }, "")

    def _handshake(self, path="/v1/responses"):
        flow = make_flow(path)
        flow.response = SimpleNamespace(status_code=101, headers={}, content=b"")
        self.assertTrue(tr._ws_handle_handshake(
            flow, "api.openai.com", path, path, "openai", {"client_ip": "127.0.0.1"}))
        tr.websocket_start(flow)
        tr._egress_flagged_reset()
        return flow

    def test_client_egress_verify_notes_leak_without_blocking(self):
        flow = self._handshake()
        create = FakeMessage({"type": "response.create", "model": "gpt-5",
                              "input": ORIGINAL})
        flow.websocket.messages.append(create)
        with mock.patch.object(tr, "_ws_mask_payload", side_effect=self._leaky_mask):
            asyncio.run(tr.websocket_message(flow))
        notes = [kw for t, kw in self.events if t == "EGRESS_NOTE"]
        self.assertTrue(notes, "WS 出口复检命中必须留痕（默认只记录）")
        self.assertEqual(notes[-1]["reason"], "egress_verify")
        self.assertEqual(notes[-1]["decision"], "flagged")
        self.assertFalse(create.dropped, "默认不阻断：帧照常上行")
        self.assertFalse(tr._WS_CONNS[flow.id].blocked)

    def test_client_egress_verify_blocks_when_enabled(self):
        flow = self._handshake()
        create = FakeMessage({"type": "response.create", "model": "gpt-5",
                              "input": ORIGINAL})
        flow.websocket.messages.append(create)
        with mock.patch.object(tr, "_ws_mask_payload", side_effect=self._leaky_mask), \
             mock.patch.object(tr, "_MASK_EGRESS_BLOCK", True):
            asyncio.run(tr.websocket_message(flow))
        self.assertTrue(create.dropped, "真拦必须丢帧")
        self.assertTrue(tr._WS_CONNS[flow.id].blocked)
        blocks = [kw for t, kw in self.events if t == "BLOCK"]
        self.assertEqual(len(blocks), 1, "同一帧只记一条 BLOCK（带 leaked 明细那条）")
        self.assertEqual(blocks[0]["decision"], "blocked")
        self.assertTrue(blocks[0].get("leaked"))

    def test_server_frames_are_scanned_for_leaked_pii(self):
        flow = self._handshake()
        frame = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                             "delta": "hello"}, from_client=False)
        flow.websocket.messages.append(frame)
        with mock.patch.object(tr, "_scan_response") as scan:
            asyncio.run(tr.websocket_message(flow))
        self.assertTrue(scan.called, "服务端帧必须过响应侧扫描")
        self.assertIn("hello", scan.call_args.kwargs.get("streamed_text") or "")

    def test_terminal_event_scans_text_split_across_frames(self):
        """流式里手机号被切成两帧是常态：只扫单帧等于永远扫不到。"""
        flow = self._handshake()
        for delta in ("call 13800", "138000"):
            frame = FakeMessage({"type": "response.output_text.delta",
                                 "output_index": 0, "delta": delta}, from_client=False)
            flow.websocket.messages.append(frame)
            asyncio.run(tr.websocket_message(flow))
        done = FakeMessage({"type": "response.completed",
                            "response": {"id": "resp_1", "status": "completed"}},
                           from_client=False)
        flow.websocket.messages.append(done)
        with mock.patch.object(tr, "_scan_response") as scan:
            asyncio.run(tr.websocket_message(flow))
        texts = [c.kwargs.get("streamed_text") or "" for c in scan.call_args_list]
        self.assertTrue(any("13800138000" in t for t in texts),
                        "终止事件必须扫累积文本（跨帧拼出来的值）：%r" % texts)

    # ── 建议项：服务端坏帧不再永久断连 ────────────────────────────────────

    def test_bad_server_frame_drops_frame_but_keeps_connection(self):
        flow = self._handshake()
        bad = FakeMessage(b"\x00\x01\x02", from_client=False, is_text=False)
        flow.websocket.messages.append(bad)
        asyncio.run(tr.websocket_message(flow))
        conn = tr._WS_CONNS[flow.id]
        self.assertTrue(bad.dropped)
        self.assertFalse(conn.blocked, "服务端坏帧没有明文出网风险，不该整条连接报废")
        self.assertEqual(conn.dropped_server, 1)
        blocks = [kw for t, kw in self.events if t == "BLOCK"]
        self.assertEqual(blocks[-1]["ws_scope"], "frame")

        good = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                            "delta": "still alive"}, from_client=False)
        flow.websocket.messages.append(good)
        asyncio.run(tr.websocket_message(flow))
        self.assertFalse(good.dropped, "连接必须仍可用")

        done = FakeMessage({"type": "response.completed",
                            "response": {"id": "resp_1", "status": "completed"}},
                           from_client=False)
        flow.websocket.messages.append(done)
        asyncio.run(tr.websocket_message(flow))
        restore = [kw for t, kw in self.events if t == "RESTORE"][-1]
        self.assertEqual(restore["ws_dropped_frames"], 1)

    # ── 建议项：脱敏超时必须通知 worker 停手 ──────────────────────────────

    def test_mask_timeout_cancels_worker_and_releases_slot(self):
        import concurrent.futures as cf
        captured = {}
        pending = cf.Future()          # 永不完成

        class _FakePool:
            def submit(self, fn, *args):
                captured["cancel"] = args[3]
                return pending

        with mock.patch.object(tr, "_MASK_POOL", _FakePool()), \
             mock.patch.object(tr, "_ENGINE_DEADLINE_S", 0.05), \
             mock.patch.object(tr, "_mask_admit", return_value=True), \
             mock.patch.object(tr, "_mask_abandon") as abandon:
            result, err = asyncio.run(tr._ws_mask_payload(
                b'{"type":"response.create"}', "sid-timeout"))
        self.assertIsNone(result)
        self.assertEqual(err, "ws_mask_timeout")
        self.assertTrue(captured["cancel"].is_set(),
                        "超时必须置位 cancel_event，否则 worker 继续跑完并写会话")
        self.assertTrue(abandon.called, "排队中撤销必须归还准入名额")

    # ── 建议项：端点判定收紧 ──────────────────────────────────────────────

    def test_ws_mode_for_path_only_accepts_responses_endpoints(self):
        self.assertEqual(tr._ws_mode_for_path("/v1/responses"), "responses")
        self.assertEqual(tr._ws_mode_for_path("/responses"), "responses")
        self.assertEqual(tr._ws_mode_for_path("/openai/v1/responses"), "responses")
        self.assertEqual(tr._ws_mode_for_path("/v1/responses?x=1"), "responses")
        # 收紧：任意 `/x/responses` 自建端点不再被当成 Responses 协议。
        self.assertEqual(tr._ws_mode_for_path("/foo/responses"), "")
        self.assertEqual(tr._ws_mode_for_path("/v1/realtime"), "")
        self.assertEqual(tr._ws_mode_for_path(""), "")
        with mock.patch.object(tr, "_WS_EXTRA_PATHS", ("/foo/responses",)):
            self.assertEqual(tr._ws_mode_for_path("/foo/responses"), "responses")

    def test_ws_strict_mode_blocks_on_ner_degraded(self):
        """开启严格模式后，WS 帧的 NER 降级必须阻断（与 HTTP 链路同口径）。"""
        flow = self._handshake()
        frame = FakeMessage({"type": "response.create", "input": "hello"}, from_client=True)
        flow.websocket.messages.append(frame)
        fake_res = {
            "masked": b'{"type":"response.create","input":"hello"}',
            "changed": False,
            "new_origs": set(),
            "hit_origs": set(),
            "count": 0,
            "new_count": 0,
            "scan_scope": {},
            "role_texts": {},
            "ner_skips": {"budget_exhausted": 1},
            "ner_metrics": {},
        }
        with mock.patch.object(tr, "NER_REQUIRE_COMPLETE", True), \
             mock.patch.object(tr, "_ws_mask_payload", return_value=(fake_res, "")):
            asyncio.run(tr.websocket_message(flow))
        conn = tr._WS_CONNS[flow.id]
        self.assertTrue(frame.dropped)
        self.assertTrue(conn.blocked)
        blocks = [kw for t, kw in self.events if t == "BLOCK"]
        self.assertEqual(blocks[-1]["reason"], "semantic_incomplete")

    def test_ws_server_restore_error_drops_single_frame_only(self):
        """服务端还原/重序列化异常只丢当前帧，不能把整条长连接置为 blocked。"""
        flow = self._handshake()
        bad = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                           "delta": "oops"}, from_client=False)
        flow.websocket.messages.append(bad)
        with mock.patch.object(tr, "_restore_sse_data", side_effect=RuntimeError("boom")):
            asyncio.run(tr.websocket_message(flow))
        conn = tr._WS_CONNS[flow.id]
        self.assertTrue(bad.dropped)
        self.assertFalse(conn.blocked, "服务端还原失败不应永久废弃连接")
        self.assertEqual(conn.dropped_server, 1)
        blocks = [kw for t, kw in self.events if t == "BLOCK"]
        self.assertEqual(blocks[-1]["reason"], "ws_restore_failed")
        self.assertEqual(blocks[-1]["ws_scope"], "frame")

        good = FakeMessage({"type": "response.output_text.delta", "output_index": 0,
                            "delta": "recovered"}, from_client=False)
        flow.websocket.messages.append(good)
        asyncio.run(tr.websocket_message(flow))
        self.assertFalse(good.dropped, "后续有效帧仍应正常还原通过")

    def test_ws_restore_dialog_includes_reasoning_and_assistant_sections(self):
        """WS 轮次的 RESTORE dialog 也要分段显示思考/正文，且请求侧能抽 input。"""
        flow = self._handshake()
        create = FakeMessage({"type": "response.create", "model": "gpt-5",
                              "input": [{"type": "message", "role": "user",
                                         "content": [{"type": "input_text", "text": "你好"}]}]},
                             from_client=True)
        flow.websocket.messages.append(create)
        with mock.patch.object(tr, "_ws_mask_payload", side_effect=self.fake_mask):
            asyncio.run(tr.websocket_message(flow))
        masks = [kw for t, kw in self.events if t == "MASK"]
        self.assertEqual(masks[-1].get("dialog"), "【用户】\n你好")

        for ev in (
            {"type": "response.reasoning_summary_text.delta", "output_index": 0,
             "delta": "WS想"},
            {"type": "response.output_text.delta", "output_index": 0,
             "delta": "WS答"},
            {"type": "response.completed", "response": {"id": "resp_1"}},
        ):
            frame = FakeMessage(ev, from_client=False)
            flow.websocket.messages.append(frame)
            asyncio.run(tr.websocket_message(flow))
        restores = [kw for t, kw in self.events if t == "RESTORE"]
        self.assertEqual(restores[-1].get("dialog"),
                         "【助手思考】\nWS想\n\n【助手】\nWS答")


if __name__ == "__main__":
    unittest.main()
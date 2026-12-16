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


if __name__ == "__main__":
    unittest.main()
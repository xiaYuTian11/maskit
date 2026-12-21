"""Pure WS protocol state tests (no mitmproxy)."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
import ws_protocol as wp


def raw(obj):
    return json.dumps(obj, ensure_ascii=False).encode("utf-8")


class ClassificationTests(unittest.TestCase):
    def test_client_create_cancel_and_other(self):
        self.assertEqual(wp.classify_client_frame(
            raw({"type": "response.create", "model": "gpt-5"}))[0], wp.CLIENT_CREATE)
        self.assertEqual(wp.classify_client_frame(
            raw({"type": "response.cancel"}))[0], wp.CLIENT_CANCEL)
        self.assertEqual(wp.classify_client_frame(
            raw({"type": "session.update"}))[0], wp.CLIENT_OTHER)

    def test_client_invalid_and_binary_are_not_masked(self):
        self.assertEqual(wp.classify_client_frame(b"not-json")[0], wp.CLIENT_INVALID)
        self.assertEqual(wp.classify_client_frame(b"\x00\x01", is_text=False)[0], wp.CLIENT_BINARY)

    def test_server_event_and_non_object_json(self):
        kind, payload, err = wp.classify_server_frame(
            raw({"type": "response.output_text.delta", "delta": "x"}))
        self.assertEqual(kind, wp.SERVER_EVENT)
        self.assertEqual(payload["type"], "response.output_text.delta")
        self.assertEqual(wp.classify_server_frame(b"[]")[0], wp.SERVER_JSON)
        self.assertEqual(wp.classify_server_frame(b"<html>")[0], wp.SERVER_INVALID)


class ConnectionStateTests(unittest.TestCase):
    def test_turns_are_isolated_and_superseded_turn_is_closed(self):
        conn = wp.WsConnection(flow_id="f", conn_sid="sid")
        first = conn.begin_turn("m1")
        self.assertEqual(first.index, 1)
        second = conn.begin_turn("m2")
        self.assertEqual(second.index, 2)
        self.assertTrue(first.done)
        self.assertEqual(first.status, "superseded")
        finished = conn.finish_turn("completed", {"total_tokens": 3})
        self.assertIs(finished, second)
        self.assertEqual(second.status, "completed")
        self.assertEqual(second.usage["total_tokens"], 3)
        self.assertIsNone(conn.active)
        self.assertIsNone(conn.finish_turn())

    def test_usage_is_read_from_response_envelope(self):
        usage = wp._usage_of({"response": {"usage": {
            "input_tokens": 12, "output_tokens": 4, "total_tokens": 16}}})
        self.assertEqual(usage["total_tokens"], 16)

    def test_terminal_and_reset_event_sets(self):
        self.assertTrue(wp.is_terminal_event({"type": "response.completed"}))
        self.assertTrue(wp.is_terminal_event({"type": "response.failed"}))
        self.assertFalse(wp.is_terminal_event({"type": "response.output_text.delta"}))
        self.assertTrue(wp.should_reset_channels({"type": "response.created"}))
        self.assertTrue(wp.should_reset_channels({"type": "response.completed"}))
        self.assertFalse(wp.should_reset_channels({"type": "response.output_text.delta"}))

    def test_restored_text_is_bounded(self):
        conn = wp.WsConnection(flow_id="f", conn_sid="sid")
        turn = conn.begin_turn()
        turn.add_restored_text("x" * (300 * 1024))
        self.assertLessEqual(len(turn.text()), 256 * 1024 + 1)
        turn.add_restored_text("tail")
        self.assertTrue(turn.text().endswith("tail"))

    def test_reasoning_text_is_bounded_and_prefers_raw(self):
        conn = wp.WsConnection(flow_id="f", conn_sid="sid")
        turn = conn.begin_turn()
        turn.add_reasoning_text("摘要", summary=True)
        self.assertEqual(turn.thinking(), "摘要")
        turn.add_reasoning_text("原始思考")
        self.assertEqual(turn.thinking(), "原始思考")
        turn.add_reasoning_text("x" * (80 * 1024))
        self.assertLessEqual(len(turn.thinking()), 64 * 1024)
        turn.add_reasoning_text(" 尾", summary=True)
        self.assertLessEqual(len(turn.thinking()), 64 * 1024)


if __name__ == "__main__":
    unittest.main()
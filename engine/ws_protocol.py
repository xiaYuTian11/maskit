"""OpenAI Responses API over WebSocket 的纯协议辅助。

这个模块**不 import mitmproxy**，只做三件事：

1. 把一帧字节分类成 ``response.create`` / ``response.cancel`` / 其它 JSON / 非 JSON；
2. 保存连接级与轮次级的记账对象（不保存原文，只保存计数与状态）；
3. 供 ``transparent.py`` 复用的一组事件类型判定。

之所以独立出来：mitmproxy 的 WS 钩子必须很薄，真正的协议判断要能在普通
``unittest`` 里直接跑，不需要构造 HTTPFlow / WebSocketMessage。透明层只负责
把 ``message.content`` 交给这里分类、把结果写回去。
"""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

# 客户端帧分类
CLIENT_CREATE = "create"
CLIENT_CANCEL = "cancel"
CLIENT_OTHER = "other"
CLIENT_INVALID = "invalid"
CLIENT_BINARY = "binary"

# 服务端帧分类
SERVER_EVENT = "event"
SERVER_JSON = "json"
SERVER_INVALID = "invalid"
SERVER_BINARY = "binary"

# Responses 的流级终止事件。收到它们之后本轮不应再期待同 response 的增量。
RESPONSES_TERMINAL_EVENTS = frozenset({
    "response.completed",
    "response.failed",
    "response.incomplete",
})

# 这些事件会宣告“一条新的 response 开始”，旧的半截缓冲必须先清掉。
# response.created 在官方实现里通常紧跟 response.create；失败重试时也可能
# 在同一连接上再次出现，所以不能只依赖客户端帧来清。
RESPONSES_RESET_EVENTS = frozenset({
    "response.created",
    "response.completed",
    "response.failed",
    "response.incomplete",
})

# 服务端事件里**可能**携带占位符文本的类型。这里不是白名单式跳过：
# 其它事件仍会走 `_restore_sse_data` 的整树兜底（例如 output_item.added 的
# 完整 item 快照），只是这些类型需要逐帧还原/清通道。
RESPONSES_TEXT_EVENTS = frozenset({
    "response.output_text.delta",
    "response.output_text.done",
    "response.reasoning_text.delta",
    "response.reasoning_text.done",
    "response.reasoning_summary_text.delta",
    "response.reasoning_summary_text.done",
    "response.refusal.delta",
    "response.refusal.done",
    "response.function_call_arguments.delta",
    "response.function_call_arguments.done",
    "response.custom_tool_call_input.delta",
    "response.custom_tool_call_input.done",
    "response.mcp_call_arguments.delta",
    "response.mcp_call_arguments.done",
    "response.code_interpreter_call_code.delta",
    "response.code_interpreter_call_code.done",
    "response.completed",
    "response.failed",
    "response.incomplete",
    "response.output_item.added",
    "response.output_item.done",
    "response.content_part.added",
    "response.content_part.done",
    "response.created",
})


def _load_json(raw: bytes, is_text: bool) -> tuple[Any, str]:
    """Return (obj, error). ``error`` 非空表示这帧不是可处理的 JSON。"""
    if not is_text:
        return None, "binary_frame"
    try:
        text = raw.decode("utf-8")
    except Exception:
        return None, "invalid_utf8"
    try:
        return json.loads(text), ""
    except Exception:
        return None, "invalid_json"


def classify_client_frame(raw: bytes, is_text: bool = True) -> tuple[str, dict | None, str]:
    """分类客户端帧。

    返回 ``(kind, payload, error)``。只有 ``create`` / ``cancel`` / ``other``
    可能带 payload；``invalid`` / ``binary`` 的 payload 恒为 None。
    """
    obj, err = _load_json(raw, is_text)
    if err:
        return (CLIENT_BINARY if not is_text else CLIENT_INVALID), None, err
    if not isinstance(obj, dict):
        return CLIENT_INVALID, None, "non_object_json"
    typ = obj.get("type")
    if typ == "response.create":
        return CLIENT_CREATE, obj, ""
    if typ in ("response.cancel", "response.close"):
        return CLIENT_CANCEL, obj, ""
    return CLIENT_OTHER, obj, ""


def classify_server_frame(raw: bytes, is_text: bool = True) -> tuple[str, dict | None, str]:
    """分类服务端帧；非对象 JSON 也归为 ``json``，由整树兜底处理。"""
    obj, err = _load_json(raw, is_text)
    if err:
        return (SERVER_BINARY if not is_text else SERVER_INVALID), None, err
    if isinstance(obj, dict) and isinstance(obj.get("type"), str):
        return SERVER_EVENT, obj, ""
    return SERVER_JSON, obj if isinstance(obj, dict) else None, ""


def event_type(payload: Any) -> str:
    if isinstance(payload, dict) and isinstance(payload.get("type"), str):
        return payload["type"]
    return ""


def is_terminal_event(payload: Any) -> bool:
    return event_type(payload) in RESPONSES_TERMINAL_EVENTS


def should_reset_channels(payload: Any) -> bool:
    return event_type(payload) in RESPONSES_RESET_EVENTS


def _usage_of(payload: Any) -> dict:
    """从 response 快照里尽力取 usage；只保留数字字段。"""
    if not isinstance(payload, dict):
        return {}
    candidates = [payload.get("usage")]
    response = payload.get("response")
    if isinstance(response, dict):
        candidates.append(response.get("usage"))
    for value in candidates:
        if isinstance(value, dict):
            out = {}
            for key in ("input_tokens", "output_tokens", "total_tokens",
                        "prompt_tokens", "completion_tokens",
                        "input_tokens_details", "output_tokens_details"):
                item = value.get(key)
                if isinstance(item, (int, float, dict)) and not isinstance(item, bool):
                    out[key] = item
            if out:
                return out
    return {}


@dataclass
class WsTurn:
    """一轮 ``response.create`` 的记账。只存计数与还原后的文本，不存请求原文。"""

    index: int
    sid: str
    started_at: float = field(default_factory=time.time)
    model: str = ""
    base_fwd: int = 0
    base_restored: int = 0
    base_restored_tokens: int = 0
    base_unresolved: int = 0
    mask_count: int = 0
    new_count: int = 0
    new_origs: set = field(default_factory=set)
    restored: int = 0
    restored_tokens: int = 0
    unresolved: int = 0
    status: str = "in_progress"
    restored_text: list[str] = field(default_factory=list)
    # Responses WS 同时会逐帧下发思考；与正文分开记账，RESTORE 详情才能分段显示。
    reasoning_text: list[str] = field(default_factory=list)
    reasoning_summary: list[str] = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    response_id: str = ""
    frames: int = 0
    done: bool = False

    def add_restored_text(self, text: str) -> None:
        # 只保留有限长度，避免长连接把整段回答常驻在内存里；RESTORE 事件只需要
        # 预览/对话摘要，不需要全文。单轮 256KB 已足够覆盖诊断用途。
        if not text:
            return
        self.restored_text.append(text)
        joined = "".join(self.restored_text)
        if len(joined) > 256 * 1024:
            self.restored_text = [joined[-256 * 1024:]]

    def text(self, limit: int | None = None) -> str:
        value = "".join(self.restored_text)
        return value[:limit] if limit is not None else value

    def add_reasoning_text(self, text: str, summary: bool = False) -> None:
        if not text:
            return
        attr = "reasoning_summary" if summary else "reasoning_text"
        items = getattr(self, attr)
        items.append(text)
        joined = "".join(items)
        if len(joined) > 64 * 1024:
            setattr(self, attr, [joined[:64 * 1024]])

    def thinking(self, limit: int | None = None) -> str:
        value = "".join(self.reasoning_text) or "".join(self.reasoning_summary)
        return value[:limit] if limit is not None else value


@dataclass
class WsConnection:
    """一条 WebSocket 连接的记账。``conn_sid`` 同时是会话映射的 sid。"""

    flow_id: str
    conn_sid: str
    mode: str = "responses"
    path: str = ""
    host: str = ""
    upstream: str = ""
    source: dict = field(default_factory=dict)
    started_at: float = field(default_factory=time.time)
    turns: list[WsTurn] = field(default_factory=list)
    active: WsTurn | None = None
    blocked: bool = False
    started: bool = False
    finished: bool = False
    close_reason: str = ""
    frames_client: int = 0
    frames_server: int = 0
    bytes_client: int = 0
    bytes_server: int = 0
    # 服务端方向被丢弃的坏帧数（不置 blocked，见 `_ws_drop_server_frame`）。
    dropped_server: int = 0

    def begin_turn(self, model: str = "", response_id: str = "") -> WsTurn:
        if self.active is not None and not self.active.done:
            self.finish_turn("superseded")
        turn = WsTurn(index=max((t.index for t in self.turns), default=0) + 1,
                      sid=self.conn_sid, model=model or "", response_id=response_id or "")
        self.turns.append(turn)
        self.active = turn
        return turn

    def finish_turn(self, status: str = "completed", usage: dict | None = None) -> WsTurn | None:
        turn = self.active
        if turn is None:
            return None
        turn.status = status or "completed"
        turn.done = True
        if usage:
            turn.usage = dict(usage)
        self.active = None
        return turn

    def note_client(self, size: int) -> None:
        self.frames_client += 1
        self.bytes_client += max(0, int(size))

    def note_server(self, size: int) -> None:
        self.frames_server += 1
        self.bytes_server += max(0, int(size))

    def finish(self, reason: str = "") -> WsTurn | None:
        if self.finished:
            return None
        self.finished = True
        self.close_reason = reason or self.close_reason
        return self.finish_turn("interrupted")
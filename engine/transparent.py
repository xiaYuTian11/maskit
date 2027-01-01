"""
mitmproxy 本地显式代理 - 只拦目标站点聊天接口，脱敏请求 + 还原响应。
被 panel.py 以子进程方式启动：
    mitmdump -s transparent.py --listen-host 127.0.0.1 -p 5802 --mode ...

配置读同目录 config.json（panel.py 维护）。
日志输出结构化行供面板解析：SHIELD\\tTYPE\\t...
"""
# 数据面具 Maskit — 本地 LLM 敏感信息脱敏代理
# Copyright (C) 2026 TMW
#
# 本程序是自由软件：你可以依据自由软件基金会发布的 GNU Affero 通用公共许可证
# （版本 3）条款重新分发和/或修改它。
# 本程序基于「希望有用」的目的分发，但不附带任何担保；亦无对适销性或特定用途
# 适用性的默示担保。详见 GNU Affero 通用公共许可证。
# 你应已随本程序收到一份 GNU AGPL 副本；若无，见 <https://www.gnu.org/licenses/>。
import os as _early_os

# OpenBLAS 线程池预分配内存收敛：本地语义识别与 OCR 推理走 onnxruntime 自带 MLAS，
# 限制 OpenBLAS 为单线程可避免单进程数百 MB 的提交内存膨胀；MASKIT_OPENBLAS_THREADS 可覆盖。
# mitmdump 以脚本方式加载本文件时，这段同样在任何 numpy 懒加载之前执行。
if _early_os.environ.get("MASKIT_OPENBLAS_THREADS"):
    _early_os.environ["OPENBLAS_NUM_THREADS"] = _early_os.environ["MASKIT_OPENBLAS_THREADS"]
else:
    _early_os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import asyncio
import bisect
import codecs
import copy
from types import SimpleNamespace
import collections
import concurrent.futures
import threading
import contextlib
import datetime
import ipaddress
import array
import json
import logging
import math
import os
import random
import re
import sys
import time
import secrets
import uuid
import weakref
from pathlib import Path
from mitmproxy import http, ctx, exceptions
from connection_policy import ConnectionGovernance, validate_connection_policy
import upstream_retry as _upstream_retry
from body_buffer import decode_body
import inspection
import onboarding
try:
    import resource_profile as _resource_profile
except Exception:
    _resource_profile = None
try:
    import native_core as _native_core
except Exception:
    _native_core = None
import protocol_contracts as _contracts
import ws_protocol as _wsproto
from urllib.parse import urlparse, unquote, parse_qs
from shield_defaults import (
    DEFAULT_DOMAINS,
    DEFAULT_PATHS,
    DEFAULT_SECRET_PREFIXES,
    DEFAULT_TTL,
    DEFAULT_UPSTREAMS,
    DEFAULT_BUILTIN_RULES,
    DEFAULT_COMMAND_BLOCK,
    SUBSCRIPTION_PORT,
    normalize_subscription_proxy_config,
    subscription_mitm_hosts,
    match_subscription_profile,
    classify_subscription_path,
    KNOWN_PUBLIC_DNS,
    validate_command_regex,
    parse_egress_proxy,
    egress_proxy_url,
    is_true,
    extract_usage as _extract_usage,
)
from event_store import enqueue_event
from event_store import enqueue_audit_event
from event_store import project_event_for_log, stop_log_trace as _stop_log_trace
# CREDENTIAL_LABELS 仍保留 re-export：多处测试与旧调用点按名字取它做口径校验
# （真正判定必须走 is_credential——它还包含用户标记的自定义分类）。
from credential_labels import (CREDENTIAL_LABELS, is_credential,
                               set_credential_categories)
import audit_signals as _audit
import base64
import hashlib
from typing import NamedTuple

# Transport evidence is event-loop owned; workers only read frozen metadata.
_CONNECTIONS = ConnectionGovernance()
_CONNECTION_STATS = {}
_HEARTBEAT = {}
_HEARTBEAT_TASK = None
_METRICS_POOL = None
_CONNECT_STALL = {}
_CONNECT_KILL_TOTAL = {"killed": 0, "ambiguous": 0, "no_conn": 0, "no_task": 0}
_MASK_CANCEL_BY_CLIENT = {}
_MASK_WORK_CONTEXT = threading.local()

# C1 上游传输接管：跨客户端共享的 httpx keep-alive 连接池。
# sidecar 在 takeover=true 的上游首次出现时惰性启动，跑在 mitmproxy 事件循环上。
_C1_SIDECAR = None
_C1_SIDECAR_TASK = None
# 启动失败后不再每条请求重试：一次失败要么来自配置（改完热重载会重置），
# 要么来自端口（重试也不会好），而每条请求都付一次 import + 建池的代价不值。
_C1_SIDECAR_FAILED = False


class _ClientFlowCancelled(asyncio.CancelledError):
    """Client stream ended: return normally from the mitmproxy hook, not its task."""


def _cancel_signal(flow):
    signal = getattr(flow, "_shield_cancel_wakeup", None)
    if signal is None:
        signal = asyncio.Event()
        flow._shield_cancel_wakeup = signal
    return signal


def _dispose_stream(flow):
    stream = getattr(getattr(flow, "response", None), "stream", None)
    dispose = getattr(stream, "_maskit_dispose", None)
    if callable(dispose):
        dispose()


def _on_stream_cancel(flow, reason):
    _dispose_stream(flow)
    flow._shield_cancel_reason = reason
    _cancel_signal(flow).set()
    event = getattr(flow, "_shield_mask_cancel", None)
    if event is not None:
        event.set()
    token = _aux_token(flow)
    owned = token.session_ref if token is not None else None
    _aux_abandon(flow)
    if (owned is not None and not token.submitted
            and not flow.metadata.get("shield_mask_pending")
            and not flow.metadata.get("shield_poll_response")
            and not owned.get("poll_live")):
        _drop(flow.metadata.get("session_id"), expect=owned)


# 响应「已交付完毕」的标记值。只有流式收尾回调（`_sse_stream_factory` 里的 `_finish`）
# 会写它——那是唯一能证明「整条流已交给 mitmproxy」的时刻。整包路径的
# `_transport_complete` 在响应钩子**一开始**就调，不能拿来当「已交付」的判据，
# 两者刻意不共用（见 `_record_client_cancel` 的取舍说明）。
_RESPONSE_CONCLUDED_STREAM_DONE = "stream_done"


def _response_concluded(flow):
    """整条响应是否已交付完毕（判据只此一处，见 `_RESPONSE_CONCLUDED_STREAM_DONE`）。"""
    try:
        metadata = getattr(flow, "metadata", None) or {}
        return metadata.get("shield_response_concluded") == _RESPONSE_CONCLUDED_STREAM_DONE
    except Exception:
        return False


def _flow_error_detail(flow):
    """错误/取消事件的统一诊断串；返回 `(detail, raw)`。

    `error()` 与 `_record_client_cancel` **必须共用同一份**：2026-10-02 实测事故正是
    「先落地的薄记录（只有 reason/failure_phase）把后到的富记录挡掉」，用户拿到一整屏
    没有 bytes/耗时/上游的 CANCEL 行，既分不清真中断与收尾断开，也无从归因。
    `raw` 是 flow.error 的截断文本，供调用方判定事件类型（Client disconnected / DNS）。
    """
    err = getattr(flow, "error", None)
    raw = ""
    try:
        raw = str(err)[:160]
    except Exception:
        pass
    metadata = getattr(flow, "metadata", None) or {}
    request = getattr(flow, "request", None)
    # resp 仅记录是否存在 response 对象；耗时与缺失响应都不能单独证明
    # 复用了坏连接、请求已写出，或上游应用已经处理。
    try:
        elapsed_ms = int((time.time() - float(getattr(request, "timestamp_start", 0) or 0)) * 1000)
    except Exception:
        elapsed_ms = -1
    try:
        req_len = len(request.raw_content or b"")
    except Exception:
        req_len = -1
    err_name = type(err).__name__ if err is not None else "?"
    has_resp = 1 if getattr(flow, "response", None) is not None else 0
    detail = f"[err={err_name} resp={has_resp} req={req_len}B ms={elapsed_ms}] " + raw
    # P0-b：脱敏耗时与「脱敏完成到出错之间等了多久」必须进事件 —— 否则
    # 「卡在脱敏」与「卡在上游」在事件行上长得一模一样（2026-09-28 实测就因此
    # 把 58.5s 的冷缓存脱敏误读成上游问题、又把纯上游慢误判成脱敏问题，来回两次）。
    # upstream_wait 仅为脱敏完成后的累计等待，不代表请求已到达上游。
    # upstream_wait=-1 表示拿不到脱敏完成时刻（例如脱敏未跑完就出错）。
    mask_ms = metadata.get("shield_mask_ms")
    if mask_ms is not None:
        try:
            done_at = metadata.get("shield_mask_done_at")
            upstream_wait = int((time.time() - float(done_at)) * 1000) if done_at else -1
        except Exception:
            upstream_wait = -1
        detail = f"[mask={mask_ms}ms upstream_wait={upstream_wait}ms] " + detail
    # 流式接管中途被切断时 _finish() 不执行，没有 RESTORE 事件可对照，
    # 光看 ERR 无法判断断在哪。带上回调次数/字节数还原现场。
    if metadata.get("shield_streamed"):
        detail = (f"[stream calls={metadata.get('shield_stream_calls')} "
                  f"bytes={metadata.get('shield_stream_bytes')}] " + detail)
    # 走了出口代理的请求，失败时必须标出来：代理不通与上游不通的现象一样
    # （连接超时/被拒），不标注就分不清该查代理还是查上游。
    if metadata.get("shield_via_proxy"):
        detail = "[via egress_proxy] " + detail
    return detail, raw


# ── 失败归因（批次 8 / P0-5）──────────────────────────────────────────────
# 现象层全是「连接断开 / 超时」，但几类成因的处置完全不同，不判就只能靠猜：
#   · client   —— SDK 超时或用户取消（改我们这边没用）；
#   · dns      —— 上游域名解析失败；
#   · proxy    —— 走了出口代理（代理不通与上游不通现象完全一样）；
#   · engine   —— 请求**还没出网**就断了（脱敏未跑完/排队被拒），责任在本机引擎；
#   · upstream —— 其余：脱敏已完成、请求已写出，断在上游或链路上。
# 2026-09-28 实测就因事件行上区分不了后两者，把 58.5s 的冷缓存脱敏误读成上游问题、
# 又把纯上游慢误判成脱敏问题，来回两次。
_CLIENT_FAILURE_HINTS = ("client disconnected", "violation of protocol")
_DNS_FAILURE_HINTS = ("getaddrinfo", "name or service not known",
                      "nodename nor servname", "temporary failure in name resolution")
_FAILURE_OWNERS = frozenset({"client", "dns", "proxy", "engine", "upstream"})

# 上游静默在本机只有一个兜底：mitmproxy 的连接空闲看门狗 `tcp_timeout`
# （12.2.3/12.3.1 默认 600 s，mitmproxy/options.py 的 add_option）。它 `on_timeout` 里
# 取消的是**客户端**读任务（proxy/server.py:344-354），随后 mitmproxy 把这条
# 连接上的失败写成 `Client disconnected.` —— 也就是说「上游首包后彻底没声」和
# 「客户端主动挂断」在现场证据上一模一样，`_CLIENT_FAILURE_HINTS` 会把责任判给
# client。2026-10-09 实测：当天 6 例 605~676 s 的 client_disconnected 只收到
# 1~9 个数据块（最少 569 字节），全是这一类；另有 4 例 646~1066 s 是
# 195~876 块的真·长生成，那种是客户端先放弃，判 client 没错。
# 数字向库要而不写死：mitmproxy 升版改了默认值也不会对不上。
try:  # pragma: no cover - 取决于 mitmproxy 是否可导入（单测环境可导入）
    from mitmproxy.options import Options as _MxOptions
    _UPSTREAM_INACTIVITY_BOUND_S = float(_MxOptions().tcp_timeout)
except Exception:
    _UPSTREAM_INACTIVITY_BOUND_S = 600.0
# 看门狗到点即杀，实测误差在秒级；15 s 余量只为不把「我们自己打点的滞后」当成
# 没到点。落进这个窗口的断开，无论谁先动的手，「上游已连续静默约 tcp_timeout
# 秒」都是真话，而这句话对排查更有用（该查上游/链路，不是催客户端别急）。
_UPSTREAM_IDLE_MARGIN_S = 15.0


def _upstream_idle_seconds(flow, phase):
    """响应流已开、上游连续静默了多久（秒）。前提不成立时返回 None。

    阶段由调用方给（`_record_client_cancel` 的 `phase` 形参），不从 transport 快照
    里再取一次：快照取不到时会退化成 `{"phase": "unknown"}`，拿它当判据等于让这条
    归因在诊断链路自己出问题时静默失效。
    前提：① `phase == "response_stream"`（响应头已到、流正在走）；② 有可比锚点
    ——最后一次收到上游字节的时刻；一个字节都没收到时退回「请求即将出网」的时刻
    （`shield_mask_done_at`），那种情况静默时长即上游首包超时。
    """
    if phase != "response_stream":
        return None
    md = getattr(flow, "metadata", None) or {}
    anchor = md.get("shield_last_byte_at")
    if anchor is None:
        anchor = md.get("shield_mask_done_at")
    if anchor is None:
        return None
    try:
        return time.time() - float(anchor)
    except (TypeError, ValueError):
        return None


def _upstream_idle_killed(flow, phase):
    """这次失败是否该判成「上游静默被掐」。

    判据只写这一处：`_flow_failure_owner` 与 `_record_client_cancel` 都要用，
    各写一遍必然漂移（同 `_response_concluded` 的理由）。

    两种来路，结论相同但确定度不同：
    ① 引擎空闲闸主动落的刀（`_act_stream_idle` 在 flow 上留了 `shield_idle_killed`）——
       动手的人是自己，不必反推，直接认定；
    ② 没人动手却断了，且距最后一次上游字节已满 `tcp_timeout` —— 那是 mitmproxy 的
       连接空闲看门狗掐掉了静默上游，文案却长成 `Client disconnected.`。
    """
    md = getattr(flow, "metadata", None) or {}
    if md.get("shield_idle_killed") is not None:
        return True
    idle = _upstream_idle_seconds(flow, phase)
    return (idle is not None
            and idle >= _UPSTREAM_INACTIVITY_BOUND_S - _UPSTREAM_IDLE_MARGIN_S)


def _flow_failure_owner(flow, raw):
    """判一次失败的**责任方**（见上方 `_FAILURE_OWNERS`）。只取已有事实，不猜。

    拿不准时宁可返回 upstream：既不要把自己的问题说成上游的，也不要把上游的
    问题揽成自己的——两种误判都会把排查引向错误的方向。
    """
    low = (raw or "").lower()
    if any(h in low for h in _CLIENT_FAILURE_HINTS):
        # 「客户端断开」有两种：真客户端，和上游静默到 `tcp_timeout` 被看门狗掐掉
        # ——后者是 mitmproxy 取消了客户端读任务，文案才长成这样。
        transport = (getattr(flow, "metadata", None) or {}).get("transport") or {}
        if _upstream_idle_killed(flow, transport.get("phase")):
            return "upstream"
        return "client"
    if any(h in low for h in _DNS_FAILURE_HINTS):
        return "dns"
    metadata = getattr(flow, "metadata", None) or {}
    if metadata.get("shield_via_proxy"):
        return "proxy"
    # 脱敏完成时刻是「请求即将出网」的唯一里程碑：没落就说明还没走到那一步。
    # 只对真的走过脱敏链路的请求（有 session_id）下这个结论，否则非匹配域名的
    # 透传请求超时也会被算成引擎问题。
    if metadata.get("session_id") and metadata.get("shield_mask_done_at") is None:
        return "engine"
    return "upstream"


def _flow_error_type(flow):
    """异常的**类名**（结构化字段，便于在日志里按类型聚合）。

    `_flow_error_detail` 里已经有 `err=<类名>` 的文字形态，但那是拼进 msg 的字符串，
    筛选/聚合都得正则抠；单独落一个字段才能直接按类型统计（如全部 `ReadTimeout`
    指向上游、全部 `ConnectionResetError` 指向链路）。
    """
    err = getattr(flow, "error", None)
    return type(err).__name__ if err is not None else ""


def _record_client_cancel(flow, phase):
    """记录一次客户端断开。

    **事件层面的取舍**（2026-10-02）：整条响应已交付完毕（流式收尾回调执行过）后客户端
    才关连接时，**不落 CANCEL 事件**。那只是「客户端读完关连接」，不是取消：实测 10-02
    这类记录与 MASK 达到 1:1（1334 / 1450），而带诊断的每一条都伴随已下发内容
    （bytes 最小 951、中位 7.1 KB），纯属噪声。真·未完成的中断照旧记录。

    **但取消信号照旧发出**（`_on_stream_cancel` 的唤醒、`_shield_cancel_recorded` 的置位
    都不改）：AUX 任务与脱敏池的等待者仍要被唤醒，否则就是拿日志噪声换资源泄漏；
    置位还能避免 `error()` 紧接着补发一条同样的记录。

    判据与「是否已完成」用 `_response_concluded`，不在本函数里另写一遍——两条路径各判
    一次必然漂移。范围保守：整包（非流式）响应写出途中被掐断**仍照旧记录**，因为那种
    情况拿不到「body 已写完」的证据。
    """
    if getattr(flow, "_shield_cancel_recorded", False):
        return
    flow._shield_cancel_recorded = True
    if (getattr(flow, "metadata", None) or {}).get("shield_subscription_bypass"):
        return
    _transport_event("error", flow)
    flow.metadata["transport"] = _safe_transport_snapshot(flow)
    if _response_concluded(flow):
        return
    req = getattr(flow, "request", None)
    sid = flow.metadata.get("session_id", "")
    session = _session_get(sid) if sid else None
    source = (session or {}).get("source") or {}
    detail, _raw = _flow_error_detail(flow)
    up_name = flow.metadata.get("shield_upstream") or (session or {}).get("upstream_name") or ""
    model = flow.metadata.get("shield_model") or (session or {}).get("model") or ""
    reason = getattr(flow, "_shield_cancel_reason", "client_disconnected")
    idle_s = _upstream_idle_seconds(flow, phase)
    # CANCEL 的归因默认恒为 client（事件本身就是客户端断开）；`error_type` 仍然带上，
    # 好把「SDK 超时」与「协议错」分开统计。唯一例外：上游静默到 `tcp_timeout` 被
    # mitmproxy 的看门狗掐掉时，它取消的是客户端读任务、文案也是 `Client
    # disconnected.`，此时判 client 等于把方向带偏（该查上游/链路，不是催客户端）。
    # 只改 `client_disconnected` 这一种签名：`client_cancelled` 是我们真的看到了
    # 客户端取消，不跟着翻案。
    idle_killed = reason == "client_disconnected" and _upstream_idle_killed(flow, phase)
    if idle_killed:
        reason = "upstream_idle"
    _emit("CANCEL", sid=sid,
          host=getattr(req, "host", ""), method=getattr(req, "method", ""),
          path=str(getattr(req, "path", "")).split("?", 1)[0],
          reason=reason,
          failure_phase=phase, transport=_transport_snapshot(flow),
          failure_owner="upstream" if idle_killed else "client",
          upstream_idle_s=(round(idle_s, 1) if idle_s is not None else None),
          error_type=_flow_error_type(flow),
          msg="flow_error:" + detail, upstream=up_name, model=model, **source)


_CONNECTIONS.on_cancel = _on_stream_cancel


def _transport_event(name, *args):
    try:
        getattr(_CONNECTIONS, name)(*args)
    except Exception:
        _CONNECTIONS.observation_errors += 1


def _safe_transport_snapshot(flow):
    try:
        return _CONNECTIONS.snapshot(flow)
    except Exception:
        # Diagnostic failures (including non-weakrefable test flows) cannot affect traffic.
        _CONNECTIONS.observation_errors += 1
        return {"phase": "unknown", "evidence_complete": False}


def _transport_snapshot(flow):
    return dict((getattr(flow, "metadata", None) or {}).get("transport") or {})


def _transport_complete(flow):
    _transport_event("response_complete", flow)
    flow.metadata["transport"] = _safe_transport_snapshot(flow)


def requestheaders(flow):
    # Also guard live option changes: rejection must precede any body forwarding.
    if getattr(getattr(ctx, "options", None), "stream_large_bodies", None) is not None:
        flow.response = http.Response.make(
            503, b'{"error":{"code":"unsafe_request_streaming"}}',
            {"content-type": "application/json"})


def configure(updated):
    # Automatic body streaming can send plaintext before request() masks it.
    if getattr(getattr(ctx, "options", None), "stream_large_bodies", None) is not None:
        raise exceptions.OptionsError("Maskit requires stream_large_bodies to remain unset")


def _hop_task_candidates(tasks, address, peername):
    """The mitmproxy task(s) establishing exactly this hop.

    mitmproxy names them ``server connection handler <address>`` and tags the task with
    the owning client peername (`utils/asyncio_utils.set_task_debug_info`), so this
    resolves the hop from outside without holding any mitmproxy object. Anything but
    exactly one hit is left alone: a *second* handshake to the same address from the
    same client connection is a fact we do not have, and guessing would kill a healthy
    request. A rename upstream degrades to "no match" = today's behaviour, not to a
    wrong cancel.
    """
    want = f"server connection handler {address}"
    return [task for task in tasks
            if task.get_name() == want and getattr(task, "client", None) == peername
            and not task.done()]


def _act_handshake_kills(stalled):
    """Bound a pre-send handshake by cancelling exactly the task that owns that hop.

    mitmproxy's `open_connection` catches the resulting CancelledError, records
    `connection.error`, fires `server_connect_error` and completes the command with the
    error, so the flow dies through mitmproxy's own path and the client gets a clean 502
    instead of a 127 s silence. We never fabricate a response here: nothing was sent
    upstream, so nothing unscanned or un-restored is being passed on.

    `stalled` is per hop (see `ConnectionGovernance.stalled_before_send`), which is also
    how the flows sharing a pending connection die: together, via mitmproxy, once.
    """
    counters = {"killed": 0, "ambiguous": 0, "no_conn": 0, "no_task": 0}
    if not _CONNECT_KILL or not stalled:
        return counters
    tasks = list(asyncio.all_tasks())
    for conn_id, _phase, address, peer in stalled:
        if not address or not peer:
            counters["no_conn"] += 1
            continue
        if not _CONNECTIONS.claim_handshake_kill(conn_id):
            continue
        hits = _hop_task_candidates(tasks, address, peer)
        if len(hits) > 1:
            counters["ambiguous"] += 1
        elif not hits:
            counters["no_task"] += 1
        else:
            hits[0].cancel()
            _CONNECTIONS.confirm_handshake_kill(conn_id)
            counters["killed"] += 1
    return counters


async def _heartbeat_loop():
    global _CONNECTION_STATS, _HEARTBEAT, _CONNECT_STALL
    loop = asyncio.get_running_loop()
    expected = loop.time()
    last_hb_key = None
    last_hb_write = 0.0
    while True:
        _CONNECTION_STATS = _CONNECTIONS.stats()
        # 只能在事件循环上算：_flows/_connections 由循环独占，metrics 线程读它会竞态。
        stalled = _CONNECTIONS.stalled_before_send(_CONNECT_STALL_S)
        for key, value in _act_handshake_kills(stalled).items():
            _CONNECT_KILL_TOTAL[key] += value
        # 响应流空闲闸：同一把刀，砍在另一个阶段（首包之后的静默，见 `_act_stream_idle`）
        for key, value in _act_stream_idle().items():
            _STREAM_IDLE_TOTAL[key] += value
        _CONNECT_STALL = {
            "stalled": len(stalled),
            "phases": sorted({phase for _conn, phase, _addr, _peer in stalled}),
        }
        _HEARTBEAT = {"generated_at": int(time.time()),
                      "loop_lag_ms": round(max(0, loop.time() - expected) * 1000, 2)}
        # 仅在关键状态变化（如连接归零/发生中断）或满 10s 才落盘，避免稳态每 2s force=True 原子写盘（降 80% I/O）。
        hb_key = (
            _CONNECTION_STATS.get("inflight", 0),
            len(stalled),
            sum(_CONNECT_KILL_TOTAL.values()),
            sum(_STREAM_IDLE_TOTAL.values()),
        )
        now_m = loop.time()
        if hb_key != last_hb_key or (now_m - last_hb_write) >= 10.0:
            last_hb_key = hb_key
            last_hb_write = now_m
            await loop.run_in_executor(_METRICS_POOL, write_runtime_metrics, True)
        expected = loop.time() + 2.0
        await asyncio.sleep(2.0)


def running():
    global _HEARTBEAT_TASK, _METRICS_POOL
    configure(set())
    if _HEARTBEAT_TASK is not None and not _HEARTBEAT_TASK.done():
        return
    _transport_event("running")
    _METRICS_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="maskit-metrics")
    _HEARTBEAT_TASK = asyncio.get_running_loop().create_task(_heartbeat_loop())


def _c1_any_takeover_enabled():
    """检查是否有上游开启了 takeover。"""
    try:
        for up in UPSTREAMS:
            if is_true(up.get("takeover")):
                return True
    except Exception:
        pass
    return False


def _c1_egress_proxy_url(settings):
    """从 `_read_settings()` 的结果里取出口代理 URL（httpx 要文本，不是 ServerSpec）。

    只是 `shield_defaults.egress_proxy_url` 的一层薄封装——形状判据归它，本函数只负责
    从设置字典里挑出那个键。为什么要有这一层：见 `egress_proxy_url` 的 docstring
    （sidecar 第一版照 config.json 的形状读元组，`start()` 当场 AttributeError）。
    """
    return egress_proxy_url((settings or {}).get("egress_proxy"))


async def _c1_ensure_started():
    """惰性启动 C1 sidecar（在 request hook 的 async 上下文里调用）。

    sidecar 只在至少一个上游开启了 takeover 时才启动。
    首次调用会 await 启动完成；后续调用是 no-op。

    **启动失败绝不让请求跟着炸**：takeover 是「换一条更快的路」，不是「不提供服务的
    前提」。失败就把 sidecar 摘掉、置起 `_C1_SIDECAR_FAILED` 并记一条日志，本次以及
    后续请求都退回原直连路径（= 这个特性还没上线时的行为）。
    """
    global _C1_SIDECAR, _C1_SIDECAR_TASK, _C1_SIDECAR_FAILED
    if _C1_SIDECAR is not None or _C1_SIDECAR_FAILED:
        return
    if not _c1_any_takeover_enabled():
        return
    if _C1_SIDECAR_TASK is not None:
        # 并发请求：等在建的这一次。失败已由发起方处理，这里只负责不被异常带走。
        try:
            await _C1_SIDECAR_TASK
        except Exception:
            pass
        return
    try:
        from upstream_sidecar import UpstreamSidecar
    except Exception as e:
        _C1_SIDECAR_FAILED = True
        _log("[C1] 导入 upstream_sidecar 失败（%s）：takeover 已配置但不生效，"
             "退回直连。打包态缺模块属构建事故，见 tests/test_engine_packaging.py" % e)
        return
    sidecar = UpstreamSidecar(_read_settings() or {})
    task = asyncio.get_running_loop().create_task(sidecar.start())
    _C1_SIDECAR_TASK = task
    try:
        await task
    except Exception as e:
        _C1_SIDECAR_TASK = None
        _C1_SIDECAR_FAILED = True
        _retire_sidecar(sidecar)
        # 归因写全：用户只看到「开关开了但没加速」时，这句话是唯一线索。
        _log("[C1] sidecar 启动失败（%s: %s）：退回直连路径，"
             "配置热重载后可重试" % (type(e).__name__, e))
        return
    _C1_SIDECAR_TASK = None
    _C1_SIDECAR = sidecar
    _log("[C1] sidecar started on port %d (httpx cross-client keep-alive pool)" % sidecar.port)


def _retire_sidecar(sidecar):
    """尽力释放一个没启用成功/已被换下的 sidecar（连接池、监听套接字）。"""
    if sidecar is None:
        return
    try:
        asyncio.get_running_loop().create_task(sidecar.stop())
    except RuntimeError:
        pass
    except Exception:
        pass


def _c1_stop():
    """同步关闭 C1 sidecar（在 done() 里调用）。"""
    global _C1_SIDECAR, _C1_SIDECAR_TASK, _C1_SIDECAR_FAILED
    if _C1_SIDECAR_TASK is not None:
        _C1_SIDECAR_TASK.cancel()
        _C1_SIDECAR_TASK = None
    if _C1_SIDECAR is not None:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            loop.create_task(_C1_SIDECAR.stop())
        else:
            asyncio.run(_C1_SIDECAR.stop())
        _C1_SIDECAR = None
    _C1_SIDECAR_FAILED = False


def _c1_expected_origins():
    """当前路由表声明的上游 origin 集合（= sidecar 白名单应有的内容）。

    与 sidecar 同源（共用 `upstream_sidecar.allowed_origins_for`），读的是热重载后刚
    发布的 `UPSTREAMS`——与 `_c1_any_takeover_enabled()` 同一份表，避免“按 A 判要不要
    接管、按 B 判白名单”这种判据分裂。模块缺失时返回 None：那时 sidecar 也起不来，
    属于另一条已归因的失败路径（`_c1_ensure_started` 会记日志）。
    """
    try:
        from upstream_sidecar import allowed_origins_for
    except Exception:
        return None
    try:
        return allowed_origins_for(UPSTREAMS)
    except Exception:
        return None


def _c1_reconcile(settings):
    """配置热重载后让 sidecar 与配置对齐。

    不处理就会留下三种「面板说了不算」的状态（②见 2026-10-10 审计，③见 2026-10-13）：
    ① 用户把 takeover 全关掉——监听与连接池照旧在跑，面板开关和真实数据路径解耦；
    ② 用户改了出口代理——sidecar 在**构造时**就把 egress 读进了 httpx 客户端，
       热重载不重读，等于「改了代理但转发照旧」，且没有任何提示；
    ③ 用户改了上游 target——白名单同样是构造时定型的：热重载不重算，新 origin 就
       不在白名单里，而 sidecar 对白名单外的 origin 是 **403 拒转**，不是「启动失败」
       那条会退回直连的路径，于是没有任何回退、也没有提示，用户只看到「开关开着、
       请求全挂」。比对用**全量 target** 而不是「仅接管中的 target」：白名单本来就是
       全量构建的，而且用户可能先改 target、随后才给该上游开 takeover——只比接管
       子集的话，后一步不会触发换代，新 origin 照样 403。
    这里只负责「摘下来交给循环去关」；重建由下一条请求的 `_c1_ensure_started()`
    按新配置惰性完成（`_C1_SIDECAR_FAILED` 一并清零，好让此前失败的配置改完能重试）。
    """
    global _C1_SIDECAR, _C1_SIDECAR_TASK, _C1_SIDECAR_FAILED
    if _C1_SIDECAR is None:
        _C1_SIDECAR_FAILED = False
        return
    # 三条判据各自独立归因：只写「配置已变更」的话，用户拿不到「为什么这次要换代」。
    why = []
    if not _c1_any_takeover_enabled():
        why.append("接管已全部关闭")
    if _c1_egress_proxy_url(settings) != _C1_SIDECAR.egress_url:
        why.append("出口代理 %s -> %s" % (_C1_SIDECAR.egress_url or "off",
                                          _c1_egress_proxy_url(settings) or "off"))
    expected = _c1_expected_origins()
    if expected is not None and expected != _C1_SIDECAR.allowed_origins:
        why.append("上游白名单 +[%s] -[%s]" % (
            ",".join(sorted(expected - _C1_SIDECAR.allowed_origins)[:3]) or "-",
            ",".join(sorted(_C1_SIDECAR.allowed_origins - expected)[:3]) or "-"))
    if not why:
        return
    old, _C1_SIDECAR = _C1_SIDECAR, None
    _C1_SIDECAR_TASK = None
    _C1_SIDECAR_FAILED = False
    _log("[C1] 配置已变更（%s）：停用旧连接池，下一条请求按新配置重建" % "；".join(why))
    _retire_sidecar(old)


def _upstream_host_of(flow):
    """这条 flow 的**真实上游** host（不是 mitmproxy 实际连的那个）。

    takeover 把 `flow.request.host` 改成了环回 sidecar，而下游四类判据
    （`is_target` / `STREAM_EXCLUDE_HOSTS` / 事件里的 host 字段 / 日志）要的是
    真实上游域名——照 `request.host` 读会把「排除某域名不流式」这类配置整个失效。
    """
    md = getattr(flow, "metadata", None) or {}
    real = md.get("shield_upstream_host")
    if real:
        return real
    return getattr(flow.request, "host", None) or flow.request.pretty_host


def _c1_apply_takeover(flow, up, path):
    """在 apply_reverse_routing 里调用：takeover=true 且 sidecar 就绪时改写到 sidecar。

    返回改写后的最终请求路径（含上游 target 的路径前缀），未接管时返回 None。

    `X-Maskit-Upstream` 只带 **origin**（scheme://host:port），路径前缀与 query 由
    这里用 `_merge_path_and_query` 拼进 `flow.request.path`——与非接管路径**同一份**
    拼接逻辑。第一版把 target 整串塞进头里、又不拼前缀，于是 sidecar 的
    `upstream_url + path` 对 `https://…/v1` 这类 target 会拼出 `/v1/v1/…`，
    而 target 上的 `?api-version=` 参数会整个丢掉（Azure 式上游必挂）。
    """
    if not is_true(up.get("takeover")) or _C1_SIDECAR is None or not _C1_SIDECAR.is_running:
        return None
    # C1 sidecar 只实现了 HTTP 转发，101 Switching Protocols 会被它吃掉；
    # WS 必须留在 mitmproxy 自己的上游连接里，才能拿到逐帧钩子。
    try:
        if _is_websocket_upgrade(flow):
            return None
    except Exception:
        pass
    try:
        host, port, scheme, path_prefix, query_prefix = _parse_upstream_target(up["target"])
        if not host:
            return None
        final = _merge_path_and_query(path_prefix, query_prefix, path)
        flow.request.host = "127.0.0.1"
        flow.request.port = _C1_SIDECAR.port
        flow.request.scheme = "http"
        flow.request.path = final
        flow.request.headers["Host"] = "127.0.0.1:%d" % _C1_SIDECAR.port
        flow.request.headers["X-Maskit-Upstream"] = "%s://%s:%d" % (scheme, host, port)
        flow.request.headers["X-Maskit-Upstream-Name"] = up.get("name", "")
        # 告诉 sidecar 是否走出口代理（sidecar 自己管，避免 mitmproxy 把本地连接也代理了）
        if is_true(up.get("use_proxy")):
            flow.request.headers["X-Maskit-Use-Proxy"] = "true"
            flow.metadata["shield_via_proxy"] = True
        # 真实上游域名留给下游判据（见 `_upstream_host_of`）
        flow.metadata["shield_upstream_host"] = host
        flow.metadata["shield_takeover"] = True
        return final
    except Exception as e:
        # 改写失败不影响转发：退回原直连路径，但必须留痕，否则「没加速」无从归因
        _log("[C1] 接管改写失败（%s: %s）：本条走直连" % (type(e).__name__, e))
        return None


def done():
    global _HEARTBEAT_TASK, _METRICS_POOL
    _c1_stop()
    with _WS_LOCK:
        ws_conns = list(_WS_CONNS.values())
        _WS_CONNS.clear()
    for conn in ws_conns:
        _drop(conn.conn_sid)
    if _HEARTBEAT_TASK is not None:
        _HEARTBEAT_TASK.cancel()
        _HEARTBEAT_TASK = None
    if _METRICS_POOL is not None:
        _METRICS_POOL.shutdown(wait=False, cancel_futures=True)
        _METRICS_POOL = None
    for events in _MASK_CANCEL_BY_CLIENT.values():
        for event in events:
            event.set()
    _MASK_CANCEL_BY_CLIENT.clear()
    _transport_event("done")


def client_disconnected(client):
    for event in _MASK_CANCEL_BY_CLIENT.get(str(client.id), ()):
        event.set()


def server_connect(data):
    _transport_event("server_connect", data)


def server_connected(data):
    _transport_event("server_connected", data)


def server_connect_error(data):
    _transport_event("server_connect_error", data)


def server_disconnected(data):
    _transport_event("server_disconnected", data)


def tls_start_server(data):
    _transport_event("tls_start_server", data)


def tls_established_server(data):
    _transport_event("tls_established_server", data)


def tls_failed_server(data):
    _transport_event("tls_failed_server", data)


def tls_clienthello(data):
    """Only the subscription child filters TLS; unrelated destinations remain tunnels."""
    if not _SUBSCRIPTION_SIDECAR:
        return
    _maybe_reload()
    allowed = _active_mitm_hosts_for_port(None)
    hello = getattr(data, "client_hello", None)
    sni = str(getattr(hello, "sni", "") or "").strip().lower().rstrip(".")
    if not sni or not any(_host_matches(sni, h) for h in allowed):
        data.ignore_connection = True


def http_connect(flow):
    if _SUBSCRIPTION_SIDECAR:
        _maybe_reload()
        if not SUBSCRIPTION_PROXY.get("enabled"):
            flow.response = http.Response.make(
                503, b'{"error":"subscription_proxy_stopped","blocking":true}',
                {"content-type": "application/json"})


# 内置正则规则（敏感词字面在 config.json，正则规则固定，避免 UI 误改）
ID_BOUND_L = r"(?<![A-Za-z0-9])"
ID_BOUND_R = r"(?![A-Za-z0-9])"
# IP 专用右边界：额外挡掉「后面还跟着 .数字」的情况。
# 原来只用 ID_BOUND_R，`编号 192.168.1.1.1` 会把前 4 段当 IP 打码、剩个孤零零的
# `.1` 在后面，用户看到的是被截半的编号。5 段以上不是 IPv4，直接放过。
IP_BOUND_R = r"(?![A-Za-z0-9]|\.\d)"

# 公网 IPv4 专用边界：强防误伤定宽断言
# 左边界：挡住字母数字、字母数字连字符/下划线（lib-1.2.3.4/app_1.2.3.4）、包名域名点号前缀与多段版本截断
IP_PUBLIC_BOUND_L = r"(?<![A-Za-z0-9][-_])(?<![A-Za-z0-9]\.)(?<![A-Za-z0-9])"
# 右边界：挡住字母数字、点号文件后缀（.jar/.tar.gz/.js）与连字符标签/构建号后缀（-beta/-SNAPSHOT/-5）
IP_PUBLIC_BOUND_R = r"(?![A-Za-z0-9]|\.[A-Za-z0-9]|[-_][A-Za-z0-9])"
RULES = [
    # PEM 私钥整块替换（最高危凭据，形态固定零误报）——审计规则专项 P0。
    # 多行匹配：-----BEGIN ... PRIVATE KEY----- 到 -----END ... PRIVATE KEY-----
    # 整块替换成单个占位符，不逐行扫描。
    #
    # ⚠️ 中间段绝不能写成 `[\s\S]{20,}?`（2026-09-24 修）：没有 END 时惰性量词会从
    # **每一个** BEGIN 位置一路尝试到字符串末尾，实测 1.49MB + 200 个未闭合私钥头
    # 耗 870ms（典型 O(n²)，且这段跑在脱敏管线上，等于把请求拖慢）。
    # 换成「不跨 `--`」的定长字符类后，每个起点扫到下一个 `--` 就失败：真实 PEM
    # 正文是 base64（字母表里没有 `-`），所以语义不变，代价降为线性。
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----(?:[^-]|-(?!-)){20,}?-----END[^-]*PRIVATE KEY-----"), "PRIVATE_KEY", 0),
    (re.compile(r"(?<![A-Za-z0-9_-])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}(?![A-Za-z0-9_-])"), "API_KEY", 0),
    # GitHub fine-grained PAT: github_pat_<22>_<59+>（2022 GA，现为 GitHub 推荐默认形态）。
    # 老的 ghp_ 规则匹配不到它（前缀不同），实测 github_pat_... 整串漏检。
    # 前缀极其独特，无误报风险。
    (re.compile(r"(?<![A-Za-z0-9_-])github_pat_[A-Za-z0-9_]{50,}(?![A-Za-z0-9_-])"), "API_KEY", 0),
    # 云厂商 AK 家族（审计规则专项 P1）：形态固定零误报。
    # Google API Key: AIza[0-9A-Za-z_-]{35,38}（实际长度 39-42，AIza + 35~38）
    (re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35,38}(?![A-Za-z0-9_-])"), "API_KEY", 0),
    # 阿里云 AK: LTAI[A-Za-z0-9]{12,20}
    (re.compile(r"(?<![A-Za-z0-9_-])LTAI[A-Za-z0-9]{12,20}(?![A-Za-z0-9_-])"), "ACCESS_KEY", 0),
    # 腾讯云 SecretId: AKID + 32 位。上界原为 20，比真实长度短一截，
    # 后缀 (?![A-Za-z0-9_-]) 又要求整串吃完 → 真实 36 位 SecretId 恒不命中
    # （实测 36 位示例串完全漏检）。放宽到 32。
    (re.compile(r"(?<![A-Za-z0-9_-])AKID[A-Za-z0-9]{13,32}(?![A-Za-z0-9_-])"), "ACCESS_KEY", 0),
    # Slack Token: xox[baprs]-[0-9A-Za-z-]{10,}
    (re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[0-9A-Za-z-]{10,}(?![A-Za-z0-9-])"), "API_KEY", 0),
    # Stripe Key: [sr]k_(live|test)_[0-9A-Za-z]{20,}
    (re.compile(r"(?<![A-Za-z0-9_-])[sr]k_(?:live|test)_[0-9A-Za-z]{20,}(?![A-Za-z0-9])"), "API_KEY", 0),
    # 飞书 app: cli_[a-z0-9]{16,} / 钉钉: ding[a-z0-9]{6,}
    (re.compile(r"(?<![A-Za-z0-9_-])cli_[a-z0-9]{16,}(?![a-z0-9])"), "API_KEY", 0),
    (re.compile(r"(?<![A-Za-z0-9_-])ding[a-z0-9]{6,}(?![a-z0-9])"), "API_KEY", 0),
    (re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"), "ACCESS_KEY", 0),
    # AWS SecretAccessKey：40 位 base64（含 / 和 +）。裸串不敢匹配——任何 40 位
    # base64 摘要都会中招（误报优先级高于覆盖率），所以只认「键名 = 值」形态。
    # 这半边才是能直接花钱的：AKIA 泄漏本身无害，配上 SK 才能签请求。
    # 现有 SECRET 规则救不了它：值字符类不含 / 且有 (?!/) 前瞻，实测整串漏检。
    (re.compile(r"(?i)aws[_-]?secret[_-]?access[_-]?key[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"), "ACCESS_KEY", 1),
    (re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])"), "JWT", 0),
    (re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{20,})"), "TOKEN", 1),
    # SECRET 值排除 {}：占位符 {{LABEL_hex}} 不再被当值二次替换（曾把
    # api_key=sk-xxx → 前缀规则先换占位符 → SECRET 再把占位符包一层，
    # 响应还原时嵌套占位符残留）。
    # 值：ASCII 无空白、不以 / 开头（/token=/api_key= 说明文案误报源）、
    # 不含换行/引号/中文/括号、且不含 .（曾把代码方法名/成员访问
    # ModelUtils.toStringSafe、getSecret 当凭据脱敏——真实凭据无点）。
    # 值还须含数字或特殊符号（(?=.*[0-9!@#$%^&*])）：纯字母标识符
    # （CamelCase 方法名/变量名）不再误报，真实凭据几乎必含数字/符号。
    # 键名与值两侧的引号都要吃掉：真实泄漏面大量来自用户直接粘 .env / JSON / YAML
    # 配置块（{"api_key": "sk..."} / password="hunter2000"），只认裸 key=value 会整块漏。
    # 引号只作可选边界、不进捕获组（组 2 仍是纯值），还原时不会把引号一起吞掉。
    # 关键词必须同时覆盖中英文、分隔符必须同时覆盖半角与全角：本产品面向中文用户，
    # 提示词里写的是「安装令牌：xxx」「数据库密码：xxx」，而原规则只认英文关键词 +
    # 半角 [:=]，实测 5/7 的中文凭据场景整条原文上行（SHIELD-CRED-CJK-001）。
    # 中文关键词不需要英文那种 (?<![A-Za-z0-9_.]) 边界：汉字本就不在该字符类里。
    # 值的字符类不含汉字，所以「密码：请联系管理员」这类正常中文句子不会误报。
    #
    # ── 键名后缀通配（2026-10-25，真机事件库复盘驱动）──────────────────
    # 旧写法的关键词两侧是硬边界 `(?<![A-Za-z0-9_.])` / `(?![A-Za-z0-9_.])`，
    # 于是只认**裸关键词**（`password=`）。而真实泄漏面几乎全是带前缀或点号的：
    # `DB_PASSWORD=` / `MYSQL_ROOT_PASSWORD=` / `OPENAI_API_KEY=` / `db.password=`。
    #
    # 现在改为：直接从关键词起头，仅允许在关键词**之后**追加后缀 `[A-Za-z0-9_.-]{0,64}`；
    # 关键词之前**故意既不加前缀通配，也不加 `(?<![A-Za-z0-9_])` lookbehind**：
    #   - 若加 lookbehind，`DB_PASSWORD` / `GITHUB_TOKEN` / `db.password` 因关键词前紧挨
    #     `_` 或 `.` 会全部漏掉；不加则天然从 `PASSWORD` / `TOKEN` / `password` 起步命中；
    #   - 若加前缀通配 `[A-Za-z0-9_.-]{0,64}`，1MB 中文文本耗时实测从 34ms 涨到 90ms
    #     （脱敏总耗时从 63ms/MB 涨到 95ms/MB），且容易引发回溯退化。
    # 代价是命中窗口 `m.group(0)` 不包含关键词前的那段前缀（如 `max_tokens` 只传进
    # `tokens=`），JSON 数值字段如 `max_tokens` 由 `_MASK_SKIP_NUMERIC_KEYS` 在结构层豁免；
    # 含后缀或独立计数字段由 `_secret_value_ok()` 在值语义上收窄（只放行纯数字计数词、
    # 代码标识符，如 `tokens_remaining=100000` / `secretName: Uint8Array`）。
    # 判值前必须用 `_secret_key_context()` 把关键词前紧邻的前缀补回 key_name，否则
    # `input_tokens=123456` 只看到 `tokens=`，计数词豁免永不生效（2026-12-21 真机修）。
    # 后缀上限 64 将回溯钉死在常数级（`test_regressions.py` 对抗串用例锁定）。
    (re.compile(
        r"(?i)(?:(?:password|passwd|pwd|secret|token|api[_-]?key"
        r"|access[_-]?key|private[_-]?key)"
        r"[A-Za-z0-9_.-]{0,64}"
        # 中文关键词作为同一条规则的第二分支：拆成两条会多一次全文扫描
        # （实测 1MB 文本上每条 ~54ms，合并后只付一次）。
        r"|(?:密码|口令|令牌|密钥|秘钥|密匙|凭据|凭证|私钥|授权码|访问密钥|接口密钥))"
        r"[\"'“”「」]?\s*[:=：＝]\s*[\"'“”「」]?(?!/)"
        r"(?=[A-Za-z0-9!@#$%^&*_~+=-]*[0-9!@#$%^&*])"
        r"([A-Za-z0-9!@#$%^&*_~+=-]{6,64})(?![A-Za-z0-9!@#$%^&*_~+=-])"
    ), "SECRET", 1),

    # 连接串密码：scheme://user:pass@host 与无用户名 scheme://:pass@host（如 Redis / PAT）形态，
    # 只脱密码组（第 1 捕获组），保留 scheme/user/host——模型仍能理解这是连接串（审计规则专项 P0）。
    # EMAIL 规则的注释里曾提到 postgres://user:secret123@db.internal 被误当邮箱，
    # 修了误报但没补漏检。
    # scheme 段必须封顶 {0,63}：`[a-z0-9+.-]*` 无上限时，在「大量词起始位置 +
    # 长 [a-z0-9+.-] 连续段」的文本上是 O(N²)——实测 8/16/32KB 为 82/335/1345ms
    # （每次翻倍 ≈4x），同步阻塞 event loop。封顶后 32KB 降到 7.4ms、倍率 2.0。
    # 真实 scheme 最长不到 40 字符，封顶不损失任何匹配。
    # 注意：`_smoke_data/_rxstress.py` 对这个模式是**假阴性**（它的对抗串
    # `"x://" + "a"*n + ":"` 只有 2 个 \b 起点，形不成乘积），语料已补齐。
    (re.compile(r"(?i)\b[a-z][a-z0-9+.-]{0,63}://[^\s:@/]*:([^\s@/]{4,})@"), "CONNSTR", 1),
    # 手机号：连续 11 位，或 138-1234-5678 / 138 1234 5678（分隔符仅 - 或空白）；
    # +86 前缀整体脱敏（曾只脱 138... 部分，国家码原文残留）。
    # 加号可省（8613812345678 是国内表单/短信网关最常见写法）：国家码后紧跟
    # 1[3-9] 且两侧有非字母数字边界，与时间戳（17xxxxxxxxxxx）、订单号形态不冲突，
    # 实测 commit 8613812345678abcdef 因右边界含字母仍不命中。
    # 手机号：连续 11 位，或 138-1234-5678 / 138 1234 5678（分隔符仅 - 或空白）；
    # +86 / 0086 / (86) 前缀整体脱敏。
    # 分组分隔符必须前后一致（反向引用），或整体无分隔。
    (re.compile(ID_BOUND_L + r"(?:(?:\+?86|0086|[\(（]\+?86[\)）])[\s-]?)?1[3-9]\d(?:([-\s])\d{4}\1\d{4}|\d{8})" + ID_BOUND_R), "PHONE", 0),
    # 邮箱：本地部分首字符须为字母/数字/下划线/中文（排除 +- 等符号，防止 Git diff 的 +
    # 符号或列表 - 符号被当成用户名一部分吞噬）。
    # 本地部分前不能紧跟其他词法字符；不再带 : 负向断言：它本意是防
    # user:pass@host 连接串误伤，但副作用是「邮箱:zhang@example.com」（半角冒号紧贴
    # 地址）整段漏检，纯文本请求同样明文上行（2026-10-30 实测）。连接串误伤由
    # CONNSTR 先行替换密码组 + exempt_conn 重叠豁免双保险；末尾另加 (?!@)：
    # `密码@主机名@邮箱` 里第一个命中是被 @ 紧跟的“域名”，实为连接串主机名，
    # 拒掉它才能让 finditer 继续命中后面真正的邮箱（否则豁免跳过后区间已被吞）。
    # 下划线必须留在首字符类里：它同时在负向断言集合内，两边都排除会让 `某个邮箱字面量`
    # 整段不匹配（首字符不是 `_`、从 `s` 起又被断言挡住）→ 明文漏检（2026-09 复审）。
    (re.compile(r"(?<![A-Za-z0-9._\u4e00-\u9fff])[a-zA-Z0-9_\u4e00-\u9fff][\u4e00-\u9fffA-Za-z0-9._%+-]{0,63}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z\u4e00-\u9fff]{2,}(?![A-Za-z0-9._%+-])(?!@)"), "EMAIL", 0),
    # 座机：3位区号(010/02x)或4位区号(03xx-09xx) + 分隔符/括号 + 7-8位本地号 + 可选分机号。
    (re.compile(
        ID_BOUND_L +
        r"(?:(?:\+?86|0086|[\(（]\+?86[\)）])[\s-]?)?"
        r"(?:"
          r"[\(（]0(?:10|2\d|[3-9]\d{2})[\)）][\s-]?[2-9]\d{6,7}"
          r"|"
          r"0(?:10|2\d|[3-9]\d{2})[-\s][2-9]\d{6,7}"
        r")"
        r"(?:[-\s]?(?:转|分机|ext|x|#)[-\s]?\d{1,5})?" +
        ID_BOUND_R,
        re.IGNORECASE
    ), "LANDLINE", 0),
    # 车牌：汉字省份 + 字母 + 5 位普通 / 6 位新能源
    # 车牌：省份简称 + 发牌机关字母 + 5-6 位车身。
    # **车身必须含至少一个数字**（0.1.15 修，实测误报 233 次）：左边界
    # `(?<![A-Za-z0-9])` 只挡 ASCII、挡不住汉字，而「新」是新疆简称——
    # 于是 `更新README.md` 里的「新README」被整段当成车牌脱掉，
    # 用户看到自己的文档名变成 {{PLATE_xxx}}。真车牌车身几乎必有数字，
    # README / ABCDEF 这类全字母串没有，一个前瞻就能分开，不必枚举词表。
    # 代价：全字母的个性化车牌会漏——那种在国内不发牌，可接受。
    (re.compile(r"(?<![A-Za-z0-9])[京津沪渝冀豫云辽黑湘皖鲁新苏浙赣鄂桂甘晋蒙陕吉闽贵粤青藏川宁琼使领][A-Z](?=[A-Z0-9]{0,5}\d)[A-Z0-9]{5,6}(?![A-Z0-9])"), "PLATE", 0),
    # 单位/机构名称：两个 NER 后端都靠不住（AstrLink 标签集里根本没有机构名，
    # 内置中文 BERT 在「甲方：XX有限公司」这类句式上常漏），而「工作单位」是
    # 常见泄漏点。这里用**确定性后缀 + 标点左锤**兑付。
    #
    # 为何必须锚定左边界（2026-12-09 实测踩过）：不锚定时字符类会贪婪向左吃掉动词，
    # 「就职于XX有限公司」整句被换成一个占位符，模型看到的是 `{{ORGNAME_x}}，担任…`，
    # 主语与介词一起消失。要求前面是标点/空白/行首/引号，主体就不会跨词。
    # 代价：「就职于XX有限公司」这种无标点句式不命中 —— 那是 NER 的活，
    # 且错吃动词比漏一条更糟（会改坏语义）。
    #
    # 2026-12-21 收紧：前缀字符类由「除标点外任意 2-40 字」收窄为**机构名可能
    # 出现的字符**（汉字/字母/数字/`·`/`&`）。原字符类连 `*`、引号、`↔` 都吃，
    # 真机一次请求 25 个 ORG_NAME 里 19 个是「XX银行」句子碎片（获取银行、
    # 如果银行、确认银行、对比银行、前置机连不上银行……），其中带 `**`/引号
    # 的形态（`**银行`、`后台“银行`、`符合**银企互联客户端↔银行`）直接由
    # 字符类挡掉；纯文字的碎片交给 `_org_name_rule_ok` 做语法过滤。
    # 上下文里满是 `{{ORGNAME_xxxxxx}}` 还会诱发模型照猫画虎自造占位符
    # （实测 {{ORGNAME_ykhxjk}} / {{ORGNAME_mhtpjj}}），所以这层误报必须压掉。
    (re.compile(
        r"(?:(?<=[\s，。；：、！？,.;:!?\"'（(\[【《])|^)"
        r"[A-Za-z0-9\u4e00-\u9fff·&]{2,40}"
        r"(?:有限责任公司|股份有限公司|有限公司|分公司|子公司|集团|控股|医院|大学|学院|"
        r"研究院|研究所|事务所|工作室|基金会|协会|学会|合作社|银行|证券|保险)",
    ), "ORG_NAME", 0),
    # 英文单位名：AstrLink 在 `Acme Corporation` 上只给 0.741（低于 0.8 阈值被丢弃），
    # 内置中文 BERT 也不管英文——英文机构名是两个后端的共同盲区。
    # 只认**法定实体后缀**（Corporation / Ltd / Inc / GmbH …），并要求每个词首字母大写：
    # `the company` / `our corporation` 这类普通表达因此不会命中。
    #
    # 2026-12-21 收紧：词间只认同一行内的空格/制表符（`[ \t]+`，原为 `\s+`）。
    # 真机 WinDDK 日志里的 `WinDDK\r\nCompany` 就是靠 `\s+` 跨行拼出的假机构名；
    # 同一行的列头 `Name                       Company` 由 `_org_name_rule_ok`
    # 的词头黑名单（name/the/...）挡掉。
    (re.compile(
        r"(?<![A-Za-z0-9])"
        r"[A-Z][A-Za-z0-9&.\-']*(?:[ \t]+(?:&[ \t]+)?[A-Z][A-Za-z0-9&.\-']*){0,4}[ \t]+"
        r"(?:Corporation|Incorporated|Company|Limited|Holdings|Group|Partners|"
        r"Ltd\.?|Inc\.?|LLC|L\.L\.C\.|Corp\.?|Co\.|GmbH|AG|S\.A\.|Pty\.?[ \t]+Ltd\.?)"
        r"(?![A-Za-z0-9])",
    ), "ORG_NAME", 0),
    # 港澳通行证：仅 H 开头 8 位（曾含 M——M+8 位数字与日期/变量名
    # M20260805 无法区分，误伤面大；规则默认关，用户真需要可在敏感词页开启）
    (re.compile(ID_BOUND_L + r"H\d{8}" + ID_BOUND_R), "HKID", 0),
    # 身份证（0.1.18 合并为单一开关 IDCARD，覆盖 15 位旧证 + 18 位二代证；
    # 两条正则同 label，校验按匹配长度分发：
    #   15 位：省份 + 真实公历出生日期（_idcard15_ok）；
    #   18 位：省份 + 出生日期 + ISO 7064 MOD 11-2 校验位（_idcard18_ok）。
    # 历史占位符 {{IDCARD18_xxx}} 的还原不受影响——还原靠 token 查复用表，
    # 与签发时的 label 无关；新签发的 18 位证统一用 {{IDCARD_xxx}}。
    # 旧配置的 IDCARD18 键由 panel.load_config 一次性迁移合并（meta.idcard_merged）。
    (re.compile(ID_BOUND_L + r"(?:1[1-5]|2[1-3]|3[1-7]|4[1-6]|5[0-4]|6[1-5]|71|8[12])\d{13}" + ID_BOUND_R), "IDCARD", 0),
    (re.compile(ID_BOUND_L + r"(?:1[1-5]|2[1-3]|3[1-7]|4[1-6]|5[0-4]|6[1-5]|71|8[12])\d{15}[\dXx]" + ID_BOUND_R), "IDCARD", 0),
    # 内网 IP 拆两个 label：IP_PRIVATE（192.168/链路本地，默认开——不会当版本号）、
    # IP_INTERNAL（10.x/172.16-31，默认关——10.x 是最常见版本号格式，
    # 曾把 version 10.2.3.4 脱敏成占位符，用户问版本号时模型看不到数字）
    # IP 规则同 label 合并为一条（交替分支），减少全文扫描次数（性能优化：
    # 每条规则独立 finditer 全文，18 条规则 = 18 次 O(长度) 扫描；同 label
    # 合并语义完全一致（同一占位符 label），仅省扫描次数）
    (re.compile(ID_BOUND_L + r"(?:192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})" + IP_BOUND_R), "IP_PRIVATE", 0),
    # 100.64.0.0/10（CGNAT 段）：Tailscale / ZeroTier / 运营商大内网全用这一段。
    # 归 IP_PRIVATE 而不是 IP_INTERNAL（默认关）——这段地址只可能是内网基础设施，
    # 不像 10.x 那样会跟版本号撞形。实测缺口：ssh tanmw@100.118.224.56 原文直出。
    # 第二段限定 64-127，避免把 100.0.x / 100.200.x 这类普通数字串卷进来。
    (re.compile(ID_BOUND_L + r"100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}" + IP_BOUND_R), "IP_PRIVATE", 0),
    (re.compile(ID_BOUND_L + r"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})" + IP_BOUND_R), "IP_INTERNAL", 0),
    # IPv6 私网地址（fe80:: 链路本地 / fc00::/7 ULA，默认关——IP 系规则全部
    # 默认关，防含冒号 hex 串误伤）：宽正则抓候选（≥2 个冒号的 hex 串），
    # 语义校验 _ipv6_private_ok 保证只脱私网段。公网 IPv6（2001:... 等）不做
    # ——误伤面与 IP_PUBLIC 同源（版本号/UUID 形态），有真实需求再评估。
    # UUID 含 4 个连字符无冒号，不会进候选。
    # 前视断言不得排除 `:`：`gateway:fd00::5`、`IPV6:fe80::1` 这类「键:值」写法里
    # 地址紧跟冒号，排除 `:` 会让整段一个起点都匹配不上（IPv4 的 ID_BOUND_L 只排除
    # 字母数字，两类规则的边界本就不该不一致）。hex 与 `.` 仍排除，防止从长 hex 串
    # 中间起匹配；更长的地址会被贪婪吃成一条候选，再由语义校验否掉。
    (re.compile(r"(?<![0-9A-Fa-f.])[0-9A-Fa-f:]{2,45}(?![0-9A-Fa-f:])"), "IPV6_PRIVATE", 0),
    # 公网 IPv4：放 network 规则末尾（IP_INTERNAL 之后），作为泛化规则兜底。
    # 严格限定各段 0-255，语义校验由 _ip_public_ok 剔除私网保留段、组播与知名公共 DNS。
    (re.compile(IP_PUBLIC_BOUND_L + r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]\d?|[1-9])(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})" + IP_PUBLIC_BOUND_R), "IP_PUBLIC", 0),
    # 银行卡：13-19 位数字，必须以 3-6 开头（真卡 BIN：3=Amex/JCB，4=Visa，
    # 5=MasterCard，6=银联/Discover），且过 Luhn。位数范围按 ISO/IEC 7812——
    # 旧版只匹配 16 位，把国内主流的 19 位银联借记卡（62 开头）整类漏掉。
    #
    # **分隔符不能用 `[\s-]?` 逐位可选**（0.1.15 修，实测误报）：那样写等于允许
    # 每一位数字前插一个空格，匹配会跨过空格把两个不相干的数字接起来。
    # 生产实测把文件列表里的「大小 + 年份」当成了卡号：
    #   313524224 2023  → 拼成 3135242242023（13 位）→ Luhn 恰好通过
    #   4983554048 2025 → 拼成 49835540482025（14 位）→ Luhn 恰好通过
    # Luhn 只能挡掉 90%（随机数 1/10 概率通过），拦不住这类。而脱敏侧误报
    # = 破坏用户请求：模型收到的是 {{CARD_xxx}} 而不是那个文件大小。
    #
    # 现在分两支，都不允许「一位一空格」：
    #   1) 无分隔：连续 13-19 位数字；
    #   2) 分组：分隔符用反向引用强制**前后一致**（同 MAC 的修法），每组 1-6 位，
    #      首组 3-6 位。真卡分组是 4-4-4-4 / 4-6-5 / 4-4-4-4-3 / 4-4-4-1，
    #      没有哪种会出现 9 位一组——误报样本正是栽在这。
    # 位数由 _card_ok 显式校验（组数可变，正则不再隐式保证 13-19 位）。
    (re.compile(r"(?<![A-Za-z0-9.])(?:[3-6]\d{12,18}|[3-6]\d{2,5}(?:([ -])\d{1,6}){1,4})" + ID_BOUND_R + r"(?!\.\d)"), "CARD", 0),
    # IBAN：2 字母 + 2 数字 + ≥11 位字母数字，需过 mod-97（欧洲银行账号，中文场景少见，校验严格防误伤）
    (re.compile(ID_BOUND_L + r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}" + ID_BOUND_R), "IBAN", 0),
    # 统一社会信用代码（审计规则专项 P2）：18 位，[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}
    # 排除 I/O/S/V/Z 避免与普通字母数字串混淆。默认关——形态与普通字母数字串相近，
    # 政企场景用户需要时在敏感词页开启。
    (re.compile(ID_BOUND_L + r"[0-9A-HJ-NPQRTUWXY]{2}\d{6}[0-9A-HJ-NPQRTUWXY]{10}" + ID_BOUND_R), "USCC", 0),
    # MAC 地址：xx:xx:xx:xx:xx:xx 或 xx-xx-xx-xx-xx-xx（审计 P1：
    # 分隔符用反向引用强制一致 + 去掉空格——曾用 [: -] 字符类，空格会让匹配
    # 从正文 'AC' 开始跨空格接上 MAC 片段，真 MAC 被切碎还吃掉周围文本）
    (re.compile(r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"), "MAC", 0),
]

# 特征预检（性能优化，审计 P1 尾延迟）：每条规则配一个廉价必含特征
# （memchr 级子串查找，比 finditer 快一个数量级）。文本不含特征直接跳过
# 整条规则扫描——典型长对话（代码+中文）可跳过 JWT/TOKEN/API_KEY/IP 等
# 5-6 条规则，18 条全文扫描降到 ~12 条。特征必须保守（宁可漏检不误跳）：
# 只选规则"必须出现"的稳定片段；无可靠特征的规则（PLATE 汉字前缀、
# IDCARD/CARD 纯数字）不加，保留原扫描。
_RULE_MARKERS = {
    "PRIVATE_KEY": ("PRIVATE KEY",),  # PEM 私钥固定标记
    "CONNSTR": ("://",),      # 连接串必含 ://
    "API_KEY": ("gh", "AIza", "xox", "sk_", "rk_", "cli_", "ding"),  # GitHub/Google/Slack/Stripe/飞书/钉钉前缀
    # AWS/阿里云/腾讯云前缀：统一小写并纳入 _RULE_MARKERS_CI，修复 STS 临时凭据 ASIA... 与
    # 混合大小写 Aws_Secret_Access_Key 被预检静默跳过（P0-1）。
    "ACCESS_KEY": ("ak", "asia", "ltai", "akid", "aws"),
    "JWT": ("eyJ",),             # JWT 头固定
    # (?i)\bBearer\s+ 值。marker 是大小写敏感子串，三种常见大小写都要列：
    # 只列 Bearer/bearer 时全大写 "BEARER abc..." 连正则都跑不到（实测漏检）。
    "TOKEN": ("Bearer", "bearer", "BEARER"),
    # 规则要求 \s*[:=：＝]\s*。全角冒号/等号必须一并列出：预检命不中就整条规则跳过，
    # 中文用户写的「令牌：xxx」会连正则都跑不到（与 CGNAT 那次同一个坑）。
    "SECRET": ("=", ":", "：", "＝"),
    "PHONE": ("1",),             # 手机号 1[3-9] 开头
    "EMAIL": ("@",),             # 邮箱必含 @
    "LANDLINE": ("0",),          # 座机区号 0 开头
    # 加 "100."：CGNAT 段（Tailscale/ZeroTier）规则并进 IP_PRIVATE 后，
    # 预检特征也必须跟着加，否则整条规则被跳过、新规则等于没写（实测踩过）。
    "IP_PRIVATE": ("192.", "169.", "100."),
    "IP_INTERNAL": ("10.", "172."),
    # IPv6 私网首组必是 fe80-febf（fe8/fe9/fea/feb）或 fc00-fdff（fc/fd），
    # 用前缀做特征比 ":" 保守得多——':' 在任何 URL/JSON 里都命中，启用该规则
    # 后等于每条消息全量跑宽正则 + 海量 ipaddress 异常（31KB 文本实测 ~3400 次）。
    # 只列小写：该规则按大小写不敏感比对（见 _RULE_MARKERS_CI）。此前只列全小写与
    # 全大写，`Fe80::1` / `fE80::1` 这种混合大小写在预检处就被整条跳过且不留痕迹。
    "IPV6_PRIVATE": ("fe8", "fe9", "fea", "feb", "fc", "fd"),
}


# 预检必须大小写不敏感的规则（marker 是小写形态，比对前把文本降一次大小写）。
# 只对已启用该规则的文本生效（_rule_enabled 在调用点先短路），开销可忽略。
_RULE_MARKERS_CI = frozenset({"IPV6_PRIVATE", "ACCESS_KEY"})

# 原生预筛计划缓存与线程局部单文本 memo（同一段 text 在规则循环里只跑一次 Aho）。
_PREFILTER_PLAN_LOCK = threading.Lock()
_PREFILTER_PLAN_CACHE = {"markers_obj": None, "ci_obj": None, "handle": None, "entries": {}}
_PREFILTER_MEMO_TLS = threading.local()


def _get_prefilter_native():
    if _native_core is None or _native_core.is_env_disabled():
        return None
    markers_obj = _RULE_MARKERS
    ci_obj = _RULE_MARKERS_CI
    c = _PREFILTER_PLAN_CACHE
    if c["markers_obj"] is markers_obj and c["ci_obj"] is ci_obj:
        return c if c["handle"] is not None else None
    with _PREFILTER_PLAN_LOCK:
        if c["markers_obj"] is not markers_obj or c["ci_obj"] is not ci_obj:
            entries = {}
            labels_cfg = []
            idx = 0
            for label, markers in markers_obj.items():
                if not markers:
                    continue
                ci = label in ci_obj
                labels_cfg.append({"bit": idx, "markers": list(markers), "ci": bool(ci)})
                entries[label] = (1 << idx, tuple(markers), bool(ci))
                idx += 1
            h = None
            if labels_cfg:
                payload = json.dumps({"labels": labels_cfg}, ensure_ascii=False).encode("utf-8")
                try:
                    h = _native_core.prefilter_new(payload)
                except Exception:
                    h = None
            c["entries"] = entries
            rules_obj = globals().get("RULES") or ()
            candidates = list(dict.fromkeys(
                [lbl for _, lbl, _ in rules_obj] + list(entries.keys())
            ))
            true_base = {}
            marker_rows = []
            for lbl in candidates:
                mk = markers_obj.get(lbl)
                ent = entries.get(lbl)
                if not mk:
                    true_base[lbl] = True
                elif ent is not None:
                    marker_rows.append((lbl, ent[0], ent[1], ent[2]))
            c["true_base"] = true_base
            c["marker_rows"] = tuple(marker_rows)
            c["mk_len"] = len(markers_obj)
            c["label_candidates"] = tuple(candidates)
            c["handle"] = h
            c["markers_obj"] = markers_obj
            c["ci_obj"] = ci_obj
    return c if c["handle"] is not None else None


def _prefilter_mask_for_text(text, st):
    m = _PREFILTER_MEMO_TLS
    # 只缓存不超过上限的文本：避免 worker 线程最后扫一条 32 MiB 大 body 后，
    # thread-local 强引用把整段原文一直钉在内存里直到下一次大扫描（1G 容器尤其敏感）。
    memo_max = int(globals().get("_PREFILTER_MEMO_MAX_CHARS", 1 << 20) or 0)
    use_memo = 0 < len(text) <= memo_max
    if use_memo and getattr(m, "text", None) is text and getattr(m, "plan", None) is st["handle"]:
        return m.mask
    try:
        mask, ci_nonascii = st["handle"].bits(text)
    except Exception:
        return None
    if ci_nonascii:
        # 仅当文本含「lower() 后会产生 ASCII 字符」的特殊非 ASCII 字符（Kelvin K、土耳其 İ，
        # 由 Rust 从 Unicode 表动态收集并经 Aho 一次扫描顺带检出）时才会返回非 0；
        # 普通中文/emoji 不会走到这里，只有这两类字符才交给 Python 精确 text.lower() 复核。
        low = text.lower()
        for lbl, (bit, markers, is_ci) in st["entries"].items():
            if (ci_nonascii & bit) and is_ci and any(mk in low for mk in markers):
                mask |= bit
    if use_memo:
        m.text = text
        m.plan = st["handle"]
        m.mask = mask
    return mask


def _native_prefilter_label_map(text):
    """一次算出整段 text 的标签预筛映射（label -> True/False），供规则循环内 O(1) 查表。

    返回 None 表示整体回退逐标签 `_rule_may_hit`。
    未放进 map 的标签（原地改过 markers、非计划标签等）由调用方回退 `_rule_may_hit` 精确兜底，
    保证与逐标签调用 `_rule_may_hit(text, label)` 语义 100% 一致，且保留故障注入 mock 拦截点。
    """
    if _native_core is None or _native_core.is_env_disabled():
        return None
    st = _get_prefilter_native()
    if st is None:
        return None
    entries = st.get("entries")
    if not entries:
        return None
    mask = _prefilter_mask_for_text(text, st)
    if mask is None:
        return None
    mk_dict = _RULE_MARKERS
    ci_set = _RULE_MARKERS_CI
    out = dict(st["true_base"])
    for lbl, bit, mkr_tup, mci in st["marker_rows"]:
        mk = mk_dict.get(lbl)
        if (mk is mkr_tup or mk == mkr_tup) and ((lbl in ci_set) == mci):
            out[lbl] = bool(mask & bit)
        elif not mk and lbl not in out:
            out[lbl] = True
    # 若原地新增/删除了 markers 键（dict 长度变化），多余的新键不放进 map 走逐标签兜底
    return out


def _native_prefilter_label_map_safe(text):
    try:
        return _native_prefilter_label_map(text)
    except Exception:
        return None


def _rule_may_hit(text, label):
    """特征预检：文本不含规则必含特征时跳过该规则扫描（性能）。"""
    markers = _RULE_MARKERS.get(label)
    if not markers:
        return True
    try:
        if _native_core is not None and not _native_core.is_env_disabled():
            st = _get_prefilter_native()
            if st is not None:
                ent = st["entries"].get(label)
                if ent is not None and (
                        (ent[1] == markers) if type(markers) is tuple else (ent[1] == tuple(markers))
                ) and ent[2] == (label in _RULE_MARKERS_CI):
                    mask = _prefilter_mask_for_text(text, st)
                    if mask is not None:
                        return bool(mask & ent[0])
    except Exception:
        pass
    if label in _RULE_MARKERS_CI:
        # marker 只列了小写形态，比对前统一降一次大小写。不这么做的话，
        # `Fe80::1` / `fE80::1` 这类混合大小写在预检处就被判「不命中」，
        # 整条规则被静默跳过且不留痕（CGNAT 的 marker 漏加踩过同一个坑）。
        text = text.lower()
    return any(m in text for m in markers)


# 运行期配置（load 时从 config.json 读入）
TARGET_DOMAINS = list(DEFAULT_DOMAINS)
API_PATHS = list(DEFAULT_PATHS)
CUSTOM_WORDS = {}
# 自定义标签组禁用（组名仍保留在 config，只是 mask 时跳过）
SENSITIVE_DISABLED = set()
# 词级禁用：{label: set(words)}
SENSITIVE_WORD_DISABLED = {}
# 整词匹配开关：set(words) —— 开启后该词两侧加边界（不为字母数字/汉字），
# 避免「机要」打中「机要害」。默认对 2-3 字词不开（靠词长区分），用户显式开启（审计规则专项 P2）。
SENSITIVE_WORD_WHOLE = set()
# 值级白名单（B-4）：这些值**永不被脱敏**，整值精确匹配（大小写不敏感）。
#
# 为什么需要它：规则总有误报（如 `secretName: Uint8Array` 会被 SECRET 规则
# 当成凭据）。用户遇到误报只有三条路：关掉整条规则（漏检面扩大）、加整词
# （对凭据类值不适用）、或者这个值级白名单（一次性钉住一个值，不动规则）。
#
# 上限参照 magpie `settings/masking.go`：200 条 × 256 字符。无界白名单等于
# 无界误检面，而且每条都要在热路径上比对。
# 存**小写**形态（比对时把值也 lower，见 `_allow_value_hit`）。
ALLOW_VALUES = set()
ALLOW_VALUES_MAX = 200
ALLOW_VALUE_MAX_LEN = 256
# 内置规则开关（按 label；False 则 mask/scan 跳过该标签全部正则）
BUILTIN_RULES = dict(DEFAULT_BUILTIN_RULES)
SESSION_TTL = DEFAULT_TTL
DEBUG = False  # 调试：写完整 body（含真实原文）到 debug-日期.log
DIAGNOSTIC_UNMATCHED = False  # 诊断：只记录未命中请求元数据，不记录 body
DOMAINS_DISABLED = set()  # 被禁用的站点（不拦截，流量直连）
SECRET_PREFIXES = list(DEFAULT_SECRET_PREFIXES)
CAPTURE_MODE = "reverse"  # reverse | explicit | local
UPSTREAMS = list(DEFAULT_UPSTREAMS)  # 反向代理路由表
_SUBSCRIPTION_SIDECAR = os.environ.get("MASKIT_SUBSCRIPTION_SIDECAR") == "1"
SUBSCRIPTION_PROXY = normalize_subscription_proxy_config(None)  # 官方订阅通道快照（热重载发布）
_SUBSCRIPTION_EVER_ENABLED = False  # 记 explicit 进程内是否曾启用订阅（防 1.2s 防抖窗口放开全网 MITM）
# 出口代理（Shield → 上游方向）：mitmproxy ServerSpec `(scheme, (host, port))`，None=不启用。
# 逐 flow 生效（`flow.server_conn.via`），所以同一个进程里可以「anyrouter 直连 +
# 官方 API 走代理」并存。实测走的是 CONNECT 隧道（即便目标是明文 http），
# 因此上游代理必须支持 CONNECT；socks5 不支持（mitmproxy 的 via 只认 http/https）。
EGRESS_PROXY = None
# 凭据类标签：唯一定义源在 credential_labels.py（panel / event_store 共用同一份，
# 前端 TS 侧由测试守同步）。以前这里各写一份，event_store 那份少两个标签 →
# 读路径会把 CONNSTR 密码与 PEM 私钥当普通 PII 返回。
# 凭据原文精确清洗的长度下限：内置规则最短的凭据捕获是 CONNSTR 的 {4,}，
# 自定义前缀规则要求前缀后 ≥8 位，SECRET 是 6-64 —— 真实凭据不会短于 4。
_MIN_SCRUB_LEN = 4
# 过滤开关：True=脱敏还原（默认），False=透明转发（不脱敏，流量原样到上游）。
# 代理仍运行、端口仍监听、路由仍生效，仅跳过脱敏/还原逻辑。客户端 base_url 不用改。
FILTER_ENABLED = True
# fail-closed（默认开）：脱敏管线异常时阻断请求返回 503，绝不放行含原文的 body 上行。
# 关闭 = 异常时记录 ERR 后仍继续转发（可能泄露原文，仅排查问题时临时关闭）。
FAIL_CLOSED = True
# 响应侧扫描（默认开）：还原后检查模型回复中不在本会话映射里的 PII（幻觉/训练数据泄漏），只记录事件不阻断。
RESPONSE_SCAN = True
# SSE 实时转发（默认开）：逐事件还原后立即下发，流末再做完整审计/扫描收尾。
STREAM_RESPONSE = True
# OpenAI Responses WebSocket（Codex `supports_websockets=true`）支持开关。
# 默认开；显式设为 0 时，WS 握手按“不支持的协议”处理（fail-closed 下 403），
# 不会出现“帧被静默明文转发”的第三种状态。
WS_ENABLED = (os.environ.get("MASKIT_WS_ENABLED", "1").strip().lower()
              not in ("0", "false", "off", "no"))
# 字节级精确替换（默认开）：命中敏感词时只替换被脱敏的那个字符串字面量，
# 不再整棵 `json.dumps` 重序列化，从而保住客户端 body 的原始排版 —— 上游按前缀
# 做的 Prompt Cache 只会从真正的敏感值处失效，而不是从 body 开头附近就失效
# （实测一条带空格 + `\u` 转义的请求：敏感值在 byte 74，旧实现的差异位在 byte 9）。
# 结果必须通过 `json.loads(结果) == 脱敏后的树` 等价校验才会被采用，不过就自动
# 退回重序列化，所以它**不改变发往上游的内容**，只改变排版。
# 排查用的一键退路：环境变量 MASKIT_BYTE_SPLICE=0 即回到整棵重序列化的旧行为。
BYTE_SPLICE = os.environ.get("MASKIT_BYTE_SPLICE", "1") not in ("0", "false", "False")
# 流式接管黑名单：确认某上游接管后断连时，把 host 加进来保持整包路径。
# 仅在配置里**没有** stream_exclude_hosts 键时作为回落默认（老配置兼容）；
# 键存在即以配置为准，空列表 = 用户显式清空 = 不排除任何 host。
#
# 默认已清空。此前的 opencode.ai 条目是误判：断连并非上游限制，而是
# _sse_stream_factory 在「本次无完整 SSE 事件可发」时返回 b""，被 mitmproxy 的
# ResponseData 分支按 chunked 语法写成 b"0\r\n\r\n"（终止块），客户端据此判定
# 响应结束并关连接。改为返回空列表后，opencode.ai 实测 112 chunk / 11 个到达
# 时刻 / 1.09s 出字窗口，与直连同量级。是否复现只取决于上游的 TCP 分片是否
# 切开事件边界，与 host 无关，故不再预置任何 host。
_DEFAULT_STREAM_EXCLUDE_HOSTS = set()
STREAM_EXCLUDE_HOSTS = set(_DEFAULT_STREAM_EXCLUDE_HOSTS)
# 2.0 审计配置（默认开启被动检测，零影响脱敏还原）
AUDIT_ENABLED = True
AUDIT_PASSIVE = True
AUDIT_ACTIVE_PROBES = False
AUDIT_SEVERITY_FLOOR = "MEDIUM"
# 审计信号默认开关。这是信号清单的唯一来源：_read_settings 按本表的键遍历
# config.json，新增信号只改这里。曾在 _read_settings 里另写一份硬编码键列表，
# 加 S8/S9 时忘了同步 —— 结果第一次热重载就把 AUDIT_SIGNALS 换成 7 键字典，
# 两个信号在生产里静默失效而单测全绿（SHIELD-RELOAD-SIGNALS-001）。
DEFAULT_AUDIT_SIGNALS = {
    "error_leak": True,
    "identity_swap": True,
    "tool_call_rewrite": True,
    "sse_anomaly": True,
    "response_poison": True,
    "cross_request_pollution": True,
    "dangerous_action": True,  # S9 模型下发破坏性命令（只告警，不阻断）
}
AUDIT_SIGNALS = dict(DEFAULT_AUDIT_SIGNALS)
# 审计严重信号触发时的**响应级**熔断（默认关，用户自选；前端「审计阻断」开关）。
# 触发条件：某条 finding 的 severity >= CRITICAL（当前只有 S1 error_leak 的四类会到 CRITICAL）。
# 行为（D1 纠偏，2026-09-22）：**只把本次响应改成 503**，
#   ① 不写任何配置、**不会自动停用 upstream**（旧注释说「停用该 upstream」，与实现不符）；
#   ② 发生在**响应阶段**，请求体早已发往上游 → **不能阻止数据外泄**，
#      只能阻止已污染的响应内容进入客户端；
#   ③ 与脱敏主线的同名 `fail_closed`（请求级，默认 true，见 _read_settings 里的两条注释）
#      是**两层不同的东西**，不要混读。
AUDIT_FAIL_CLOSED = False
# 恒落库的信号：不受 `severity_floor` 拦截（W2-1 G1 契约 / Q6「默认就做审计记录」）。
# S9 dangerous_action 信 LOW，而全局默认 floor=MEDIUM——没有这条例外，
# 「默认只记录、不改写、不阻断」的承诺在默认配置下根本不成立（LOW 连写都不写，
# 「高风险操作时间线」会是空壳）。**只改成落库、不改档位**：severity 仍 LOW，
# 因此首页/统计页的告警数（只数 HIGH/CRITICAL）不受影响。
AUDIT_ALWAYS_RECORD = frozenset({"dangerous_action"})
# 审计自身的异常只警告一次：既让"审计坏了"可见，又不至于每个响应刷一行日志。
_AUDIT_WARNED = set()


def _audit_warn_once(key, msg):
    if key in _AUDIT_WARNED:
        return
    _AUDIT_WARNED.add(key)
    _log(f"[audit] {msg}")

# ---- A-1：审计扫描窗口 / 体积闸 / 时间预算（0.6.0，可用环境变量覆盖）----
# 为什么**不**直接改 `_SCAN_BODY_MAX`：那个常量同时喂给请求侧命令拦截窗口
# （`_cmd_find` 的 `cmd_req_window`，见本文件 :3779 与 :5894），动它等于缩小
# 「危险命令拦截」的可见范围——安全判据不许被性能优化顺手削弱（设计文档 §3.2）。
# 所以审计单独一个常数，两者互不影响。
AUDIT_SCAN_MAX = 128 * 1024
# 结构化解析（`_parse_response_payload` / 请求体 json.loads）的体积闸：
# 实测 512KB ≈ 0.7ms（scripts/bench_mask.py），成本远低于正则扫描，但 32MB
# 畸形体会变成几十毫秒 + 大对象分配，故设 2MB 上限并留痕。
AUDIT_PARSE_MAX = 2 * 1024 * 1024
# 单次响应审计的墙钟预算：只能在**步骤之间**检查（单个正则调用不可中断），
# 因此最坏情况是「一步的过冲」。默认 250ms 远高于实测值（128KB 三段扫描
# p50 ≈ 20ms），它兜的是正则灾难性回溯这类病态回归。
AUDIT_TIME_BUDGET_S = 0.25


def _env_int(name, default):
    """读一个整数环境变量；非法值回落默认（不抛异常、不刷屏）。"""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name, default):
    """读浮点环境变量；非法值回落默认。"""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return float(default)
    try:
        return float(raw)
    except ValueError:
        return float(default)


def _connect_budget(value):
    """握手预算的口径：`0`（或负数）= 关闸只观测，正数夹到 5 s 下限。

    下限的存在是因为这条预算会真的落刀：设成 1 s 会把「健康但慢」的握手（家里实测
    最坏一次成功 13.1 s）一起掐掉，等于自己造故障。
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        seconds = 20.0
    if seconds != seconds:  # NaN
        seconds = 20.0
    return 0.0 if seconds <= 0 else max(5.0, seconds)


# 环境变量兜底（容器场景无法开面板时用）；config.json 里的值优先于它们。
_ENV_AUDIT_SCAN_MAX = _env_int("MASKIT_AUDIT_SCAN_MAX", AUDIT_SCAN_MAX)
_ENV_AUDIT_PARSE_MAX = _env_int("MASKIT_AUDIT_PARSE_MAX", AUDIT_PARSE_MAX)
_ENV_AUDIT_TIME_BUDGET = _env_float("MASKIT_AUDIT_TIME_BUDGET_MS", AUDIT_TIME_BUDGET_S * 1000.0) / 1000.0


def _clamp_int(value, default, lo, hi):
    """整数取值 + 范围钳制：非法值回落默认（配置写坏了不能让引擎起不来）。"""
    try:
        n = int(value)
    except (TypeError, ValueError):
        return int(default)
    return max(int(lo), min(int(hi), n))


def _clamp_float(value, default, lo, hi):
    try:
        n = float(value)
    except (TypeError, ValueError):
        return float(default)
    return max(float(lo), min(float(hi), n))
# A-2：同 body 的扫描结果复用。key 必须含 status 与 req_hash：
#   · S1 error_leak 只在 status>=400 时跑；
#   · S6/S9 有「请求里本来就有 → 不算上游注入」的回声抑制；
#   · S2 identity_swap 拿请求 model 当基准真相。
# 只用 response_hash 会把这些请求侧差异串味成错误结论。
_AUDIT_FINDINGS_CACHE = collections.OrderedDict()
_AUDIT_CACHE_TTL_S = 30.0
_AUDIT_CACHE_MAX = 256
_AUDIT_CACHE_LOCK = threading.Lock()
# 运行时指标（C-1 的 /api/engine/metrics 从这里取数；只统计、不影响判定）
_AUDIT_RUNTIME = {
    "count": 0, "truncated": 0, "parse_skipped": 0,
    "cache_hit": 0, "cache_miss": 0, "cache_store": 0,
    # ⚠️ 必须**预置**：这个键由 aux 线程在跑审计时插入，而读侧
    # `audit_runtime_stats()` 跑在 mask 池线程上做 Python 层 `.items()` 遍历 ——
    # 首次插入会改变 dict 大小 → 读侧 RuntimeError → 被 write_runtime_metrics 吞掉
    # （表现为"指标文件偶发不更新"，属静默丢数据）。预置 + 下面那把锁一起解决。
    "cache_disabled": 0,
    "total_ms": 0.0, "samples_ms": collections.deque(maxlen=200),
}
# 审计运行时计数器的读写锁：计数由 2 个 aux 线程 `+=`，快照由 mask 池线程读。
# 叶子锁（只护 dict/deque 操作，不嵌套任何其他锁），不影响既有锁序。
_AUDIT_STATS_LOCK = threading.Lock()


# 缓存指纹：findings 是「body + 状态码 + 请求体 + **信号开关**」的函数。
# 少了最后一项就会在用户刚关掉某个信号后，仍把 30s 内旧配置的结论端上来
# （实测：测试里改开关后立刻读缓存，返回的是上一个开关组合的结果）。
# `_maybe_reload` 每次都是整表换对象（不是就地改），所以拿对象 id 就能
# 精确判断"配置换代了"，不必每次深比较。
#
# ⚠️ 指纹**刻意不包含扫描函数的 id()**：想过用它来"实现换了就失效"，但
# `id()` 会被回收复用——临时函数（单测桩、热补丁 lambda）释放后下一个对象
# 可能拿到同一地址，键看起来没变、结论却是上一个实现的（实测被这个坑咬过一次）。
# 这里依赖的是**扫描器纯函数**这条不变式：findings 只由 (扫描文本, 开关, 上限)
# 决定。谁要往扫描器里塞会话态/随机态，就得连带改这个键。
_AUDIT_CFG_FP = [None, None]
# 指纹是"检查-写两格"的读改写：审计跑在 aux 池（多线程）上，两个线程同时进来
# 可能把 [0] 与 [1] 交叉写成"新签名 + 旧指纹"。后果不是崩溃，而是**键错配**
# （按 A 配置的指纹命中 B 配置的结论），属静默错误，所以加锁。
_AUDIT_CFG_FP_LOCK = threading.Lock()


def _audit_config_fingerprint():
    sig = AUDIT_SIGNALS
    with _AUDIT_CFG_FP_LOCK:
        if _AUDIT_CFG_FP[0] is not sig:
            _AUDIT_CFG_FP[0] = sig
            _AUDIT_CFG_FP[1] = (
                tuple(sorted(k for k, v in (sig or {}).items() if v)),
                int(AUDIT_SCAN_MAX), int(AUDIT_PARSE_MAX),
            )
        return _AUDIT_CFG_FP[1]


def _audit_cache_get(key):
    """取缓存的扫描结果（返回副本的副本语义由调用方保证：列表浅拷贝即可，
    findings 元素本身不被就地改写）。过期条目顺手清掉。"""
    now = time.time()
    with _AUDIT_CACHE_LOCK:
        rec = _AUDIT_FINDINGS_CACHE.get(key)
        if not rec:
            return None
        ts, findings = rec
        if now - ts > _AUDIT_CACHE_TTL_S:
            _AUDIT_FINDINGS_CACHE.pop(key, None)
            return None
        _AUDIT_FINDINGS_CACHE.move_to_end(key)
        return list(findings)


def _audit_cache_put(key, findings):
    with _AUDIT_CACHE_LOCK:
        _AUDIT_FINDINGS_CACHE[key] = (time.time(), list(findings))
        _AUDIT_FINDINGS_CACHE.move_to_end(key)
        while len(_AUDIT_FINDINGS_CACHE) > _AUDIT_CACHE_MAX:
            _AUDIT_FINDINGS_CACHE.popitem(last=False)


def audit_runtime_stats():
    """审计运行时指标快照（只读；供面板 /api/engine/metrics 使用）。"""
    with _AUDIT_CACHE_LOCK:
        cache_size = len(_AUDIT_FINDINGS_CACHE)
    with _AUDIT_STATS_LOCK:
        samples = list(_AUDIT_RUNTIME["samples_ms"])
    p50 = p95 = 0.0
    if samples:
        ordered = sorted(samples)
        p50 = ordered[len(ordered) // 2]
        p95 = ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]
    with _AUDIT_STATS_LOCK:
        out = {k: v for k, v in _AUDIT_RUNTIME.items() if k != "samples_ms"}
    out.update({
        "p50_ms": round(p50, 2),
        "p95_ms": round(p95, 2),
        "last_ms": round(samples[-1], 2) if samples else 0.0,
        "cache_size": cache_size,
        "scan_max": AUDIT_SCAN_MAX,
        "parse_max": AUDIT_PARSE_MAX,
        "time_budget_s": AUDIT_TIME_BUDGET_S,
    })
    return out


def _audit_record_timing(t_start, stats):
    """把一次审计的耗时与截断情况记进运行时指标（永不影响流量）。"""
    try:
        ms = (time.perf_counter() - t_start) * 1000
        # 计数是读改写：两个 aux 线程并发时会丢更新（用户看到的"审计被削过几次"
        # 因此偏小）。整段放进锁里 —— 只护内存自增，纳秒级，不构成竞争点。
        with _AUDIT_STATS_LOCK:
            _AUDIT_RUNTIME["count"] += 1
            _AUDIT_RUNTIME["total_ms"] += ms
            _AUDIT_RUNTIME["samples_ms"].append(ms)
            stats["ms"] = ms
            if stats.get("truncated"):
                _AUDIT_RUNTIME["truncated"] += 1
            if stats.get("parse_skipped"):
                _AUDIT_RUNTIME["parse_skipped"] += 1
            if stats.get("cache_hit"):
                _AUDIT_RUNTIME["cache_hit"] += 1
            else:
                _AUDIT_RUNTIME["cache_miss"] += 1
    except Exception:
        pass


def _audit_mark(stats, stage):
    """标记本次审计被预算截断，并记下截断发生在哪一段（排障要看得见）。"""
    stats["truncated"] = True
    stats.setdefault("truncated_at", stage)


def _audit_mark_pre_parse(stats, stage, ct, body_text):
    """预算在到达解析段**之前**耗尽时的提前出口（统一记账）。

    `parse_skipped` 必须在这里一并置位（仅当本 body 本来会走结构化解析）：
    S2/S4 的解析段在后，提前返回等于解析被跳过；不置位的话，「超闸/超预算
    跳过解析」的留痕口径在时间截断路径上丢失——满负载机器上 S1/S6/S9 扫描
    超过 250ms 预算就会走到这里，实测表现为门禁里 `parse_skipped` 偶发丢失
    （单独跑必绿、全量跑偶红，与机器负载相关，难归因）。
    """
    _audit_mark(stats, stage)
    if body_text and ("json" in ct or "event-stream" in ct):
        stats["parse_skipped"] = True


def _audit_scan_signals(flow, status_code, ct, scan_text, scan_req_text, body_text,
                        hdrs_text, deadline, stats, body_oversize=False):
    """跑 S1/S6/S9/S2/S4/S7 扫描（A-1：每段之间检查时间预算，超限即截断留痕）。

    **只做 body 派生的判定**：会话作用域的合并（S9 槽位级命中、回声抑制）留在
    调用方，这样 A-2 的缓存不会把 A 会话的命令证据串到 B 会话（见 §4.2）。
    """
    findings = []

    if time.perf_counter() >= deadline:
        _audit_mark_pre_parse(stats, "before_scan", ct, body_text)
        return findings

    # S1 error_leak（被动+主动）
    if AUDIT_SIGNALS.get("error_leak") and status_code >= 400:
        # 上游域名检测已移除（2026-08-18）：错误页出现用户**已配置**的上游地址
        # 是诊断信息而不是面向客户端的信息泄露，改由普通 ERR/状态日志排障；
        # 留在这里只会把审计中心刷成上游错误页的噪音场。
        findings.extend(_audit.scan_error_leak(status_code, scan_text, hdrs_text))

    if time.perf_counter() >= deadline:
        _audit_mark_pre_parse(stats, "after_s1", ct, body_text)
        return findings

    # S6 response_poison（被动+主动，200/4xx 都扫）
    if AUDIT_SIGNALS.get("response_poison") and scan_text:
        findings.extend(_audit.scan_response_poison(scan_text, scan_req_text))

    # S9 dangerous_action：模型下发的破坏性命令（rm -rf / / DROP DATABASE / 强推…）
    # 必须扫**还原后**的文本：占位符状态下路径和主机名都是假的，判不准也没意义。
    # 只告警不阻断——设计取舍见 audit_signals.scan_dangerous_action 的注释。
    if AUDIT_SIGNALS.get("dangerous_action") and scan_text:
        findings.extend(_audit.scan_dangerous_action(scan_text, scan_req_text))

    if time.perf_counter() >= deadline:
        _audit_mark_pre_parse(stats, "after_scan", ct, body_text)
        return findings

    # S2 identity_swap + S4 sse_anomaly：需解析 body
    if body_text and ("json" in ct or "event-stream" in ct):
        # 单次解析产出 (text_chunks, model_field, events) — 避免三重解析
        # A-1：结构化解析吃**全量** body，给它一个体积闸。超限则跳过并留痕
        # （identity_swap 需要 model_field、sse_anomaly 需要 events，两者随之停摆；
        #  这是刻意取舍：宁可少一项被动检测，也不让 32MB 畸形体吃满事件循环）。
        text_chunks, model_field, events = ((), "", ())
        # `body_oversize`：调用方已按体积闸只解了前缀，此时"文本很短"是**假象**，
        # 不能因此就去做结构化解析（会解析一份截断的 JSON）——判定口径与
        # "文本超 AUDIT_PARSE_MAX"完全一致。
        if not body_oversize and len(body_text) <= AUDIT_PARSE_MAX:
            text_chunks, model_field, events = _parse_response_payload(body_text, ct)
        else:
            stats["parse_skipped"] = True
        if AUDIT_SIGNALS.get("identity_swap"):
            # 对比式检测（借鉴 LiteLLM requested_model vs response_model）：
            # 请求 model 是基准真相，响应 model 与之对比，不一致才是换芯——
            # 零知识库、零硬编码，模型迭代/新厂商自动适配。
            # A-1：优先复用请求阶段已解析出的 model（`request` 钩子里写进
            # `flow.metadata["shield_model"]`），省掉一次全量 json.loads；
            # 只有在 metadata 缺失、且请求体不超体积闸时才回退解析。
            req_model = str(flow.metadata.get("shield_model") or "")
            if not req_model:
                _raw_req = getattr(flow.request, "content", None) or b""
                if len(_raw_req) <= AUDIT_PARSE_MAX:
                    try:
                        req_model = _extract_model(json.loads(_raw_req))
                    except Exception:
                        pass
                else:
                    stats["parse_skipped"] = True
            # ⚠️ 必须**只调一次**，不能放在 `for chunk in text_chunks` 里（审计 B4）。
            # `scan_identity_swap` 的判据只有 `model_field` + `req_model`，第一个
            # 参数（文本）完全不参与判定（见 audit_signals.scan_identity_swap）。
            # 放进循环的后果是：tool_use-only / reasoning-only / 空文本响应
            # （Anthropic 非流式 tool_use、流式 delta.partial_json、OpenAI
            # content:null 拒答）的 `text_chunks` 为空 → 整段跳过 → 换芯检测
            # 在编程助手最主流的响应形态上完全失效，而 `model_field` 明明已解析出来。
            # 传第一个非空 chunk 只是为了将来若该参数被启用时仍有上下文。
            findings.extend(_audit.scan_identity_swap(
                text_chunks[0] if text_chunks else "", model_field, req_model))
        # S4 sse_anomaly（仅 SSE）
        if AUDIT_SIGNALS.get("sse_anomaly") and "event-stream" in ct:
            findings.extend(_audit.scan_sse_anomaly(events))

    if time.perf_counter() >= deadline:
        _audit_mark(stats, "after_parse")
        return findings

    # S7 cross_request_pollution：仅主动探针模式。
    # 当前请求自身携带的 nonce（current）不算「前序」；只有**没有携带任何
    # nonce 的独立请求**响应里出现前序 nonce，才证明 relay 跨请求存了数据。
    # S5「当前请求回显」已于 2026-08-18 移除：nonce 经 X-Shield-Canaries 头
    # 注入且转发前被剥离，模型本看不到它；若探针还要求模型回显，正常模型
    # 也会回显，不能证明泄漏。
    if AUDIT_ACTIVE_PROBES and body_text:
        # A-1：跨请求污染扫描同样按体积闸截断（主动探针默认关，影响面更小）
        if body_oversize or len(body_text) > AUDIT_PARSE_MAX:
            stats["parse_skipped"] = True
        else:
            current = set(flow.metadata.get("audit_canaries") or set())
            # registry 是 dict {nonce: ts}，取 key 集合做 prior。
            # 必须持锁快照：注册/清理在别的线程上跑（见 _AUDIT_CANARY_LOCK 注释）。
            with _AUDIT_CANARY_LOCK:
                prior = set(_AUDIT_CANARY_REGISTRY.keys()) - current
            if AUDIT_SIGNALS.get("cross_request_pollution") and prior:
                findings.extend(_audit.scan_cross_request_pollution(body_text, prior))

    # S3 tool_call_rewrite：仅主动探针模式，由 audit_engine 直接判定（需 expected 对照）
    # 此处被动模式跳过（无法区分正常 tool_call 与被改写的）
    return findings


# ========== 命令拦截（config.command_block）运行时状态 ==========
# 结构：{"mode": "observe"|"rewrite"|"block", "channels": set, "patterns": [(id,label,rx)],
#        "allow": [rx], "disabled": set(id)}
# 与审计 S9（只记录、恒 LOW）是**两套**东西：S9 的判据不被用户配置改写；这里可读可改
# （用户要求「开箱即用 + 可改 + 删除不复活」）。由 `_read_settings` 热重载刷新。
COMMAND_BLOCK = {
    "mode": "observe",
    "channels": {"tool"},
    "patterns": [],
    "allow": [],
    "disabled": set(),
}
# 命令拦截的扫描上限与防 ReDoS 预算：
#   · CMD_SCAN_MAX：单次只扫前 N 字节。人写的命令不会藏在 8KB 之后，
#     而把不设限的文本喂给用户正则就是把事件循环交给对方。
#   · CMD_MATCH_BUDGET_MS：单条规则单次匹配耗时上限，超限即**停用该条**并告警。
#     ⚠️ 诚实说明：Python 的 `re` 无法中途打断，所以这是「下次不再付这个代价」，
#     不是「这次不卡」。真正的第一道防线是 panel 侧的长度上限 + 嵌套量词拒绝
#     （见 panel._normalize_command_block），这里只是运行时的例外兜底。
CMD_SCAN_MAX = 8192
CMD_MATCH_BUDGET_MS = 60
# 改写文本（W2-2）。**固定字符串，绝不拼入任何变量**：
#   · 它会被插进工具参数（可执行面），拼入被拦命令原文等于用我们自己的改写文本
#     把命令重新引入——原文里的 `'` 一闭一开就能构造出 `echo '…' ; <危险命令> #`，
#     即「我方的改写反而成了注入的载体」。
#   · 固定形态也是无害 no-op：真被当 shell 跑，只往 stdout 打一行说明；
#     Agent 能读到这句「已阻止」，从而不再重试同一条命令。
#   · **刻意不带命令名/规则名**（方案初稿曾写 `（rm -rf /）`）：① 任何拼接都可能带进原文里的引号
#     而破坏 no-op 形态；② 这个常量对**全部 7 条内置规则**都一样生效，写具体命令名反而不如实。
#     命中详情走时间线 evidence 与 UI，不进 shell 字符串。
CMD_BLOCK_NOTICE = "echo '[Maskit] 已阻止高危删除命令，本条为占位说明，未执行任何操作'"
# 有界前瞻缓冲的尾巴上限（chunk 1-8）：命令可能被切成 `rm -r` + `f /`，
# 必须把「可能是模式前缀」的尾巴暂留到下一块。只取模式源长度上界截断（≤ 本值）。
CMD_HOLD_MAX = 64
# AI 实体识别开关（默认关闭，需用户显式开启，避免概率模型干扰确定性规则）
NER_ENABLED = False
# 图片 OCR 脱敏（多模态，默认关闭，需用户显式开启 + 本机 OCR 服务就绪）。
# 开与关的差别只在“媒体 data URL 要不要脱敏”这一处（_mask_tree 的叶子）；
# 关着时整条路径零开销，行为与 v0.13.0 完全一致（图片整块豁免）。
VISION_OCR_ENABLED = False
# 严格模式（§B3，默认关闭）：开启后要求「本次语义检测必须完整成功」，命中降级类原因
# 码即在**出网前**阻断（503）。老配置保持 best-effort 行为；开启后不会自动取消，
# 只能由用户显式关掉开关（不允许回滚把它静默降级）。
NER_REQUIRE_COMPLETE = False
# 主动探针注入的 canary nonce 注册表（跨请求污染检测用）
# 结构：{nonce: ts}，按 ts 清理过期 nonce，避免无界增长
#
# ⚠️ 这个 dict 是**跳线程**的：注册在 request()（事件循环线程），读取在
# `_audit_response`（可能跑在 aux 线程），清理在 `_sweep`（另一个时机）。
# 无锁时 `set(dict.keys())` 与并发插入/删除会撞出
# `RuntimeError: dictionary changed size during iteration` —— 而它被上层的宽
# except 吞掉，表现为“这条响应没做审计”（静默少一层安全检测）。
_AUDIT_CANARY_LOCK = threading.Lock()
_AUDIT_CANARY_REGISTRY = {}
_AUDIT_REGISTRY_TTL = 3600  # nonce 保留 1 小时
_AUDIT_REGISTRY_MAX = 500   # 上限 500 nonce，超则清最早
_ROOT = Path(__file__).parent.resolve()
# 流式响应留存上限：只为审计/响应侧扫描保留还原后文本，超过即不再累积（防大响应吃内存）
_SSE_KEEP_MAX = 256 * 1024
# 流式半事件/半行缓冲上限：buf 只暂存「没凑齐分隔符的半个事件」，正常上游事件远小于此值。
# 恶意/异常上游若持续推送不含分隔符的数据（非标准实现），buf 会无限增长吃光内存——
# 超限时把整个缓冲按最终事件强制还原下发并清空，宁多一次事件边界也不让内存失控。
_SSE_BUF_MAX = 4 * 1024 * 1024
# 响应侧扫描体长上限：几 MB 文本 × 全量规则正则会霸占事件循环，扫描是防御性功能，
# 超长只扫前段（代价：超长响应的尾部命中可能漏，属刻意取舍）。
_SCAN_BODY_MAX = 512 * 1024
# 扩展链路单会话的 stream_id 缓冲条目上限（审计 M2）。stream_id 由页面提供、
# 完全可控，而 `ext_frames` 是会话内的一个普通 dict：启用站点上的任意脚本都能在
# 会话 TTL 内不断换 id 把引擎内存撑大。超限按插入序淘汰最老的一条 ——
# 淘汰只丢「半帧缓冲」，被淘汰的流下次调用从空缓冲重来，最差结果是该条流上
# 跨帧切开的占位符拼不回来，而那是没有这套缓冲时的本来行为。
_EXT_FRAMES_MAX = 64
# 流式逐回调调试日志开关（SHIELD_STREAM_DEBUG=1）。默认关：SSE 每秒几十次回调，
# 常开会把日志刷爆并拖慢转发。断流排障时临时打开。
_STREAM_DEBUG = (os.environ.get("SHIELD_STREAM_DEBUG") or "").strip() not in ("", "0", "false", "False")
# in-flight 会话的硬回收上限：ts 静默超过此值即认为连接已死（上游断连／被中间
# 设备静默丢弃，流回调收不到空块、error 钩子也未必上报），强制回收避免会话与
# 脱敏原文映射永久驻留。取 15 分钟：远大于正常长生成的块间隔（有数据就 _touch
# 刷新 ts），又能兜住死连接。
_INFLIGHT_MAX_IDLE = 900
# 请求体脱敏上限（默认 32MB，**可配置**：`config.max_request_body_mb`，§H4a）。
# **别再按旧文说"脱敏全部跑在 event loop 上同步执行"**：
# 脱敏自重 2026-09-24 起 offload 到 `_MASK_POOL` 专职线程（见 `_mask_pipeline_worker`），
# 超大 body 不再直接冻结事件循环。闸门真正拦的是三件事：
#   1) `_mask_tree` 是纯 Python + `re`，受 GIL 串行化——实测 ≈112 ms/MiB，一条 32 MiB
#      请求会占住 GIL 约 3.7s，把同池其它连接的脱敏/还原一起拖慢；
#   2) 内存上界 = 单条上限 × 池宽（最坏 ≈ workers×32MiB 在跑 + workers×8MiB 排队）；
#   3) `_ENGINE_DEADLINE_S=120s` 是端到端预算，单条无界会让它自己 `engine_timeout`。
# 并发不足是另一条路径（503 `engine_busy`）。**严禁为了放行大请求而少扫字节。**
_DEFAULT_MAX_REQUEST_BODY = 32 * 1024 * 1024
_MAX_REQUEST_BODY = _DEFAULT_MAX_REQUEST_BODY
# 响应体还原上限（32MB）：json.loads + 全树遍历同样是同步 CPU 操作，几十 MB 的响应
# 足以把 event loop 占住数秒，期间**同进程内所有会话**的脱敏/还原一起停摆。
# 请求侧上一行早有这道闸，响应侧原先只受上游返回体大小间接限制。
# 超限时的处置：跳过还原 + 留痕（事件页可见），而不是默默卡死代理。
_MAX_RESPONSE_RESTORE_BODY = 32 * 1024 * 1024
# 数据目录：打包后从 LLM_SHIELD_DATA_DIR 环境变量读（panel.py 启动子进程时设置）；开发时回退到脚本目录
_DATA_ROOT = Path(os.environ.get("LLM_SHIELD_DATA_DIR") or str(_ROOT)).resolve()
_skip_seen = {}
_skip_seen_last_purge = 0.0

# ========== 引擎 ==========
sessions: dict = {}


def _debug(tag, sid, text):
    """调试日志：含真实敏感数据，仅排障用。

    受日志写入模式约束（§D1）：只有 detailed 才写原文。最小模式与限时排障
    都不能绕过新策略——「显式打开了 debug 开关」不是把未脱敏原文落盘的合法
    理由，否则最小模式就形同虚设（明文仍在数据目录里）。取模式失败时
    一律不写（fail-closed）。
    """
    if not DEBUG:
        return
    try:
        import event_store as _es
        if _es.effective_log_mode() != _es.LOG_MODE_DETAILED:
            return
    except Exception:
        return
    try:
        fn = _DATA_ROOT / f"debug-{time.strftime('%Y%m%d')}.log"
        head = f"\n==== {time.strftime('%Y-%m-%d %H:%M:%S')} {tag} sid={sid} ====\n"
        with open(fn, "a", encoding="utf-8") as f:
            f.write(head)
            f.write(onboarding.scrub(text if isinstance(text, str) else str(text)))
            f.write("\n")
    except Exception:
        pass


def _touch(sid):
    s = _session_get(sid)
    if s:
        s["ts"] = time.time()


def _new_session(sid, source=None):
    sessions[sid] = {
        "fwd": {},
        "rev": {},
        "labels": {},
        # pending: {通道 -> 半截占位符}。流式响应里每个 delta 字段一个通道，
        # 避免上一个字段没闭合的占位符被拼进下一个字段（会把内容错位/吞字段）。
        "pending": {},
        # flush_tmpl: {通道 -> 最后一个该通道事件的 JSON}，收尾补发残留文本时做模板
        "flush_tmpl": {},
        "restored": 0,
        "restored_tokens": set(),
        "restored_origs": set(),
        "unresolved": 0,
        # 靠宽松兜底修回来的占位符数（模型把 {{}} 剥掉/写残，_LOOSE_PLACEHOLDER_RX
        # 捞回来的那些）。是成功路径，但值得看见：它说明模型在改写输出格式，
        # 是「哪天彻底还原不回来」的前兆。在这里显式初始化——原来只在
        # _loose_sub 里 s.get("degraded", 0)+1 隐式创建，没在会话结构里登记过，
        # 读的人不知道有这个字段（而且它压根没被发进事件，见 _restore_emit）。
        "degraded": 0,
        "last_hits": set(),
        "new_orig": set(),
        # 本次请求签发的占位符里，有没有「沿用复用表旧 token」的。
        # 只用于 MASK 事件的诊断字段（suffix_reused），不参与任何决策：
        # 全为 True 说明占位符后缀长期稳定，上游前缀缓存仍有机会命中；
        # 全为 False 的长会话说明每轮都在重签，缓存必然逐轮失效。
        "suffix_reused": False,
        # inflight: 请求已发出、响应未到。长生成（>SESSION_TTL）期间
        # 不能让 _sweep 按 ts 误删会话，否则整包路径响应到达时查不到 rev，
        # 占位符全部泄漏且不报错（P1-2）。
        "inflight": False,
        # 耗时统计：req_ts=请求到达（wall clock，事件展示用）；req_t0=perf_counter
        # 基准点（耗时计算用，精度 μs——time.time() 秒级，毫秒级请求会算成 0）；
        # mask_ms=脱敏管线；resp_ts=响应到达；first_byte_ms=流式首字节
        "req_ts": time.time(),
        "req_t0": time.perf_counter(),
        "mask_ms": 0.0,
        "resp_ts": None,
        "first_byte_ms": None,
        "ext_frames": {},
        # p/o/v 私有信封（豆包 / DeepSeek 网页端）的粘性状态，**按流分桶**：
        # {stream_key: {"op": ..., "path": ...}}。客户端每请求一个新解析器，
        # 而扩展会跨请求复用 sid，所以不能挂成会话级单值（见 `_pov_sticky`）。
        "pov_sticky": {},
        "ts": time.time(),
        "source": source or {},
    }


def _drop(sid, expect=None):
    """丢弃会话。

    `expect` 给定时**只在当前会话仍是同一个对象时才丢**。必要性来自延迟调用方：
    aux 池里的流式收尾（`_stream_finish_offload`）投递即返回，等它跑 `_drop` 时，
    同一个 sid 上可能已经有**新会话**了（同一 sid 的连续两次流，测试与生产都可能），
    无条件 pop 会把新会话连同 rev 表一起抹掉 —— 表现为"占位符还原不回来"，
    且成败取决于 GIL 调度（实测同一用例连跑时随机红/绿）。
    返回 True 表示确实丢了。
    """
    if expect is not None and sessions.get(sid) is not expect:
        return False
    sessions.pop(sid, None)
    return True


def _luhn_ok(num: str) -> bool:
    """Luhn 校验（银行卡）。"""
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 12:
        return False
    s, dbl = 0, False
    for d in reversed(digits):
        if dbl:
            d = d * 2 - 9 if d > 4 else d * 2
        s += d
        dbl = not dbl
    return s % 10 == 0


def _card_ok(orig: str) -> bool:
    """银行卡最终判据：去掉分隔符后必须是 13-19 位纯数字，且过 Luhn。

    位数校验以前是靠正则形状隐式保证的（`[3-6]\\d{3}(?:[\\s-]?\\d){9,15}`
    恰好 13-19 位）。0.1.15 把正则改成「无分隔 | 一致分隔符分组」两支之后，
    分组那支的组数可变、位数不再由正则锁死，必须在这里显式验——
    漏了它就会把 `554048 2025` 这种 10 位串当卡号。
    """
    digits = re.sub(r"[ -]", "", str(orig or ""))
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    return _luhn_ok(digits)


_IDCARD_W = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_IDCARD_CODE = "10X98765432"

_PROVINCES = {
    "11", "12", "13", "14", "15",
    "21", "22", "23",
    "31", "32", "33", "34", "35", "36", "37",
    "41", "42", "43", "44", "45", "46",
    "50", "51", "52", "53", "54",
    "61", "62", "63", "64", "65",
    "71", "81", "82",
}


def _idcard18_ok(num: str) -> bool:
    """GB 11643-1999 身份证 18 位多重严格校验：
    1. 省份行政区划代码合法（11-82）；
    2. 出生年月日真实性检验（1880 ~ 当前年份，含闰年 2 月 29 日与各月真实天数）；
    3. ISO 7064:1983.MOD 11-2 加权求模校验码匹配。
    """
    if not isinstance(num, str) or len(num) != 18 or not num[:17].isdigit():
        return False
    if num[:2] not in _PROVINCES:
        return False
    try:
        y, m, d = int(num[6:10]), int(num[10:12]), int(num[12:14])
        birth = datetime.date(y, m, d)
        now_year = datetime.datetime.now().year
        if not (1880 <= birth.year <= now_year):
            return False
    except ValueError:
        return False
    total = sum(int(d) * w for d, w in zip(num[:17], _IDCARD_W))
    return num[17].upper() == _IDCARD_CODE[total % 11]


def _idcard15_ok(num: str) -> bool:
    """GB 11643-1989 身份证 15 位综合有效性校验：
    1. 省份行政区划代码合法（11-82）；
    2. 出生年月日（YYMMDD -> 19YY-MM-DD）必须构成 1900~1999 年间真实的公历日期（含平闰年与月天数）。
    过滤掉时间戳、雪花 ID、订单号等任意非日期 15 位数字串。
    """
    if not isinstance(num, str) or len(num) != 15 or not num.isdigit():
        return False
    if num[:2] not in _PROVINCES:
        return False
    yy = int(num[6:8])
    mm = int(num[8:10])
    dd = int(num[10:12])
    try:
        birth = datetime.date(1900 + yy, mm, dd)
        if not (1900 <= birth.year <= 1999):
            return False
    except ValueError:
        return False
    return True


def _idcard_ok(num: str) -> bool:
    """身份证统一校验（0.1.18 合并开关后）：按匹配长度分发。
    15 位 → _idcard15_ok（省份 + 19YY 真实日期）；
    18 位 → _idcard18_ok（省份 + 真实日期 + ISO 7064 校验位）。
    正则已分别锁定位数，这里只做长度分发，避免误用。
    """
    if not isinstance(num, str):
        return False
    if len(num) == 18:
        return _idcard18_ok(num)
    if len(num) == 15:
        return _idcard15_ok(num)
    return False


def _phone_ok(num_str: str) -> bool:
    """国内手机号校验：
    1. 提取核心 11 位纯数字；
    2. 严格 1[3-9] 开头；
    3. 排除全同重复数字（如 11111111111）。

    只挡 set==1 的全同号：set<=2 会误杀 手机号（131 联通，set={1,3}=2）
    等真实在用号段。全同号 11111111111 的特征是 set==1，正则 1[3-9] 已挡住
    其第二位，这里只是双保险，不该误伤任何 2 种数字以上的合法号。
    """
    digits = re.sub(r"\D", "", str(num_str or ""))
    if digits.startswith("86") and len(digits) == 13:
        digits = digits[2:]
    elif digits.startswith("0086") and len(digits) == 15:
        digits = digits[4:]
    if len(digits) != 11:
        return False
    if not (digits[0] == "1" and digits[1] in "3456789"):
        return False
    if len(set(digits)) == 1:
        return False
    return True


def _landline_ok(num_str: str) -> bool:
    """国内固定电话号码校验：
    1. 必须以 0 开头（支持 3 位区号 010/02x 及 4 位区号 03xx~09xx）；
    2. 本地号码 7~8 位，首位 2~9（排除 0/1 开头非法本地号——国内普通座机
       无 1 开头号段，9 为付费/特殊号保守放行）；
    3. 带可选分机号。
    """
    digits = re.sub(r"\D", "", str(num_str or ""))
    if digits.startswith("86"):
        digits = digits[2:]
    elif digits.startswith("0086"):
        digits = digits[4:]
    if not (10 <= len(digits) <= 17):
        return False
    if not digits.startswith("0"):
        return False
    # 本地号首位：010/02x 是 3 位区号，本地号从第 4 位起；03xx-09xx 是 4 位区号，从第 5 位起。
    # 国内本地号首位 2-9（1 开头无此号段，0 开头非法）。正则已用 [2-9] 挡住首位 0/1，
    # 这里做双保险，防正则后续放宽后漏校验。
    if len(digits) >= 4 and digits[1] in "12":
        # 3 位区号 01x/02x
        local_first = digits[3]
    elif len(digits) >= 5 and digits[1] in "3456789":
        # 4 位区号 0xxx
        local_first = digits[4]
    else:
        return False
    if local_first not in "23456789":
        return False
    return True


# 邮箱规则必须让路的「确定不是 TLD」后缀：systemd 的单元实例名形如
# 「本地部分@实例.单元后缀」（列出用户管理器、getty 终端等单元时全被命中），
# 形态与邮箱逐字符同构，会被整段当邮箱脱敏；于是 agent 读 `systemctl list-units`
# 只能看到占位符，无法判断是哪个单元（issue #52 实测，2026-11-25）。
#
# 这里走**后缀黑名单**而不是「只认已知 TLD」白名单：内网邮箱常用 `.local` /
# `.internal` / `.corp`，新 gTLD 也在持续放号，白名单会让这些地址**明文出网**。
# 两者代价不对等——多脱一个单元名只是可读性问题，漏脱一个邮箱是泄密。
# 新增后缀前必须确认 IANA 根区无同名 TLD。`.target` 故意不收：它是根区真实 TLD
# （Target 品牌），收了就会把该域下的真邮箱放出去；带 @ 实例的 target 单元本就极少。
_EMAIL_NON_TLD_SUFFIXES = frozenset({
    "service",    # systemd 服务单元
    "socket",     # systemd 套接字单元
    "timer",      # systemd 定时器单元
    "busname",    # systemd D-Bus 激活单元
    "mount",      # systemd 挂载单元
    "automount",  # systemd 自动挂载单元
    "swap",       # systemd 交换单元
    "path",       # systemd 路径单元
    "slice",      # systemd cgroup 切片
    "scope",      # systemd 作用域单元
    "device",     # systemd 设备单元
    # 非 IANA 根区 TLD 的常见静态资源/配置文件扩展名（防止资源缩放名/配置含 @ 形态误脱）
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico",
    "woff", "woff2", "ttf", "eot",
    "tsx", "jsx", "mjs", "cjs", "vue", "svelte",
    "json", "jsonl", "ndjson", "yaml", "yml", "toml", "lock",
    "sqlite", "sqlite3", "html", "css", "scss", "less", "xml", "sql", "csv",
    "exe", "dll", "pdb", "bat", "cmd", "ps1", "bak", "tmp", "swp",
    "ini", "cfg", "conf", "env",
})


def _email_ok(email_str: str) -> bool:
    """邮箱地址校验：
    1. 包含合法用户名与域名；
    2. 排除连续双点及冒号前缀连接串；
    3. 顶级域名至少 2 位；
    4. 域尾是 systemd 单元后缀（`.service` 等）的视为单元名，不是邮箱。
    """
    s = str(email_str or "").strip()
    if "@" not in s or s.startswith("@") or s.endswith("@"):
        return False
    parts = s.split("@")
    if len(parts) != 2:
        return False
    local, domain = parts[0], parts[1]
    if len(local) < 1 or len(domain) < 3 or "." not in domain:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local or ".." in domain:
        return False
    tld = domain.split(".")[-1]
    if len(tld) < 2:
        return False
    if tld.lower() in _EMAIL_NON_TLD_SUFFIXES:
        return False
    return True


def _iban_ok(iban: str) -> bool:
    """IBAN mod-97 校验：字母 A=10..Z=35，前 4 位移尾后整体 mod 97 余 1。"""
    s = iban.strip()
    if len(s) < 15 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", s):
        return False
    reordered = s[4:] + s[:4]
    digits = "".join(str(ord(c) - 55) if c.isalpha() else c for c in reordered)
    try:
        return int(digits) % 97 == 1
    except Exception:
        return False


def _jwt_ok(token: str) -> bool:
    """JWT 真伪校验：第一段（eyJ...）base64url 解码后必须是含 alg 的 JSON header。
    只按三段形态匹配会把长 base64 串误判为 JWT（曾无校验直接脱敏）。"""
    try:
        head = token.split(".")[0]
        pad = "=" * (-len(head) % 4)
        decoded = base64.urlsafe_b64decode(head + pad).decode("utf-8", errors="replace")
        return '"alg"' in decoded
    except Exception:
        return False


# ---- CONNSTR 误报豁免的形态常量 ----
# 全部提到模块级：mask() 是热路径，一次请求可能命中上万条连接串，
# 函数内每次调用重建 set / 编译正则纯属浪费（审计 2026-09 复审）。
# 判据一律「锚定整体形态」，**绝不**用字符类判「密码里含模板符号」——
# 曾用 `re.search(r"[{<\[\$%]", orig)`，结果 `Xk9$mQ2p`、`p%40ssw0rd` 这类
# 真实口令被判成模板而豁免，明文直接上行（详见 _connstr_ok 注释）。
_CONNSTR_TPL_RXS = (
    re.compile(r"^\$?\{[A-Za-z_][A-Za-z0-9_]*\}$"),   # {password} / ${PORT}
    re.compile(r"^<[A-Za-z_][A-Za-z0-9_]*>$"),        # <password>
    re.compile(r"^\[[A-Za-z_][A-Za-z0-9_]*\]$"),      # [password]
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),        # $PORT
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),        # %PWD%
)
# 通配占位：**** / ... / xxxx
_CONNSTR_WILDCARD_RX = re.compile(r"^[xX*.]+$")
# 文档保留 / 占位主机（RFC 2606 的 example.* 与常见教程主机名）
_CONNSTR_DUMMY_HOSTS = frozenset({
    "host", "hostname", "myhost", "server", "myserver",
    "example.com", "example.org", "example.net",
    "test.com", "sample.com", "your-host", "yourhost", "yourdomain.com",
})
_CONNSTR_DUMMY_HOST_SUFFIXES = (".example", ".invalid")
# 经典教学占位凭据对
_CONNSTR_PLACEHOLDER_USERS = frozenset({"user", "username", "your_username", "yourusername", "usr", "guest"})
_CONNSTR_PLACEHOLDER_PASSWORDS = frozenset({
    "pass", "password", "passwd", "your_password", "yourpassword", "changeme", "change_me", "guest",
})
# 一次请求里最多记录多少条「被豁免的连接串原文」供下游规则避让。
# 上界只为防病态输入：集合是去重的，文档模板反复出现只会留 1 条；
# 超过上界后不再记录，最坏结果是下游规则照常脱敏（安全方向）。
_CONNSTR_EXEMPT_MAX = 512

# `@` 之后的 authority（host[:port]）。IPv6 字面量必须整体吃进 `[...]`：
# 按 `split(":", 1)` 拆 `[::1]:5432` 会得到 host=`[`、port=`::1`，
# 非数字端口判定随即把它当模板豁免 —— 真实口令明文上行（复审实测漏检）。
_CONNSTR_AUTH_RX = re.compile(r"^(?:\[[^\]\s]*\](?::[^\s/?#\"'`)>},;]*)?|[^\s/?#\"'`)>\]},;]*)")


def _connstr_authority(text: str, pos: int):
    """取 pos 处的 authority，返回 (host, port)；port 无端口时为空串。"""
    tail = text[pos:pos + 256] if text else ""
    m = _CONNSTR_AUTH_RX.match(tail)
    auth = m.group(0) if m else ""
    if auth.startswith("["):
        host, _, rest = auth.partition("]")
        return host, (rest[1:] if rest.startswith(":") else "")
    host, sep, port = auth.partition(":")
    return host, (port if sep else "")


def _connstr_ok(orig: str, m=None, text: str = "") -> bool:
    """连接串密码真伪校验：只豁免「一眼是文档/代码模板」的形态，其余照常脱敏。

    判据分四档，任一档成立才豁免（**fail-closed：拿不准就脱敏**）：

      1. 端口非数字（`:port` / `:<port>` / `:{port}` / `:$PORT`）**且**用户名或密码是
         占位形态 —— RFC 3986 规定端口必须是纯数字，非数字端口是模板；但「端口是模板」
         推不出「密码是假的」，单凭端口豁免会把 `https://svc:secret123@db.internal:port/x`
         的真实口令原样放行。
         ⚠️ 佐证项**不含占位主机**：主机像模板同样是「端口是模板」的同类信号，拿它当
         佐证等于循环论证，会把 `postgres://admin:S3cret99@host:port/db` 整体豁免
         （实测 12 个占位主机名全部漏检，2026-09 复审）。主机只在第 3 档与「密码是占位词」
         **同时**成立时才算证据。
         另外要求端口里一个数字都没有：`:5432x` 这种带数字的照常脱敏。
      2. 密码整体是锚定模板形态：`{password}` / `<password>` / `[password]` /
         `$PORT` / `%PWD%` / `****` / `xxxx`。
      3. 主机是文档保留域名或占位词（host / example.com / test.com …）**且**密码也是
         占位词 —— 只查主机不查密码，会把 `admin:S3cret99@host:5432` 这类真实口令放行。
      4. 用户名与密码是经典教学组合（user:pass / username:password）。

    历史教训（2026-09 复审，两处必须记住的坑）：
      · 用字符类 `[{<\\[\\$%]` 判「密码含模板符号」会把真实口令判成模板而豁免，
        `mysql://root:p%40ssw0rd@…` 直接全明文上行。
      · 豁免本身还会**放走下游规则**：CONNSTR 让路后排在后面的 EMAIL 规则会把
        「口令尾@host」整段当邮箱吃掉，输出 `postgres://app:Xk9${{EMAIL_x}}:5432/prod`
        —— 看着有占位符、实际口令前半截明文上行，最危险的一类。
        由 mask() / 扫描路径里的 `exempt_conn` 区间列表负责避让，两处必须成对修改
        （判据见 `_overlaps_exempt_conn`：只跳过**与豁免区间重叠**的 EMAIL 命中）。
    """
    if not isinstance(orig, str) or not orig:
        return False
    if _CONNSTR_WILDCARD_RX.match(orig):
        return False
    if any(rx.match(orig) for rx in _CONNSTR_TPL_RXS):
        return False
    if m is None:
        return True

    try:
        # 从 `scheme://user:pass@` 里回推 username
        prefix = m.group(0)
        user_part = ""
        if "://" in prefix:
            _scheme, rest = prefix.split("://", 1)
            idx = rest.rfind(":" + orig + "@")
            user_part = rest[:idx] if idx != -1 else rest.split(":", 1)[0]

        host, port = _connstr_authority(text, m.end())
        host_lower = host.lower().strip("[]")
        user_lower = user_part.lower()
        pass_lower = orig.lower()
        host_dummy = (host_lower in _CONNSTR_DUMMY_HOSTS
                      or host_lower.endswith(_CONNSTR_DUMMY_HOST_SUFFIXES))
        user_dummy = user_lower in _CONNSTR_PLACEHOLDER_USERS
        pass_dummy = pass_lower in _CONNSTR_PLACEHOLDER_PASSWORDS

        # 1. 非数字端口。注意：端口是模板 ≠ 密码是假的，我们决定的是「要不要脱密码」，
        #    所以还要一个弱信号佐证 —— 但佐证只能是**用户名或密码**是占位词。
        #    曾把 host_dummy 也算进来，等于「端口像模板 + 主机像模板 ⇒ 密码是假的」：
        #    主机像模板和端口像模板是同一类信号，循环论证，实测
        #    `postgres://admin:S3cret99@{host|example.com|db.example|…}:port/db` 12/12 全漏，
        #    真实口令原样上行（2026-09 复审）。主机要到第 3 档、与占位密码同时成立才算数。
        #    端口里不含任何数字才认（`:5432x` 这种带数字的照常脱敏）。
        if port and not any(ch.isdigit() for ch in port):
            if user_dummy or pass_dummy:
                return False

        # 2. 占位主机：必须「主机 + 密码」同时像占位才豁免。
        #    只查主机不查密码，会把 `admin:S3cret99@host:5432` 这类真实口令放行。
        if host_dummy and pass_dummy:
            return False

        # 3. 经典教学凭据对（user:pass / username:password）
        if user_dummy and pass_dummy:
            return False
    except Exception:
        # 校验自身出错时保守脱敏（绝不把疑似凭据放明文出网）
        return True

    return True


# ── SECRET 的值语义收窄（2026-10-25）──────────────────────────────
# 键名改成前缀/后缀通配后，匹配面变大，必须靠**值**把误报挡回去。
#
# 两类必须放行的误报形态（都有真实事故或协议依据）：
#
#   1. **计数词**（`max_tokens=4096` / `token_count=12` / `cache_read_input_tokens=900`）：
#      它们是 OpenAI / Anthropic 的**协议参数**，不是凭据。打成占位符等于给上游
#      发一个非法参数（400），而用户完全不知道是自己开的规则干的。
#      注意 `token` 与 `tokens` 都算：`_COUNTER_WORDS` 里存的是去掉了 `token(s)` 的
#      剩余部分，所以 `max_tokens` 与 `max_token` 同判。
#
#   2. **代码标识符**（`secretName: Uint8Array` / `getSecret()`）：值里没有任何数字
#      或特殊符号，且形如标识符串（含可选点路径）。真实凭据几乎必含数字或符号。
#      这条与旧规则里已有的 `(?=[...]*[0-9!@#$%^&*])` 前瞻互补：前瞻已经挡掉了
#      “纯字母值”，但 `Uint8Array` 这种带大写字母的仍能通过前瞻（前瞻只要求含
#      `$`/`*` 等符号或数字…实际上它确实不含），所以需要单独一层。
#
# 关键：这个函数是**纯函数、永不抛异常**（热路径，与 audit_signals 同一纪律）。
_COUNTER_WORD_PREFIXES = frozenset({
    # OpenAI / Anthropic usage 字段
    "max", "min", "total", "prompt", "completion", "input", "output",
    "cache_read", "cache_creation", "reasoning", "cached", "audio",
    # 计数 / 速率 / 配额类指标名（仅当值为纯数字时豁免）
    "count", "num", "rate", "per_second", "per_minute", "budget", "limit",
    "usage",
})
# 状态形容词仅限复数 `tokens` 且值为纯数字（如 `tokens_used=100000` /
# `tokens_remaining=100000`）；单数 `token_used=abc123` / `token_remaining=tok999`
# / `token_available=xyz789` 属凭据，不得豁免。
_PLURAL_TOKEN_COUNTER_PREFIXES = frozenset({
    "used", "remain", "remaining", "available",
})
# 形如标识符串（可带点路径）：`secretName` / `toBase64Url` / `a.b.c`
_IDENTIFIER_LIKE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

# SECRET 关键词前紧邻的标识符字符集（与正则关键词后的后缀量词 [A-Za-z0-9_.-] 同口径）。
# 正则刻意从关键词起匹配（不加左边界，见 RULES 注释），`input_tokens` 的 match 从
# `tokens` 开始 —— 判值前由 `_secret_key_context()` 把紧邻前缀补回 key_name。
_SECRET_KEY_PREV_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
)
# 前缀回看上限：与正则后缀量词 {0,64} 同口径，避免超长标识符上无界回溯。
_SECRET_KEY_PREV_MAX = 64


def _secret_key_context(text, start, value_start):
    """取 SECRET 命中处的完整键名上下文：关键词前紧邻的标识符前缀 + 命中段到值之前。

    为什么需要（2026-12-21 真机事件库复盘）：SECRET 正则从关键词本身起匹配
    （`"input_tokens": 123456` 的 match 是 `tokens": 123456`，`m.start()` 落在
    `tokens` 上），于是 `_secret_value_ok` 拿到的 key_name 只有 `tokens": `——
    归一化后 `rest` 为空，计数词豁免分支判不出来。响应扫描扫的是 SSE 原文
    （不走 JSON 结构层的 `_MASK_SKIP_NUMERIC_KEYS`），上下文涨到 10 万 token 后
    每个 6 位的 `input_tokens` / `cache_read_input_tokens` 数值都会被误报成 SECRET
    （真机近 30 天 9775 个 SCAN_WARN 命中项里 9629 个、98.5% 是这一类）。

    只把紧邻的标识符字符（ASCII 字母数字与 `_.-`）纳入，最多回看 64 字符；
    空格 / 引号 / 标点会截断，所以 `token=123456` 这类裸关键词拿到的仍是原样。
    纯函数，永不抛异常（热路径，与 `_secret_value_ok` 同一纪律）。
    """
    try:
        if not isinstance(text, str):
            return ""
        i = max(0, min(int(start), len(text)))
        lo = max(0, i - _SECRET_KEY_PREV_MAX)
        while i > lo and text[i - 1] in _SECRET_KEY_PREV_CHARS:
            i -= 1
        vs = max(i, min(int(value_start), len(text)))
        return text[i:vs]
    except Exception:
        return ""


# ===================== 高熵凭据检测（C-3）=====================
#
# 覆盖「无前缀、无标签」的随机串（内部服务令牌）：既没有厂商前缀，也没有
# `password=` 这样的锚点，现有两条路都够不着。
#
# 参照 `CassiopeiaCode/CosyRedactGateway`，但判据用**二元转移熵**而不是
# Shannon 熵：后者对 `abcdefghijklmnopqrst`（有序示例值）也给高分，前者能区分
# —— 有序序列的转移几乎确定（熵低），随机串的转移分散（熵高）。
#
# **默认关**：误报面取决于文本内容（base64 附件、minified JS、哈希文件名都会命中），
# 本仓没有足够真实样本做离线校准。开启后默认只走 `warn`（提醒），不直接改写。
HIGH_ENTROPY_ENABLED = False
_HIGH_ENTROPY_MIN_LEN = 20
# 二元转移熵门槛：自然语言约 2.5~3.5 bit，随机字母数字约 4.5~5.5 bit。
# 取 4.0 作为分界（实测有序序列 < 1.5，重复串 < 0.5）。
_HIGH_ENTROPY_MIN_ENTROPY = 4.0
# 字符类别数下限：纯数字/纯字母不算（那是序号、单词、哈希的常见形态）
_HIGH_ENTROPY_MIN_CLASSES = 3
_HIGH_ENTROPY_TOKEN_RX = re.compile(r"[A-Za-z0-9]{%d,}" % _HIGH_ENTROPY_MIN_LEN)


def _high_entropy_on():
    """高熵检测是否启用（配置开关；缺省关）。"""
    return bool(HIGH_ENTROPY_ENABLED)


def _bigram_entropy(s):
    """二元字符转移的 Shannon 熵（bit/char）。空串返回 0。

    为什么用二元而不是一元：一元熵只看字符分布均匀度，`abcdefghij` 与
    `9f8e7d6c5b` 都是一元高熵；二元转移熵能区分「有序」与「随机」——
    前者每个字符后面几乎只有一个后继（熵低），后者后继分散（熵高）。
    """
    try:
        if not s or len(s) < 2:
            return 0.0
        counts = {}
        total = 0
        for i in range(len(s) - 1):
            k = s[i:i + 2]
            counts[k] = counts.get(k, 0) + 1
            total += 1
        if not total:
            return 0.0
        ent = 0.0
        for c in counts.values():
            p = c / total
            ent -= p * math.log2(p)
        return ent
    except Exception:
        return 0.0


def _char_classes(s):
    """字符类别数（大写 / 小写 / 数字，最多 3）。"""
    n = 0
    if any(c.isupper() for c in s):
        n += 1
    if any(c.islower() for c in s):
        n += 1
    if any(c.isdigit() for c in s):
        n += 1
    return n


def _high_entropy_spans(text):
    """找出高熵随机串，返回 [(start, end, "SECRET")]。

    三层判据（全部满足）：
      1. 形态：≥ `_HIGH_ENTROPY_MIN_LEN` 的 ASCII 字母数字块；
      2. 字符多样性：≥ 3 类（大写/小写/数字），且非纯数字；
      3. 二元转移熵 ≥ `_HIGH_ENTROPY_MIN_ENTROPY`（排除有序序列与重复串）。

    永不抛异常：热路径上跑，出错返回空列表（等价于「这轮没找到」）。
    """
    try:
        if not isinstance(text, str) or not text:
            return []
        out = []
        for m in _HIGH_ENTROPY_TOKEN_RX.finditer(text):
            tok = m.group(0)
            if _char_classes(tok) < _HIGH_ENTROPY_MIN_CLASSES:
                continue
            if _bigram_entropy(tok) < _HIGH_ENTROPY_MIN_ENTROPY:
                continue
            out.append((m.start(), m.end(), "SECRET"))
        return out
    except Exception:
        return []


def _secret_value_ok(value: str, key_name: str = "") -> bool:
    """该 SECRET 命中是否应该**真的脱敏**。

    入参：
      value    — 规则捕获组 1（值本身，已由正则保证 6~64 位 ASCII 且含数字/符号）
      key_name — 命中的键名上下文（用 `_secret_key_context(text, m.start(), m.start(1))`
                 取：关键词前紧邻的标识符前缀 + 命中段到值之前，可含前缀/后缀与分隔符）

    返回 False = 放行（不脱敏），True = 按凭据脱敏。

    **fail-open 到「照常脱敏」**：函数自身出错时返回 True（宁可多遮，不可漏遮）——
    与 `_connstr_ok` 的 fail-closed 取向一致（那边的异常也返回 True）。
    """
    try:
        v = str(value or "")
        if not v:
            return False
        # ① 计数词：键名去掉分隔符后以计数词开头/结尾（`max_tokens` / `tokens_max`），
        #    且**值必须是纯数字**（`token_used=abc123` / `token_budget=abc123` 等字母/符号值
        #    属于真实凭据，绝不能当计数词放行）；`used`/`remaining`/`available` 仅放行复数 `tokens`。
        if v.isdigit():
            # camelCase 先拆词再归一化：Gemini 的 usageMetadata（promptTokenCount /
            # candidatesTokenCount）在旧口径下 key_name 从 Token 起算，rest 恰为
            # `count` 被放行；补回前缀后若不拆词，rest 会粘成 `promptcount` 整块失配。
            raw_name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key_name or ""))
            name = re.sub(r"[^A-Za-z0-9_]+", "_", raw_name).strip("_").lower()
            for core in ("tokens", "token"):
                if core in name:
                    rest = name.replace(core, "").strip("_")
                    if not rest:
                        break  # 光秃秃的 token= 是真凭据名，不豁免
                    parts = [p for p in rest.split("_") if p]
                    allowed = _COUNTER_WORD_PREFIXES if core == "token" else (
                        _COUNTER_WORD_PREFIXES | _PLURAL_TOKEN_COUNTER_PREFIXES
                    )
                    if rest in allowed or any(p in allowed for p in parts):
                        return False
                    break
        # ② 代码标识符：值无数字无特殊符号，且形如标识符/成员访问
        if not any(ch.isdigit() for ch in v) and _IDENTIFIER_LIKE.match(v):
            # 再排除「明显的协议前缀」（process.env.X / os.environ.X）
            if not (v.startswith("process.env") or v.startswith("os.")):
                return False
        return True
    except Exception:
        return True


def _overlaps_exempt_conn(start: int, end: int, spans) -> bool:
    """EMAIL 命中 [start, end) 是否与被豁免的连接串**重叠**。

    为什么判「重叠」而不是「紧接其后」（2026-09-13 修正）：
    连接串的 CONNSTR 命中止于 userinfo 结尾的 `@`（host/port 在 `m.end()` 之后由
    `_connstr_authority` 单独解析），所以真正需要避让的 EMAIL 命中是**起点落在豁免
    串内部**的那些——它们才是「口令尾@host」，脱掉一半会留半截口令明文。
    而「起点正好在豁免串之后」的 EMAIL 命中是**独立的真实邮箱**（例如
    `redis://default:{password}@zhang.san@example.com:6379` 里那个 `@example.com`
    主机名形式的邮箱），把它一起跳掉等于新增一条漏检：实测 guard 开着时该邮箱
    明文上行，关掉才被正常脱敏。

    ⚠️ 判据必须是重叠、不能只看「前一个字符是不是 `@`」：后者既挡不住口令尾
    （口令在 `@` 之前，前一个是 `:`），又会误伤紧跟其后的真实邮箱。
    把本函数整体改成 `return False` 时 660 个用例仍全过 —— 说明它此前**没有任何
    用例保护**，改这里务必同步补用例。

    `spans` 由 finditer 顺序追加，天然按 start 递增且互不重叠，故一旦
    `s_start >= end` 即可提前结束。
    """
    if not spans:
        return False
    for s_start, s_end in spans:
        if s_start >= end:
            break
        if start < s_end and end > s_start:
            return True
    return False


_prefix_rx_cache = None
_prefix_rx_key = None
# 记忆化是"检查-写两格"：`key == old_key` 与两个 global 的写入不是原子的。
# 多线程可达（脱敏池 1~4 + aux 池 2，`_scan_response` 也会调本函数），交叉写会得到
# "新键 + 旧正则" 或反过来的错配 —— 最坏后果是**用上一次的前缀配置扫凭据**
# （API-key 掩码是安全路径，静默错配不可接受）。与我已修的 `_AUDIT_CFG_FP_LOCK` 同类。
_prefix_rx_lock = threading.Lock()


def _ip_public_ok(orig: str) -> bool:
    """公网 IPv4 校验：排除已知公共 DNS、版本号形态、私网、环回、组播及保留段。

    两层版本号启发式（规则默认关，宁漏勿误伤）：
    1. 四段全个位数（1.2.3.4 / 2.0.1.0）：开发文本里压倒性偏向版本号与教学
       示例；真实公网主机的全个位数地址只有知名 anycast DNS，已全部枚举进白名单。
    2. 构建号形态（首段个位 + 第三段为 0 + 末段三位数，如 Java 1.8.0.202 /
       2.4.0.101）：Java/构建号版本的标准形状。第三段必须为 0——不加这条的
       话 5.189.128.100 这类真实公网主机（AWS/Level3 的 3.x/5.x/8.x 段常见）
       会被放行（复审实测）。
    漏检面（fail-open，已知取舍）：全个位数非白名单段（8.8.8.1）、构建号形态
    真实主机（5.189.0.100）不脱；由默认关闭 + 元数据标注兜底。
    """
    if not isinstance(orig, str) or orig in KNOWN_PUBLIC_DNS:
        return False
    try:
        parts = orig.split(".")
        # 四段全个位数：视为版本号/教学示例放行（白名单已在上面先判）
        if all(len(part) == 1 for part in parts):
            return False
        # 构建号形态：首段个位 + 第三段为 0 + 末段三位数（100-255）
        if len(parts[0]) == 1 and parts[2] == "0" and len(parts[-1]) == 3:
            return False
        addr = ipaddress.IPv4Address(orig)
        return addr.is_global and not addr.is_multicast
    except ValueError:
        return False


# USCC（统一社会信用代码）字符集与 MOD31 权重：GB 32100-2015。
# 权重因子 31^i mod 31 不会循环出 0（31 是素数），官方即用 1..31 直接乘。
_USCC_CHARS = "0123456789ABCDEFGHJKLMNPQRTUWXY"
_USCC_WEIGHTS = (1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28)


def _ipv6_private_ok(orig: str) -> bool:
    """IPv6 私网校验：仅 fe80::/10（链路本地）与 fc00::/7（ULA）算命中。

    宽正则抓来的候选绝大多数不是 IPv6（MAC、时间、端口号串），先靠
    ipaddress 解析剔除；解析成功的再看是否私网段。注意不能用
    IPv6Address.is_private——它把 2001:db8::/32（文档段）、::1（环回）等
    全算 private，公网讨论文本里的这些地址会被误脱（实测 2001:db8::1
    被 is_private 放行进打码）。只认 ULA 与链路本地两段，其余一律放行。
    带 zone id（fe80::1%eth0）的解析会失败——剥掉 % 后缀再试一次，
    链路本地地址带 zone 是 Linux 网络配置的常态写法。
    """
    if not isinstance(orig, str) or orig.count(":") < 2:
        return False
    candidate = orig.split("%", 1)[0]
    try:
        addr = ipaddress.IPv6Address(candidate)
    except ValueError:
        return False
    return addr.is_link_local or (addr in ipaddress.IPv6Network("fc00::/7"))


def _classify_ner_ip(frag: str):
    """将 NER 识别出的模糊 IP 标签映射到 Maskit 内置 IP 规则并校验开关与段属性。"""
    s = (frag or "").strip()
    if not s:
        return None
    cand = s.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(cand)
    except ValueError:
        return None
    if addr.version == 6:
        if _rule_enabled("IPV6_PRIVATE") and _ipv6_private_ok(s):
            return "IPV6_PRIVATE"
        return None
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None
    octets = addr.packed
    if (
        (octets[0] == 192 and octets[1] == 168)
        or (octets[0] == 169 and octets[1] == 254)
        or (octets[0] == 100 and 64 <= octets[1] <= 127)
    ):
        return "IP_PRIVATE" if _rule_enabled("IP_PRIVATE") else None
    if octets[0] == 10 or (octets[0] == 172 and 16 <= octets[1] <= 31):
        return "IP_INTERNAL" if _rule_enabled("IP_INTERNAL") else None
    if _rule_enabled("IP_PUBLIC") and _ip_public_ok(s):
        return "IP_PUBLIC"
    return None


def _normalize_ner_entity(frag: str, lbl: str):
    """对齐 NER 实体标签与内置规则开关及格式校验；禁用或非法时返回 None。"""
    label = str(lbl or "TERM").strip() or "TERM"
    if label in ("IP", "IP_PRIVATE", "IP_INTERNAL", "IP_PUBLIC", "IPV6_PRIVATE"):
        return _classify_ner_ip(frag)
    if label == "CARD":
        return label if (_rule_enabled("CARD") and _card_ok(frag)) else None
    if label == "EMAIL":
        return label if (_rule_enabled("EMAIL") and _email_ok(frag)) else None
    if label == "PHONE":
        return label if (_rule_enabled("PHONE") and _phone_ok(frag)) else None
    if label == "IDCARD":
        return label if (_rule_enabled("IDCARD") and _idcard_ok(frag)) else None
    if label == "SECRET":
        return label if (_rule_enabled("SECRET") and _secret_value_ok(frag)) else None
    if label in BUILTIN_RULES and not _rule_enabled(label):
        return None
    return label


def _uscc_ok(orig: str) -> bool:
    """USCC 校验位验证（GB 32100-2015 MOD31）。

    18 位 = 登记管理部门(1) + 机构类别(1) + 登记管理机关(6) + 主体标识(9) +
    校验位(1)。前 17 位加权求和 mod 31，映射到字符集取校验位比对。
    规则默认关；开启后校验位把随机字母数字串的误伤率压到 1/31 以下。
    """
    if not isinstance(orig, str) or len(orig) != 18:
        return False
    try:
        total = sum(_USCC_WEIGHTS[i] * _USCC_CHARS.index(orig[i]) for i in range(17))
        check = (31 - total % 31) % 31
        return _USCC_CHARS[check] == orig[17]
    except ValueError:
        return False


# ── ORG_NAME 规则误报护栏（2026-12-21）─────────────────────────────────────
# 真机事件（agy/Gemini 长对话）：一次请求 ORG_NAME 打了 25 个码，其中 19 个是
# 「XX银行」句子碎片——获取银行 / 如果银行 / 确认银行 / 对比银行 /
# 前置机连不上银行 / 服务端无法与银行 / 所以看门狗当作临时保险……真正像机构名
# 的只有「中国工商银行」「四川省遂宁经济开发区支行」两条（后者还是 NER 的 ORG）。
# 上下文里遍地 `{{ORGNAME_xxxxxx}}` 反而让模型学会这个格式、自己编出
# `{{ORGNAME_ykhxjk}}` / `{{ORGNAME_mhtpjj}}` 来指代“银行”。
#
# 护栏只挡「语法上几乎不可能是机构名」的句子碎片，不做「像名词才放行」的正面
# 判定——漏遮机构名是不可逆的，宁可多留几条真名。三类判据：
#   1. 前缀含句子虚词/否定/能愿词/高频动词（如果/所以/无法/获取/确认/…）；
#   2. 前缀含「的了吗呢吧」等结构/语气助词；
#   3. 前缀以虚词开头（由/在/是/把/被/…）。
# 英文规则另加：第一个词是文档列头/泛词（Name / the / our / …）→ 不是机构名。
# 判据必须与脱敏/复检/响应扫描/出口复检四处**同一套**（见 `_org_name_rule_ok`
# 的调用点）——只改一处就会像 SECRET 当年那样出现「第二套口径」。
_ORG_NAME_CN_SUFFIX_RX = re.compile(
    r"(?:有限责任公司|股份有限公司|有限公司|分公司|子公司|集团|控股|医院|大学|学院|"
    r"研究院|研究所|事务所|工作室|基金会|协会|学会|合作社|银行|证券|保险)$"
)
_ORG_NAME_CN_BAD_WORDS = (
    # 连词/副词/句式词
    "如果", "假如", "若是", "那么", "因为", "所以", "但是", "虽然", "然而", "而且",
    "或者", "以及", "并且", "不过", "只要", "只有", "除非", "无论", "即使", "哪怕",
    "要么", "既然", "其实", "此外", "另外", "同时", "然后", "于是", "因此", "从而",
    "比如", "例如", "包括", "等等", "之类",
    # 否定/能愿/代词
    "无法", "未能", "不能", "不会", "不要", "不是", "没有", "并未", "尚未", "是否",
    "能否", "可否", "可以", "可能", "应该", "必须", "需要", "能够",
    "我们", "你们", "他们", "她们", "咱们", "自己", "这个", "那个", "这些", "那些",
    "这里", "那里", "这样", "那样", "每个", "各个", "某个", "任何", "所有", "有些",
    "一些", "什么", "怎么", "怎样", "为何", "为什么",
    # 高频动词/系统词（真机误报里出现过的）
    "获取", "确认", "对比", "联系", "符合", "送达", "意味", "说明", "当作",
    "请求", "服务端", "客户端", "后台", "日志", "本地", "机器", "前置机", "看门狗",
    "临时", "单个", "多个", "连不上", "排查", "提示", "报错",
)
_ORG_NAME_CN_BAD_CHARS = frozenset("的了呢吗吧啊呀哦嗯嘛哇")
_ORG_NAME_CN_BAD_LEAD = frozenset("由在是把被并而但或及与非别没未不很已就也还又再之其此该各")
_ORG_NAME_EN_SUFFIX_RX = re.compile(
    r"[ \t]+(?:Corporation|Incorporated|Company|Limited|Holdings|Group|Partners|"
    r"Ltd\.?|Inc\.?|LLC|L\.L\.C\.|Corp\.?|Co\.|GmbH|AG|S\.A\.|Pty\.?[ \t]+Ltd\.?)$"
)
_ORG_NAME_EN_DENY_FIRST = frozenset({
    "name", "the", "our", "your", "my", "this", "that", "its", "their", "company",
    "file", "path", "type", "model", "vendor", "product", "manufacturer",
    "version", "date", "author", "owner", "user", "title", "description",
    "driver", "provider", "publisher", "developer", "copyright", "license",
    "notice", "table", "page", "section", "chapter", "note", "notes",
    "example", "examples",
})


def _org_name_rule_ok(orig):
    """ORG_NAME 规则命中的值是否是「像机构名」的片段（2026-12-21 误报护栏）。

    返回 False 的命中不脱敏、也不计告警（脱敏/复检/响应扫描/出口复检四处同口径）。
    只挡明显句子碎片；不做正面白名单，避免漏遮真机构名。
    """
    if not isinstance(orig, str) or not orig:
        return False
    if "\n" in orig or "\r" in orig:
        # 机构名不会跨行（英文规则的 `[ \t]+` 已挡在匹配层，这里再兜一道）
        return False
    if _ORG_NAME_CN_SUFFIX_RX.search(orig):
        prefix = _ORG_NAME_CN_SUFFIX_RX.sub("", orig, count=1)
        if not prefix:
            return False
        if any(ch in _ORG_NAME_CN_BAD_CHARS for ch in prefix):
            return False
        if prefix[0] in _ORG_NAME_CN_BAD_LEAD:
            return False
        for w in _ORG_NAME_CN_BAD_WORDS:
            if w in prefix:
                return False
        return True
    m = _ORG_NAME_EN_SUFFIX_RX.search(orig)
    if m:
        words = orig[:m.start()].split()
        first = words[0].strip("&.-'").lower() if words else ""
        if first in _ORG_NAME_EN_DENY_FIRST:
            return False
    return True


def _prefix_secret_regex():
    global _prefix_rx_cache, _prefix_rx_key
    key = tuple(SECRET_PREFIXES)
    if key == _prefix_rx_key and _prefix_rx_cache is not None:
        return _prefix_rx_cache
    with _prefix_rx_lock:
        # 双检：并发首次调用只编译一次，且键与值成对写
        if key == _prefix_rx_key and _prefix_rx_cache is not None:
            return _prefix_rx_cache
        return _prefix_secret_regex_locked(key)


def _prefix_may_hit(text):
    """文本里是否**可能**含有任一凭据前缀（纯 `str.find` 预筛，比正则快 10 倍）。

    为什么需要它：`_prefix_secret_regex()` 编译出的是一条 `(?<!…)(?:p1|p2|…)`
    形态的正则，引擎要在**每个字符位置**尝试各分支。前缀清单从 9 个扩到 21 个
    之后，1MB 中文文本上的成本从 ~18ms 涨到 **47ms**（而命中数仍是 0）。

    等价性：正则把前缀里的 `-` / `_` 展开成 `[-_]` 字符类（见
    `_prefix_secret_regex_locked`），所以 `sk-` 也匹配 `sk_live_`。预筛必须
    同样覆盖两种形态，否则会**漏掉**这类写法——那是把性能优化做成漏检。
    """
    try:
        if not text:
            return False
        key = tuple(SECRET_PREFIXES)
        cache = _PREFIX_PRE_CHECK.get("set")
        cached_key = _PREFIX_PRE_CHECK.get("key")
        if cache is None or cached_key != key:
            # 重建必须持锁（2026-10-25 复核）：`_mask_text` 跑在 `_MASK_POOL`
            # 多线程 + panel 的 Flask 线程里，两个线程同时重建会互相覆盖
            # `key`/`set`，导致后续调用反复判定「清单变了」→ 反复重建（每请求
            # 白付一次 O(前缀数×变体数) 的构建）。
            with _PREFIX_PRE_CHECK_LOCK:
                cache = _PREFIX_PRE_CHECK.get("set")
                if cache is None or _PREFIX_PRE_CHECK.get("key") != key:
                    variants = set()
                    for p in SECRET_PREFIXES:
                        p = str(p or "")
                        if not p:
                            continue
                        # 每个 -/_ 位置展开成两种形态（最多 2^k 个，k 很小）
                        forms = [""]
                        for ch in p:
                            if ch in ("-", "_"):
                                forms = [f + c for f in forms
                                         for c in (ch, "-" if ch == "_" else "_")]
                            else:
                                forms = [f + ch for f in forms]
                        variants.update(forms)
                    cache = frozenset(variants)
                    # 先写 set 再写 key：读者看到 key 匹配时 set 一定已就绪
                    _PREFIX_PRE_CHECK["set"] = cache
                    _PREFIX_PRE_CHECK["key"] = key
        return any(v in text for v in cache)
    except Exception:
        # 预筛出错一律「可能命中」→ 退回跑正则（宁可慢，不能漏）
        return True


# 预筛缓存（前缀清单变化时失效，与 `_prefix_rx_cache` 同一生命周期）
_PREFIX_PRE_CHECK = {"set": None, "key": None}
_PREFIX_PRE_CHECK_LOCK = threading.Lock()


def _prefix_secret_regex_locked(key):
    """编译前缀正则（调用方持 `_prefix_rx_lock`）。"""
    global _prefix_rx_cache, _prefix_rx_key
    # - / _ 视为等价（审计规则专项 P2）：用户配 sk- 不会漏掉 sk_live_，配 ghp_ 也兼容 ghp-。
    # 把前缀中的 - 和 _ 都展开成 [-_] 字符类。逐字符安全转义，防二次替换嵌套。
    prefixes = ["".join("[-_]" if ch in ("-", "_") else re.escape(ch) for ch in p) for p in SECRET_PREFIXES if p]
    if not prefixes:
        _prefix_rx_cache = None
        _prefix_rx_key = key
        return None
    # 凭据后缀阈值：前缀匹配后跟随至少 8 位无空格密文字符（1+7 位）。
    # 之前硬编码 19 位（1+18）导致自建平台、内部鉴权或测试环境的 8~16 位自定义短 Key 严重漏判。
    # 设为 8 位既能彻底避开 sk-demo/sk-test 等极短日常词误伤，又能全面覆盖自定义短凭据。
    _prefix_rx_cache = re.compile(r"(?<![A-Za-z0-9_-])(?:" + "|".join(prefixes) + r")[A-Za-z0-9][A-Za-z0-9_-]{7,}(?![A-Za-z0-9_-])")
    _prefix_rx_key = key
    return _prefix_rx_cache


# ========== 占位符 ==========
# 格式：{{LABEL_后缀6位}}，纯 ASCII。后缀自 0.1.13 起是纯辅音（见下方 _TOKEN_ALPHABET），
# 存量 hex6 后缀仍继续识别（见 _SUFFIX_PAT）。
# 旧格式 ⟦X·hex⟧ 用生僻 Unicode 且不带语义：主流 tokenizer 会切成多个罕见 token，
# 模型复述时容易变形（少一个括号就还原失败），且模型不知道占位符代表什么，回答质量下降。
# 新格式保留业务标签（PHONE / EMAIL / TERM…），模型能理解"这里原本是个电话号"。
# 标签字符类：ASCII 大写字母数字 + CJK 统一表意文字（\u4e00-\u9fff）。
#
# 【为什么允许中文】自定义敏感词的分类名本来就是中文（人名 / 地域 / 密级…）。
# 旧实现 `_LABEL_SAFE_RX` 把非 ASCII 字符全删并根据空串兑底成 `TERM`，结果模型
# 看到的全是 `{{TERM_xxxxxx}}`：既看不出这是人名还是密级（回答质量下降），
# 用户也无法在两份不同实体的 token 之间建立语义对应（实测反馈）。
# 中文标签不会破坏任何现有机制：
#   · 后缀（真正的唯一标识）仍是 6 位纯辅音，与标签无关；
#   · `_token_suffix` 用 rsplit("_", 1) 切分，而 `_safe_label` 会把下划线剥除；
#   · 还原走后缀索引，标签只参与兼容性校验（两边用同一函数归一化）。
# 存量 token 的 `TERM` 标签继续被认（字符类向后兼容），不需要迁移。
_LABEL_SAFE_RX = re.compile(r"[^A-Z0-9\u4e00-\u9fff]+")

# 凭据标签互通族（大模型在写代码/生成命令时，对 CONNSTR/SECRET/PASSWORD/TOKEN 容易混用）
_CREDENTIAL_SYNONYMS = frozenset({
    "CONNSTR", "SECRET", "PASSWORD", "PASSWD", "PWD", "TOKEN",
    "APIKEY", "ACCESSKEY", "PRIVATEKEY",
})

# IP 标签互通族（大模型常把 IPPRIVATE / IPINTERNAL 缩写为 IP）
_IP_SYNONYMS = frozenset({
    "IPPRIVATE", "IPINTERNAL", "IP",
})


def _labels_compatible(lab_a, lab_b):
    """判定两个归一化标签是否语义兼容（用于后缀反查容错）。"""
    if lab_a == lab_b:
        return True
    if lab_a in _CREDENTIAL_SYNONYMS and lab_b in _CREDENTIAL_SYNONYMS:
        return True
    if lab_a in _IP_SYNONYMS and lab_b in _IP_SYNONYMS:
        return True
    return False


def _safe_label(label):
    """标签归一化：大写化 + 剥除非 [A-Z0-9 中文] 字符，最多 12 字符。

    **中文分类名不再被压成 TERM**（2026-11-04）。旧行为让自定义词库的分类
    （人名 / 地域 / 密级…）在占位符里全部消失：模型看到的是一串无差别的
    `{{TERM_xxxxxx}}`，既读不出语义，也分不清两个 token 属于不同类别。
    作用域仅限「自定义分类名」：内置规则标签本来全是 ASCII，NER 的
    NAME/ORG/ADDR 也不受影响。
    """
    up = _LABEL_SAFE_RX.sub("", str(label or "").upper())
    return up[:12] or "TERM"


def _rand_suffix():
    """占位符后缀：6 位纯辅音（字符集与理由见 _TOKEN_ALPHABET）。

    用 secrets.choice 而不是 random：这个后缀是会话内实体的唯一标识，
    可预测的后缀会让上游能够枚举、关联同一实体。
    """
    return "".join(secrets.choice(_TOKEN_ALPHABET) for _ in range(6))


def _new_token(label):
    """生成不与近期占位符冲突的新占位符。

    冲突判定同时看**完整 token** 与**6 位后缀**：后缀索引按后缀反查，若两个
    存活 token 共用一个后缀，标签被改写时就会把 A 的原文替换到 B 的位置上。
    后缀空间 19^6≈4700 万、表内至多 _RECENT_MAX=2000 条，多一次后缀检查
    换来「索引永远无歧义」，这个代价是值的。
    """
    lab = _safe_label(label)
    tables = _tables()
    for _ in range(20):
        token = "{{%s_%s}}" % (lab, _rand_suffix())
        # 冲突判定按**当前表组**：演示仓是真实复用窗口的快照副本，所以查它同时
        # 覆盖了两边——演示里签出的 token 不会与真实 token 抢同一个后缀。
        suf = _token_suffix(token)
        # @guard G746 避让集 = 当前表组后缀 ∪ 全局 _RECENT_SUFFIX ∪ 活跃文件任务后缀。
        # 文件隔离作用域是空表，必须并查全局与活跃任务后缀才不会撞车；全局签发同样
        # 避让文件任务后缀（双向互避）。普通会话无活跃文件任务时后两项恒空/冗余，行为不变。
        if (token not in tables.rev and suf not in tables.suffix
                and suf not in _RECENT_SUFFIX and suf not in _FILE_SUFFIX_ACTIVE):
            return token
    # 兜底仍用 6 位：长度必须落在 _SUFFIX_PAT 认得的范围内。
    # 原来这里返回 secrets.token_hex(6)（12 个字符），而正则只认 6 个——
    # 一旦触发，该 token 永远匹配不到、还原永久失败，且失败得毫无声响。
    # 实际不可达：19^6≈4700 万，表里至多 _RECENT_MAX=2000 条，
    # 单次撞上约 4.3e-5，连撞 20 次约 1e-88。
    return "{{%s_%s}}" % (lab, _rand_suffix())


# ===================== 共享态互斥锁（2026-09-24）=====================
# 为什么需要：脱敏不再是「只有 mitmproxy 事件循环一个线程」在跑。代理链路的脱敏
# 现在跑在 `_MASK_POOL` 专职线程，panel 的扩展桥接另有 Flask 线程，它们都会走到
# `_recall_token` / `mask`，即都在改本文件级的全局表：`_RECENT_FWD/_REV`、
# `_RECENT_SUFFIX`、`_CUSTOM_WORD_FWD/_REV`、`_CUSTOM_WORDS_SORTED`。
#
# 单条 dict 操作靠 GIL 是原子的，真正危险的是**多步序列**与**遍历**：
#   1) `_recall_token` 的「查后缀占用 → 生成 token → 登记三张表」不是原子的：
#      两个线程可能签出同一后缀，于是同一个 token 指向两个原文，还原时把 A 的
#      原文填到 B 的位置（`_suffix_index_add` 的注释已写明「替换错值比不替换
#      危险得多」）。
#   2) `_prune_recent` / `_sync_custom_word_mappings` 会遍历并成批删改这些表，
#      与并发写入相撞会抛 `RuntimeError: dictionary changed size`（请求直接失败）。
#
# 配置项（词表 / 规则开关 / 上游表等）不走本锁：`_maybe_reload` 一律**整体换对象**
# 发布，读者只会看到上一代或新一代。曾经对 `CUSTOM_WORDS` 用就地 `clear()+update()`，
# 读者可能看到半填充词表并把它当当前词表发布 —— 那一轮少脱敏用户自定义词，明文出网。
#
# 锁序（**必须遵守**）：`panel._EXT_LOCK` → 本文件的 `_SYNC_LOCK` → `_STATE_LOCK`。

# ── B-1a：`sessions[sid]` 的并发契约（0.6.0 定稿）────────────────────────────
# 背景（必须写清楚，否则下一个人会照抄过时注释）：`sessions` 及会话内的字段
# **不是**"已经由 _STATE_LOCK 保护好了"的——`_STATE_LOCK` 原本只护
# `_RECENT_*` / `_CUSTOM_WORD_*` 的签发与清理。0.6.0 之前，代理链路恰好只有
# 一个脱敏线程（`_MASK_POOL(max_workers=1)`），会话态才"事实上"没出问题；
# 放开并发宽度 + 把还原搬进 `_AUX_POOL` 之后，同一个 `sessions[sid]` 会同时被
# N 个 worker、aux 池与事件循环读写。因此逐字段定下契约：
#
#   ① 只读 / 单次赋值（ts、source、model、scan_scope、upstream_name、resp_ts、
#      stream_mode…）：并发只会读到旧值或新值，语义无害，**不加锁**。
#   ② 计数与映射的读改写（restored / degraded / unresolved / restored_tokens /
#      restored_origs / rev / fwd / labels）：**必须持 `_STATE_LOCK`**。
#      少加一处的后果不是崩溃而是"数字对不上"——比崩溃更难查，所以宁可多拿锁。
#   ③ 去重式追加（先判断再 append/add）：判断与写入是两步 → 持 `_STATE_LOCK`。
#   ④ 字典本身的插入/删除（新会话、sweep）：靠 GIL 原子；**遍历一律 `list()` 快照**。
#
# `_STATE_LOCK` 是 RLock：签发路径已经在持它，这里再用不会自锁；
# 也不引入新的锁序边（不新开锁层级）。
# panel 侧先持 `_EXT_LOCK` 再进 transparent；本文件绝不持锁回调 panel 或做任何 I/O，
# 因此不存在反向路径，没有死锁环。临界区必须保持微秒级：**严禁**在持锁期间做 NER
# 推理、读写文件、发网络请求或遍历长会话。
_STATE_LOCK = threading.RLock()

# 自定义词映射重建的串行锁。
# 重建分三段：① 锁内取快照（微秒级）→ ② **锁外**派生（SHA-256 + 避让探测，逐词
# 计算，千词表就是百毫秒级）→ ③ 锁内换表。派生必须与落表同锁串行，否则两次并发
# 重建各基于同一份旧快照、可能派生出同一个后缀（撞车即张冠李戴）；但它不该占着
# `_STATE_LOCK`，那样配置保存时在途脱敏只能干等。
# 锁序上它必须排在 `_STATE_LOCK` **外**（先 `_SYNC_LOCK` 再 `_STATE_LOCK`），
# 所以 `_custom_words_sorted` / `_refresh_custom_words_sorted` 都在释放 `_STATE_LOCK`
# 之后才调重建。
_SYNC_LOCK = threading.Lock()

# 跨请求占位符复用表（仅内存，TTL = session_ttl，带条数上限）。
# 解决两个真实问题：
#   1) 多轮对话里同一实体每轮拿到不同占位符，模型会当成不同的人；
#   2) 上一轮响应里没还原干净的占位符留在客户端历史里，下一轮请求带上来时无从还原，
#      会话被污染且永远不会自愈。复用表让历史占位符仍能查到原文（见 _lookup / _seed_known）。
# 代价：原文在内存中的保留窗口从"单请求"延长到 session_ttl，且同一原文在 TTL 内
# 对上游呈现同一占位符（可被关联）。TTL 到期即失效，不落盘。
_RECENT_FWD = {}   # orig -> [token, label, ts]
_RECENT_REV = {}   # token -> [orig, label, ts]
# 容量（2026-11-02 由 2000 提升）：重度用户实测「一天几千次请求」，每次携带几十个
# 实体——2000 条几小时就洗一遍，早前对话的映射被挤出后：① 模型在思考块里回显旧
# token 时还原不了（页面上就是「偶尔还原不了」的直接形态）；② 同一原文重签新
# token，同一实体在上下文里出现两个身份，模型当成两个人。
# 2026-11-10 由 8000 提升：真机长会话实测「一轮新签 200~290 个 token」（MASK 事件的
# `new_count`），8000 条只够 28~40 轮。更重的是**叶子缓存连带失效**：一条映射没了，
# 引用它的叶子全部整叶重算（同日实测同一会话 0.58 s 与 27.6 s 交替出现）。
# 代价核算：每条约 700B~1KB，峰值 ~25~32MB；全表扫 32768 条约 2.5ms（8000 条实测
# 0.6ms），且已被 1s 节流窗口限频；后缀撞车率 32768/19^6 ≈ 7e-4，有
# `_SUFFIX_AMBIGUOUS` 拒答兜底。安全边界不变：仍受 TTL 与 LRU 双重淘汰。
# 「本次请求正在用的 token」——容量淘汰时的保护名单。
#
# 为什么需要它（2026-11-10 实测，容量压到 120、历史 100 条 + 每轮新增 60 条）：
#   重发第 1 轮 hit 100 / miss 0；插入新增后 fwd=129；重发第 2 轮 **hit 0 / miss 100**
#   （`miss_token_gone=100`），整段历史重扫 + 重跑 NER（真机 19~28 s）。
# 根因：请求里「历史在前、新增在后」，历史叶子的时间戳必然早于同一请求里新增的叶子；
# 按 ts 淘汰时历史永远排最前，续期也救不了（续期只解决 TTL）。
#
# 判据：一个请求里真正被替换/复用的 token 就是它当前在用的映射，容量淘汰不该动它们。
# 生命周期跟着**请求**（`_mask_pipeline_worker` 进出各清一次），不是进程级 ——
# 进程级集合等于永不淘汰，那正是 §G612 禁止的「事实无界」。
# 用 threading.local：脱敏跑在 `_MASK_POOL` 的 worker 线程里，并发请求互不污染。
_RECENT_IN_USE = threading.local()
# 兜底上界：非 worker 链（扩展/面板直调 `mask()`）不会清上下文，防单线程无限累积。
_RECENT_IN_USE_MAX = 20000


def _recent_in_use():
    """本线程本请求正在用的 token 集合（懒建）。"""
    s = getattr(_RECENT_IN_USE, "tokens", None)
    if s is None:
        s = _RECENT_IN_USE.tokens = set()
    return s


def _recent_in_use_add(token):
    """登记一个「本请求用到」的 token（`_hit` 是唯一入口）。"""
    if not token:
        return
    # @guard G745 文件隔离作用域不写全局淘汰保护名单（避免大文件冲刷活跃会话保护项）。
    if _is_isolated():
        return
    try:
        s = _recent_in_use()
        if len(s) >= _RECENT_IN_USE_MAX:
            s.clear()
        s.add(token)
    except Exception:
        pass


def _recent_in_use_clear():
    """请求边界清空（`_mask_pipeline_worker` 的入口与 finally 各一次）。"""
    _RECENT_IN_USE.tokens = set()


# 资源画像（cgroup v1/v2 限额 / 物理内存）只缩**缓存容量**，绝不改扫描范围。
# 它必须在任何「按画像封顶」的常量之前算好：下面的 `_RECENT_MAX` 与后面的 `_SENT_MAX`
# 都读它，若定义在后面则会拿到空画像（容器里按宿主机容量开缓存）。
try:
    _PROFILE_CAPS = (
        _resource_profile.suggest_cache_limits() if _resource_profile is not None else {}
    )
except Exception:
    _PROFILE_CAPS = {}

# @guard G612 容量与 TTL 是两道独立上界，只许按最近使用时间淘汰：`_prune_recent_locked`
# 的超容量判据是 `len(evictable) - _RECENT_MAX > 0`、排序键是 ts；`_recent_ttl()`
# 仍是 `max(RECENT_TTL, SESSION_TTL)`。为「不再失效」删 TTL 或改无穷 = 把原文驻留
# 窗口变成事实无界，那是 SECURITY.md 写明的契约。
# 32768 是**上限**（不得再放宽）；低内存容器按画像收紧：表里每条约 700B~1KB 且存原文，
# 1G 档用默认值时光这两张表就吃掉 25~32MB。缩小只让更早的映射被淘汰（重签新占位符），
# 不改变脱敏/还原的任何一项正确性。
_RECENT_MAX_DEFAULT = 32768
_RECENT_MAX = max(256, min(
    _RECENT_MAX_DEFAULT,
    int(_PROFILE_CAPS.get("recent_max_cap") or _RECENT_MAX_DEFAULT),
))

# ===================== 已知值正向打码（known）=====================
#
# 解决什么（2026-10-25 真机事件库复盘）：某轮工具输出里出现 `password=<值>`，
# 该值被脱敏并进入复用表；模型在回答里复述了它，用户把回答贴回下一轮 ——
# 那一轮**没有任何锚点**，于是同一个已被确认敏感的值明文再次出网。
#
# 与 `_RECENT_FWD` 的区别（两者**不合并**）：
#   · `_RECENT_FWD` 是「原文 → 它上次拿到的占位符」，只按**锚点命中**登记，
#     作用是「同一个值在不同轮次拿到同一个占位符」；
#   · `_KNOWN` 是「这个值已知是敏感值」，作用是「任何位置出现都遮」，
#     包括规则根本匹配不到的裸引用。
# 前者是复用，后者是**扫描面**。
#
# 参照 magpie `internal/redact/known.go`：前 8 字节 map + 4-gram 位图粗过滤。
# 为什么需要位图：`_KNOWN` 可能有上千条，逐个 `in text` 是 O(needle × 文本)；
# 位图先按 4-gram 过滤，绝大多数 needle 在第一层就被排除。
#
# `_KNOWN_MIN`：短值不参与。`abc` 这种值出现在普通文本里的概率极高，
# 遮它等于把全文打烂。8 与 magpie 同口径（也是 SECRET 规则要求的最短值长度）。
_KNOWN_MIN = 8
# 上界：无界增长 = 内存泄漏 + 扫描变慢。与 `_RECENT_MAX` 同量级。
_KNOWN_MAX = 2000
# orig -> (orig, token, label)；键用完整 orig。历史曾用前 8 字符作键，两个共享
# 前 8 字符的不同值会互相覆盖（只剩后写的一条），造成已知值静默漏遮。
_KNOWN_BY_HEAD = {}
# 4-gram 位图（1<<14 位 = 2KB）：粗过滤，命中才做完整比对
_KNOWN_BITS = bytearray(1 << 11)
# 代数：任何增删都 +1。**它不进 `_sent_key`**（sent 的有效性判据是覆盖项指纹，
# 见 `_sent_key` 的注释）；这里只用于观测、native 索引缓存与测试。
_KNOWN_GEN = 0
# 单调递增的登记序号（永不回退，清空表也不重置），供 _KNOWN_NEW 水位精确比较。
_KNOWN_SEQ = 0
_KNOWN_LOCK = threading.Lock()
# 记录本线程最近一次自然执行 _known_lookup_spans 时的序号快照；
# 若函数被外部 mock 替换或未执行，保持 0（保守水位，绝不漏检新值）。
_KNOWN_LOOKUP_TLS = threading.local()

# 最近新增的已知值（orig -> ts），给 `_sent_recheck` 做**定向**复核用。
#
# 为什么不把 `_KNOWN_GEN` 并进 `_sent_key`（= 一学到新值就让全部冻结记录失效）：
# 实测 2000 条 known × 500 叶子要重扫 **1.6s**，而那正是 0.16 刚修掉的体感问题。
# 这里只保留最近 `_KNOWN_NEW_MAX` 个，成本上限 ≈ N × 叶子数（32 × 500 叶子实测 2ms），
# 且只重扫「真含这个新值」的叶子。
_KNOWN_NEW = {}
_KNOWN_NEW_MAX = 32

# ===================== 已发送字节固化（sent）=====================
#
# 为什么 known 必须与 sent 成对：agent 每轮重发整段历史。某一轮新发现的值
# 会让**历史叶子**也被重新打码 → 前缀字节变化 → 上游 prompt cache 全量重写
# （magpie 真实事故：cache_read 0，cache_write 412K→426K）。
#
# 做法：一段文本首次发出时，把它**当时**命中的 known 区间记下来（按文本哈希）；
# 之后同一段文本直接用记下的区间，不再按当前 known 重算。新文本才用新 known。
#
# 代价与兜底（2026-11-05）：冻结记录也会把「当时没认出来」这个结论一起冻住，
# 于是某个值在别处被确认敏感后，旧文本仍可能在明文重发。为此加了 `_sent_recheck`：
# 只对「最近新增的已知值」做定向复核（不用 `_KNOWN_GEN` 做全局失效 ——
# 实测那会让 2000 条 known × 500 叶子重扫 1.6s）。边界仍不消：学到它的那一次
# 请求里，发现点**之前**已处理完的叶子仍是旧形态，下一轮才补。详见 SECURITY.md
# 「已发送字节固化与结果缓存」一节 —— 改了这里必须同步改那里。
#
# 记录的是**区间**（start, end, token），不是原文 —— 原文仍在 `_RECENT_REV`，
# 这里不新增一份原文持有。
#
# 双代淘汰（与 `_leaf_cache` / magpie `sentKnown` 同构）：cur 满了就整体换成 old，
# 让「最近用过的」自然留下来。
_PREFILTER_MEMO_MAX_CHARS = max(0, int(_PROFILE_CAPS.get("native_memo_max_chars") or (1 << 20)))
_SENT_MAX_DEFAULT = 1 << 13  # 8192 条（长会话每轮重发同一批历史，够用）
_SENT_MAX = max(256, int(_PROFILE_CAPS.get("sent_max_cap") or _SENT_MAX_DEFAULT))
_SENT_CUR = {}
_SENT_OLD = {}
_SENT_WM = {}               # key -> 已定向复核通过的 _KNOWN_SEQ 水位（与 _SENT_CUR 同生命周期）
_SENT_LOCK = threading.Lock()
# 单次复核每条冻结记录最多做的「未覆盖位置」精确判定次数；超预算即重算一次并推进水位，
# 防止病态文本（某已知值出现数万次）把复核本身变成新的热点。
_SENT_RECHECK_POS_BUDGET = max(256, int(_PROFILE_CAPS.get("recheck_pos_budget") or 8192))
# 定向复核触发重算的次数（外发到 `engine-runtime.json` 的 leaf_cache 段）。
# 它常年 0 或个位数是正常的：只有「学到新值 + 该值真在旧文本里」才会非零。
_SENT_STATS = {"recheck": 0}


def _known_reset_for_tests():
    """清空 known / sent（**只给测试用**）。

    这两个索引是进程级、不带会话维度（语义就是「本机已知的敏感值」），
    所以用例之间必须显式重置，否则前一个用例登记的值会污染后一个。
    """
    global _KNOWN_GEN
    _KNOWN_LOOKUP_TLS.last_seq = 0
    with _KNOWN_LOCK:
        _KNOWN_BY_HEAD.clear()
        for i in range(len(_KNOWN_BITS)):
            _KNOWN_BITS[i] = 0
        _KNOWN_GEN += 1
    _known_transient_reset()
    with _SENT_LOCK:
        _SENT_CUR.clear()
        _SENT_OLD.clear()
        _SENT_WM.clear()


def _known_gram(s: str, i: int) -> int:
    """s[i:i+4] 的 14 位哈希（粗过滤用，允许碰撞——碰撞只是多一次完整比对）。"""
    g = ord(s[i]) | (ord(s[i + 1]) << 7) | (ord(s[i + 2]) << 14) | (ord(s[i + 3]) << 21)
    return (g * 2654435761) & 0xFFFFFFFF


def _known_add(orig: str, token: str, label: str) -> bool:
    """登记一个已知值；返回 True 表示是**新增**（会推进代数）。

    不登记的情况（每一条都有具体理由，别顺手放宽）：

      · **太短**（< `_KNOWN_MIN`）：`abc` 这种值在普通文本里出现概率极高，
        遮它等于把全文打烂；
      · **凭据类标签**：原文只应在有锚点的位置出现；而且把凭据值当 needle
        扫全文会让 egress 复检的 needle 集里出现原文；
      · **内置规则命中的值**（`label in BUILTIN_RULES`）：规则本身有自己的
        校验与边界（Luhn / ISO7064 / 区间不遮 / 白名单 DNS…），known 的
        「任何位置都遮」会把那些边界全部绕过——实测 `47.98.12.34-47.98.12.35`
        这类 IP 区间、`test_regressions` 的误报侧用例会当场红。
        known 要解决的是**规则压根发现不了的裸引用**（人名、项目代号、
        自定义词），不是「替规则扩大覆盖面」；
      · **本身就是占位符**：防套娃。
    """
    # @guard G745 文件隔离作用域不写全局 known（避免整份合同的值灌进 known 挤掉活跃会话）。
    if _is_isolated():
        return False
    global _KNOWN_GEN, _KNOWN_SEQ
    try:
        if not orig or len(orig) < _KNOWN_MIN:
            return False
        if is_credential(label):
            return False
        if label in BUILTIN_RULES:
            # 内置规则命中的值不参与正向打码：规则的校验与边界是它自己的语义，
            # known 的「无条件遮」会绕过 Luhn/ISO7064/区间/白名单等判据。
            return False
        if _PLACEHOLDER_RX.match(orig):
            return False
        with _KNOWN_LOCK:
            cur = _KNOWN_BY_HEAD.get(orig)
            if cur is not None:
                return False
            if len(_KNOWN_BY_HEAD) >= _KNOWN_MAX:
                # 满了：清掉最旧的一半（dict 保插入序）
                for k in list(_KNOWN_BY_HEAD)[: max(1, _KNOWN_MAX // 2)]:
                    _KNOWN_BY_HEAD.pop(k, None)
            _KNOWN_BY_HEAD[orig] = (orig, token, label)
            g = _known_gram(orig, 0)
            idx = (g >> 3) & ((1 << 14) - 1)
            _KNOWN_BITS[idx >> 3] |= 1 << (idx & 7)
            _KNOWN_GEN += 1
            _KNOWN_SEQ += 1
            # 定向复核的候选：此后若某段**已冻结**的文本里含这个值却没遮它，
            # 就丢掉冻结重算一次（见 `_sent_recheck`）。有界：只留最近 N 个，
            # 值存单调序号而非时间戳，便于按水位只复核未核验过的新增项。
            _KNOWN_NEW.pop(orig, None)
            _KNOWN_NEW[orig] = _KNOWN_SEQ
            while len(_KNOWN_NEW) > _KNOWN_NEW_MAX:
                _KNOWN_NEW.pop(next(iter(_KNOWN_NEW)))
        return True
    except Exception:
        return False


# ===================== 输入归一化视图（归一化扫描）=====================
#
# 解决什么（2026-10-25 隔离实例实测）：同一批敏感值换「视觉等价」写法就全漏：
#   138\u200b0013\u200b8000       零宽插入
#   １３８００１３８０００         全角数字
#   alice＠example.com            全角 @
# 而 NFKC 之后全部命中 —— 缺的不是规则，是**输入归一化**。
# 用户从微信/Word/PDF 复制粘贴时，全角标点与零宽字符是常态。
#
# 关键取舍：**归一化只用于「发现」，绝不用于「改写」**。
#   · 视图只跑规则；
#   · 命中区间经映射反投回**原文**坐标；
#   · 替换发生在原文上。
# 所以发往上游的字节除占位符那几段外，逐字节等于用户输入（含全角与零宽）。
#
# 为什么不直接 `text = nfkc(text)` 再扫：
#   1) 那会擅自改动用户数据（全角→半角），上游看到用户从没输入过的文本；
#   2) 还原时无法逐字节还原（`test_normalization_bypass` 的 roundtrip 用例锁这条）。
_ZERO_WIDTH_CHARS = "\u200b\u200c\u200d\u2060\ufeff"
_ZERO_WIDTH_SET = frozenset(_ZERO_WIDTH_CHARS)
# 「可能变形」字符的**预检**正则：只有命中它才需要建归一化视图。
#
# 为什么必须有这道预检（2026-10-25 实测）：逐字符 NFKC + 建映射表在 1MB 中文
# 文本上要 **232 ms**，而脱敏本身只要 166 ms/MB —— 归一化成了最大的性能悬崖。
# 而绝大多数真实文本（中文正文、ASCII 代码）**一个变形字符都没有**。
#
# 收录范围（只收「会影响规则命中」的字符）：
#   · 零宽字符（会把数字/符号隔断）
#   · 全角 ASCII 区 U+FF01-FF5E（全角数字/字母/符号，`１３８`、`＠`）
#   · 半角/全角片假名区 U+FF61-FF9F（罕见，但 NFKC 会变）
#   · 圈号/带圈字符 U+2460-24FF（`①②③` 会被 NFKC 变成数字）
#   · 康熙部首 / 兼容汉字 U+2F00-2FDF / U+F900-FAFF
#
# **刻意不收**中文标点（`，。！？：` 在 U+3000-303F）：它们 NFKC 后变半角，
# 但那对规则命中毫无影响（规则匹配的是数字/字母/符号），而收了它们会让
# **每一段中文**都建视图 —— 正是那个 232ms 的来源。保持原文形态也更安全
# （归一化不该改写用户的中文标点）。
# 收录范围（**只收「会让规则从命中变漏检」的字符**）：
#   · 零宽字符：会把数字/符号隔断（`138\u200b0013`）
#   · 全角**数字/字母**：`０-９` `Ａ-Ｚ` `ａ-ｚ`（`１３８`、`ｓｋ－`）
#   · 全角**符号里与规则相关的**：`＠`（邮箱）、`：` `＝`（SECRET 分隔符）、
#     `．` `－` `＿` `／` `＋`（连接串/域名形态）
#   · 圈号 U+2460-24FF（`①②③` 会被 NFKC 变成数字）
#
# **刻意不收**其它全角标点（`，` `！` `？` `（` `）` …）：它们 NFKC 后也变半角，
# 但对规则命中毫无影响，而收了它们会让**每一段中文**都建视图 ——
# 实测那正是 1MB 中文文本 243ms 的来源（脱敏本身才 166ms/MB）。
_DEFORMABLE_RX = re.compile(
    "["
    "\u200b\u200c\u200d\u2060\ufeff"   # 零宽
    "\uff10-\uff19"                       # ０-９
    "\uff21-\uff3a"                       # Ａ-Ｚ
    "\uff41-\uff5a"                       # ａ-ｚ
    "\uff20\uff1a\uff1d\uff0e\uff0d\uff3f\uff0f\uff0b"  # ＠：＝．－＿／＋
    "\u2460-\u24ff"                       # 圈号 ①②③
    # ── 2026-10-25 复核补齐：扫遍 BMP 找出「NFKC 会变成 ASCII 数字/字母/符号、
    # 但上面的预检没覆盖」的字符（共 443 个），按 Unicode 块收进来。
    # 为什么必须补：预检是「要不要建归一化视图」的唯一判据 —— 漏一个字符就是
    # 一条「视觉等价写法绕过」（`²` → `2`、`½` → `1⁄2`、`ſ` → `s`）。
    # 刻意**不收** U+3200-33FF（中文兼容方块 `㍱` 等，163 个）：它们 NFKC 后
    # 变成汉字词组而非数字/符号，对规则命中无影响，收了只会让中文文本多建视图。
    "\u00aa\u00b2\u00b3\u00b9\u00ba\u00bc-\u00be"        # ª ² ³ ¹ º ¼½¾
    "\u0100-\u017f"                        # 拉丁扩展 A（合字 Ĳ ĳ ŉ ſ 等）
    "\u0180-\u024f"                        # 拉丁扩展 B
    "\u02b0-\u02ff"                        # 修饰字母（ʰ ʲ ʳ ʷ ʸ ˡ ˢ ˣ）
    "\u1e00-\u1eff"                        # 拉丁扩展附加（ẚ 等）
    "\u1d00-\u1dff"                        # 音标扩展（小型大写字母）
    "\u2000-\u200a\u2010-\u2027"         # 各种空格与连字符/破折号
    "\u2030-\u205e"                        # 千分号、角分号等
    "\u2070-\u209f"                        # 上标/下标数字
    "\u20a0-\u20cf"                        # 货币符号（全角￥等）
    "\u2100-\u21ff"                        # 字母式符号（№ ™ Ⅻ 等）
    "\u2a00-\u2aff"                        # 补充数学运算符
    "\u2c00-\u2c5f"                        # 格拉哥里字母
    "\u2c7c"                                # ⱼ（下标 j，NFKC → j）
    "\ua700-\ua7ff"                        # 拉丁扩展 D
    "\u2c7d"                                # ⱽ（下标 V，NFKC → V）
    "\ufb00-\ufb06\ufb29"                 # 拉丁连字 ﬀ ﬁ ﬂ + ﬩(→+)
    # 竖排/兼容形式里**只有影响规则命中的那几个**：`︓﹕`(→:) `﹒`(→.) `﹢`(→+)
    # `﹣`(→-) `﹦`(→=) `﹫`(→@) `︳﹍﹏`(→_)。**刻意不收** `！？（），。；`
    # 这类中文标点：它们 NFKC 也变半角，但对规则命中无影响，而收了会让
    # **每一段中文**都建归一化视图（实测那正是 243ms/MB 的来源）。
    "\ufe13\ufe19\ufe30\ufe33\ufe34\ufe4d-\ufe4f\ufe52\ufe55\ufe62\ufe63\ufe66\ufe6b"
    "\ufe00-\ufe0f"                        # 变体选择符
    "\ufeff"                                # BOM / 零宽不换行空格
    # ── BMP 外的数学字母数字（𝐀-𝟿 / 𝔸-𝕫 等）：社交媒体与笔记软件里常见，
    # 用户粘进对话就是一次「视觉等价绕过」。整段 U+1D400-1D7FF 一起收，
    # 不为它们逐个建范围表（这一段 NFKC 后全是 ASCII 字母/数字）。
    "\U0001d400-\U0001d7ff"
    "\U000107a5"                            # 𐞥（NFKC → q，孤立一例）
    "\U0001f100-\U0001f1ff"                # 带圈/括注字母数字（🅐 ⓿ 等）
    "\U0001fb00-\U0001fbff"                # 遗留计算符号（🬀 段）
    # Unicode 16 新增描边 ASCII 字母数字（NFKC → A-Z/0-9）；写显式范围，兼容
    # Unicode 数据库尚未升级到 16 的 Python 3.13，避免 3.14 上出现预检漏扫。
    "\U0001ccd6-\U0001ccf9"
    "]"
)
# 归一化开关：默认开。`0` = 回到「只在原文上扫」（历史行为）。
_NORMALIZE_SCAN_ON = is_true(os.environ.get("MASKIT_NORMALIZE_SCAN", "1"))


def _normalize_view(text):
    """返回 (归一化视图, 坐标映射表)。

    映射表：`mapping[i] = (start, end)` 表示视图第 i 个字符对应原文的
    `text[start:end]`。零宽字符在视图里不存在，所以它不占视图位置——
    这正是我们要的（它只影响两侧字符能否被规则看见，本身不该被替换）。

    **纯 ASCII 走快路径**：直接返回原对象与恒等映射，不做任何拷贝。
    长会话里绝大多数叶子是 ASCII 或纯中文，这个快路径决定了归一化的成本。
    """
    if not _NORMALIZE_SCAN_ON or not text:
        return text, None
    # 快路径 1：全 ASCII 且无零宽 → 视图就是原文
    if text.isascii() and not any(c in _ZERO_WIDTH_SET for c in text):
        return text, None
    # 快路径 2（**性能关键**）：没有「可能变形」的字符 → 视图就是原文。
    # 中文正文与 ASCII 代码走这条，成本是一次 C 实现的正则搜索（1MB ≈ 3ms）。
    # 没有这道预检时，每一段中文都要逐字符 NFKC + 建映射表（实测 232ms/MB）。
    if not _DEFORMABLE_RX.search(text):
        return text, None
    try:
        import unicodedata

        view_chars = []
        mapping = []
        for i, ch in enumerate(text):
            if ch in _ZERO_WIDTH_SET:
                continue          # 零宽不进视图，也不占映射位
            norm = unicodedata.normalize("NFKC", ch)
            for nch in norm:
                view_chars.append(nch)
                # 一个原文字符可能展开成多个视图字符（NFKC 的合字/兼容展开）：
                # 每个展开字符都映射回同一个原文区间。这是保守做法——命中其中
                # 任一个都替换整个原文区间，宁可多遮一个字符，也不漏遮。
                mapping.append((i, i + 1))
        view = "".join(view_chars)
        if view == text and len(mapping) == len(text):
            return text, None     # 归一化没改变任何东西：省下映射表
        return view, mapping
    except Exception:
        # 归一化出错 → 退回原文（不做归一化扫描）。这是**降级不是漏检**：
        # 原文扫描照常进行，只是没有归一化增强。
        return text, None


def _normalize_map_range(mapping, start, end):
    """把视图坐标区间 `[start, end)` 反投回原文坐标区间；无法映射时返回 None。

    映射可能「一对多」（NFKC 展开），所以取**所有**被覆盖原文区间的最小并集：
    起点取最左，终点取最右。保守方向：宁可多遮，不漏遮。
    """
    if not mapping:
        return (start, end)
    try:
        if start < 0 or end <= start or end > len(mapping):
            return None
        s0 = min(mapping[i][0] for i in range(start, end))
        e0 = max(mapping[i][1] for i in range(start, end))
        return (s0, e0)
    except Exception:
        return None


def _known_coverage():
    """当前「脱敏覆盖项」的指纹（sent 记录的有效性判据）。

    含什么：规则开关表、NER 开关、自定义词表内容、值级白名单。
    不含什么：任何时间/会话/请求维度——sent 的语义是「这段文本在**这套覆盖项**
    下首次被打码时的形态」，跟谁发的、什么时候发的无关。

    为什么必须含它：关掉某条规则后，同一文本要按新覆盖项重算（否则用户关了
    规则却发现历史文本仍被遮，无法自救）。
    """
    try:
        return (
            tuple(sorted(BUILTIN_RULES.items())),
            bool(NER_ENABLED),
            tuple(sorted(CUSTOM_WORDS.keys())),
            tuple(sorted(ALLOW_VALUES)),
        )
    except Exception:
        # 拿不到就返回一个**唯一**值：宁可让 sent 失效（多算一次），
        # 也不能让不同覆盖项共用同一条 sent 记录（那会把旧形态永远钉住）。
        return (id(BUILTIN_RULES), bool(NER_ENABLED), time.time())


_KNOWN_NATIVE_PLAN_LOCK = threading.Lock()
_KNOWN_NATIVE_PLAN_CACHE = {"key": None, "handle": None}


def _native_known_spans(text, entries, seq_now):
    if _native_core is None or _native_core.is_env_disabled():
        return None
    cache_key = (_KNOWN_GEN, seq_now, len(entries))
    h = None
    with _KNOWN_NATIVE_PLAN_LOCK:
        if _KNOWN_NATIVE_PLAN_CACHE["key"] == cache_key and _KNOWN_NATIVE_PLAN_CACHE["handle"] is not None:
            h = _KNOWN_NATIVE_PLAN_CACHE["handle"]
        else:
            try:
                origs = [e[0] for e in entries]
                labels = [e[2] for e in entries]
                nh = _native_core.known_new(origs, labels, entries)
                if nh is not None:
                    _KNOWN_NATIVE_PLAN_CACHE["key"] = cache_key
                    _KNOWN_NATIVE_PLAN_CACHE["handle"] = nh
                    h = nh
            except Exception:
                h = None
    if h is None:
        return None
    disabled = [lbl for lbl, on in BUILTIN_RULES.items() if not on]
    return h.scan(text, disabled)


def _known_lookup_spans(text: str):
    """在 text 里找**已知值**，返回 [(start, end, token, label)]（已排序、互不重叠）。

    两层过滤：
      1. 4-gram 位图：每个 needle 的首 4 字符先查位图，不命中直接跳过；
      2. 完整比对：位图命中才 `text.find`。
    位图允许碰撞（只是多一次 find），所以正确性不依赖位图。

    **覆盖项过滤（2026-10-25）**：`_KNOWN` 是进程级的，但「该不该遮」取决于
    当前规则开关。用户关掉 `PHONE` 后，之前登记的手机号**必须**不再被 known
    遮住——否则用户关规则、值仍被遮，会以为开关坏了（`tests/test_leaf_cache.py::
    test_rule_toggle_invalidates_cached_result` 锁这条）。

    判据：`label` 是内置规则名时，看 `BUILTIN_RULES[label]`；自定义词标签
    （`TERM` / `NAME` 等不在规则表里的）一律放行——它们的开关由词表本身管。
    """
    _KNOWN_LOOKUP_TLS.last_seq = 0
    if not text:
        return []
    # @guard G745 文件隔离作用域不读全局 known 做正向打码（任务内一致性由规则+NER 覆盖，
    # 且 apply 自包含不依赖全局状态）。返回空区间，_mask_text 的 known 块自然空转。
    if _is_isolated():
        return []
    try:
        with _KNOWN_LOCK:
            if not _KNOWN_BY_HEAD:
                return []
            seq_now = _KNOWN_SEQ
            entries = list(_KNOWN_BY_HEAD.values())
            bits = bytes(_KNOWN_BITS)
        try:
            _n_out = _native_known_spans(text, entries, seq_now)
            if _n_out is not None:
                _KNOWN_LOOKUP_TLS.last_seq = seq_now
                return _n_out
        except Exception:
            pass
        # 位图快速排除：只对**长度 >= 4** 的 needle 有意义
        def _gram_in_bits(s):
            if len(s) < 4:
                return True
            g = _known_gram(s, 0)
            idx = (g >> 3) & ((1 << 14) - 1)
            return bool(bits[idx >> 3] >> (idx & 7) & 1)

        # 覆盖项：label 是内置规则名时，规则关掉就整条失效
        def _still_covered(lbl):
            if lbl in BUILTIN_RULES:
                return bool(BUILTIN_RULES.get(lbl))
            return True

        spans = []
        for orig, token, label in entries:
            if not _still_covered(label):
                continue
            if not _gram_in_bits(orig):
                continue
            start = 0
            while True:
                i = text.find(orig, start)
                if i < 0:
                    break
                start = i + len(orig)
                # 边界检查（对齐 magpie `knownBound`）：值嵌在更长的**标识符**里
                # 时不该替换。实测反例：已知值 `aabb1c2d` 会让 `xaabb1c2dx`
                # 变成 `x{{TERM_…}}x` —— 那是一个完全不同的标识符（变量名、
                # 哈希前缀），改坏它等于让模型拿到用户从没写过的字符串。
                #
                # 判据：两侧若都是字母数字/下划线，说明它是更长 token 的一段。
                # 中文不需要这条（汉字之间没有「标识符」概念，且中文姓名本来就
                # 可能紧邻其它汉字）。
                if i > 0 and text[i - 1].isascii() and (text[i - 1].isalnum() or text[i - 1] == "_"):
                    continue
                j = i + len(orig)
                if j < len(text) and text[j].isascii() and (text[j].isalnum() or text[j] == "_"):
                    continue
                spans.append((i, j, token, label))
        if not spans:
            _KNOWN_LOOKUP_TLS.last_seq = seq_now
            return []
        # 长值优先、同起点先到先得：与 `_mask_by_spans` 的「重叠整段丢弃」契约配合
        spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
        out = []
        cursor = 0
        for s, e, tok, lbl in spans:
            if s < cursor:
                continue          # 与已接受区间重叠：整段跳过（不截断，防还原重复吐字）
            out.append((s, e, tok, lbl))
            cursor = e
        _KNOWN_LOOKUP_TLS.last_seq = seq_now
        return out
    except Exception:
        return []


def _sent_key(text: str, coverage: tuple):
    """一段文本的 sent 键：文本 + **覆盖项**一起哈希。

    必须含覆盖项：关掉某条规则后，同一文本要按新覆盖项重算（`test_known_forward`
    的 `CoverageChangeRecomputesTests` 锁这条）。
    """
    h = hashlib.sha256()
    h.update(repr(coverage).encode("utf-8", "replace"))
    h.update(b"\x00")
    h.update(text.encode("utf-8", "surrogatepass"))
    return h.digest()


def _sent_lookup(key):
    """取已固化的 known 区间；未命中返回 None。

    双代语义：`_SENT_CUR` 是当代，`_SENT_OLD` 是上一代（换代时整体搬过去）。
    **命中 old 就搬到 cur**，让仍在使用的条目活过下一轮换代。

    ⚠️ 搬动必须**同时受 `_SENT_MAX` 约束**（2026-10-25 复核发现）：原实现只
    `_SENT_CUR[key] = v`，没有上限检查——一旦 cur 已满（比如刚换代、或大量
    old 命中），cur 会**无限增长**（`_sent_store` 只在插入时检查，而这里不经过
    它）。那是无界内存增长，在长会话里会持续累积。
    """
    # @guard G745 文件隔离作用域不查/不搬全局 sent 缓存（_SENT_MAX 不该被大文件冲刷）。
    if _is_isolated():
        return None
    with _SENT_LOCK:
        v = _SENT_CUR.get(key)
        if v is not None:
            return v
        v = _SENT_OLD.get(key)
        if v is not None:
            # 仍在使用：搬到 cur（受上限约束，满了就换代而不是无界增长）
            if len(_SENT_CUR) >= _SENT_MAX:
                _SENT_OLD.clear()
                _SENT_OLD.update(_SENT_CUR)
                _SENT_CUR.clear()
                _SENT_WM.clear()
            _SENT_CUR[key] = v
            return v
    return None


def _sent_store(key, spans):
    # @guard G745 文件隔离作用域不写全局 sent 缓存。
    if _is_isolated():
        return
    seq_wm = int(getattr(_KNOWN_LOOKUP_TLS, "last_seq", 0) or 0)
    with _SENT_LOCK:
        if len(_SENT_CUR) >= _SENT_MAX:
            _SENT_OLD.clear()
            _SENT_OLD.update(_SENT_CUR)
            _SENT_CUR.clear()
            _SENT_WM.clear()
        _SENT_CUR[key] = spans
        if seq_wm > 0:
            _SENT_WM[key] = seq_wm
        else:
            _SENT_WM.pop(key, None)


def _known_boundary_ok(text, pos, end):
    """与 `_known_lookup_spans` 完全一致的 ASCII 标识符边界判据。"""
    n = len(text)
    if pos > 0:
        prev = text[pos - 1]
        if prev.isascii() and (prev.isalnum() or prev == "_"):
            return False
    if end < n:
        nxt = text[end]
        if nxt.isascii() and (nxt.isalnum() or nxt == "_"):
            return False
    return True


def _known_label_covered(lbl):
    if lbl in BUILTIN_RULES:
        return bool(BUILTIN_RULES.get(lbl))
    return True


_PENDING_NATIVE_LOCK = threading.Lock()
_PENDING_NATIVE_CACHE = {"key": None, "handle": None}


def _native_pending_uncovered(text, wm, covering, pending):
    if _native_core is None or _native_core.is_env_disabled():
        return None
    try:
        if len(text) >= (1 << 31):
            return None
        # 编码一次复用（此前先 encode 校验又在 has_uncovered 里 encode 第二次）；
        # lone surrogate 抛异常走纯 Python，不传给 Rust。
        raw_utf8 = text.encode("utf-8", "strict")
        cov_arr = array.array("I")
        for _cs, _ce in covering:
            cov_arr.append(int(_cs))
            cov_arr.append(int(_ce))
        pkey = tuple((int(s), o) for s, o in pending)
        h = None
        with _PENDING_NATIVE_LOCK:
            if _PENDING_NATIVE_CACHE["key"] == pkey and _PENDING_NATIVE_CACHE["handle"] is not None:
                h = _PENDING_NATIVE_CACHE["handle"]
            else:
                nh = _native_core.pending_new(pending)
                if nh is not None:
                    _PENDING_NATIVE_CACHE["key"] = pkey
                    _PENDING_NATIVE_CACHE["handle"] = nh
                    h = nh
        if h is None:
            return None
        return h.has_uncovered(raw_utf8, wm, cov_arr, _SENT_RECHECK_POS_BUDGET)
    except Exception:
        return None


def _sent_recheck(text, spans, key=None):
    """冻结记录里有没有漏掉「其后才学会的」已知值？返回 spans 或 None（要重算）。

    修复三处叠加的病态放大（原实现曾在 63 万字单值重复 6000 次时单轮 846ms）：
      1. 原实现每条冻结记录每次都从头扫全部 `_KNOWN_NEW`，重算过的条目若后续
         又被别的规则/值刷新，水位不回退则不再白扫；这里用单调 `_KNOWN_SEQ`
         记录每条 sent 记录已核验到的序号，通过后推进水位；
      2. 原实现不看 `_known` 自身的标识符边界：新值若只嵌在 `x<val>y` 这类
         更长标识符里（`_known_lookup_spans` 故意不遮），每轮都误判「漏了」
         并触发全量 `_known_lookup_spans`；这里复用完全相同的边界判据；
      3. 原实现对每个出现位置线性扫全部 covering 区间且无预算上限；这里先
         按起点排序后用 `bisect` 定位 O(log S) 判覆盖，并设单次位置预算闸。
    """
    try:
        if _is_isolated() or not text:
            return spans
        wm = 0
        if key is not None:
            with _SENT_LOCK:
                wm = int(_SENT_WM.get(key, 0) or 0)
        with _KNOWN_LOCK:
            cur_seq = _KNOWN_SEQ
            pending = []
            for orig, seq in _KNOWN_NEW.items():
                if seq > wm:
                    ent = _KNOWN_BY_HEAD.get(orig)
                    if ent is not None and _known_label_covered(ent[2]):
                        pending.append((int(seq), orig))
            pending.sort(key=lambda t: t[0])
        if not pending:
            if key is not None:
                with _SENT_LOCK:
                    if cur_seq > int(_SENT_WM.get(key, 0) or 0):
                        _SENT_WM[key] = cur_seq
            return spans
        # 严格重叠（s0 < last_e）的区间才合并：相接区间不能合并（否则跨接点子区间会被误判已覆盖），
        # 合并后区间两两不相交也不相接，bisect 定位唯一候选区间即与暴力遍历完全等价。
        covering = []
        for s0, e0 in sorted((int(sp[0]), int(sp[1])) for sp in spans):
            if e0 <= s0:
                continue
            if covering and s0 < covering[-1][1]:
                if e0 > covering[-1][1]:
                    covering[-1] = (covering[-1][0], e0)
            else:
                covering.append((s0, e0))
        _nu = _native_pending_uncovered(text, wm, covering, pending)
        if _nu is True:
            _SENT_STATS["recheck"] += 1
            return None
        if _nu is False:
            if key is not None:
                with _SENT_LOCK:
                    if cur_seq > int(_SENT_WM.get(key, 0) or 0):
                        _SENT_WM[key] = cur_seq
            return spans
        starts = [s for s, _e in covering]
        budget = _SENT_RECHECK_POS_BUDGET
        for _seq, v in pending:
            if not v:
                continue
            vl = len(v)
            pos = text.find(v)
            while pos >= 0:
                end = pos + vl
                if _known_boundary_ok(text, pos, end):
                    idx = bisect.bisect_right(starts, pos) - 1
                    if not (idx >= 0 and covering[idx][0] <= pos and end <= covering[idx][1]):
                        _SENT_STATS["recheck"] += 1
                        return None
                    budget -= 1
                    if budget <= 0:
                        # 同一位置出现次数极多的病态文本：只重算一次并随 _sent_store 落水位
                        _SENT_STATS["recheck"] += 1
                        return None
                # 与 _known_lookup_spans 一致的推进口径
                pos = text.find(v, pos + vl)
        if key is not None:
            with _SENT_LOCK:
                if cur_seq > int(_SENT_WM.get(key, 0) or 0):
                    _SENT_WM[key] = cur_seq
        return spans
    except Exception:
        # 复核出错就沿用冻结结果：那是「改动前的形态」，宁可少补一次，
        # 也不能让这张表把脱敏主链打挂。
        return spans


# ===================== 出口前复检（egress verify）=====================
#
# 最后一道网：脱敏后的字节**回头再扫一遍**，仍能匹配到本次请求里登记过的原文
# 就阻断。它抓的不是假想风险，而是「规则漏了 / 路径豁免错了 / 覆盖项算错了」
# 这类**已知会发生的**缺陷（本方案 A-1/A-2 修掉的三条漏检路径，任何一条若再
# 出现，这里都能兜住）。
#
# 参照 `askalf/cordon` 的 `egressViolations`，但**刻意不抄它的归一化匹配**
# （NFKC + 去零宽 + 大小写折叠 + 分隔符盲）：那一层误报面大，实测把
# `1 3 8 0 0 1 3 8 0 0 0` 这类正常排版文本也算泄漏。本仓的归一化由 B-3
# 在**扫描入口**做（更早、更准），复检只做精确子串比对。
#
# 成本（实测，见 `tests/test_egress_verify.py` 头部）：needle ≤ 200 且
# body ≤ 4MB 时 <5% 额外开销（脱敏本身 166 ms/MB）。超预算**跳过并留痕**，
# 绝不阻断 —— 否则大 body 会恒定 503，把可用性问题变成不可用。
# 开关：默认开。环境变量只用于**关**（`MASKIT_EGRESS_VERIFY=0`），
# 与其它 `MASKIT_*` 开关同一口径（`is_true` 是严格判据，不认裸 bool()）。
_MASK_EGRESS_ON = is_true(os.environ.get("MASKIT_EGRESS_VERIFY", "1"))
# needle 上限：实测 200 个 × 4MB ≈ 46ms（单 alternation 复合正则）
_MASK_EGRESS_MAX_NEEDLES = max(10, _env_int("MASKIT_EGRESS_MAX_NEEDLES", 200))
# body 上限：4 MiB（脱敏单条上限 32 MiB，但复检是额外开销，取更小的预算）
_MASK_EGRESS_MAX_BYTES = max(64 * 1024, _env_int(
    "MASKIT_EGRESS_MAX_BYTES", 4 * 1024 * 1024))
# needle 最短长度：与 `_KNOWN_MIN` 同口径，更短的值在正常文本里误报率过高
_MASK_EGRESS_MIN_NEEDLE = 8

# 复检命中时**是否阻断**：默认**不阻断**（只记录 + 取证）。
#
# 用户第一准则（2026-10-26 定案，原话：「不管怎么样不应该阻断我的请求啊，只是
# 日志记录有提示的吧……这个是第一准则，不然的话都无法使用了」）：
#
# · Maskit 是本地透明代理。阻断请求的那一刻，用户的微信机器人 / 编辑器助手 /
#   CI 机器人就**整条不可用**，而用户往往几小时后才发现「原来是网关吃了请求」
#   （上层应用只会报「上游 503 / 重试失败」）。
# · 漏一个值的代价是**一个值出网**（可事后补救：日志、取证、改规则）；
#   阻断一个请求的代价是**整条业务链路不可用**（不可补救）。
#
# 所以复检的角色是「告警 + 取证」，不是「闸门」。`FAIL_CLOSED` 管的是「脱敏管线
# **抛异常**、不知道遮没遮」—— 那种情况放行等于必然明文出网，阻断是对的；
# 复检看到的是「脱敏成功、但某处残留」，那大概率是规则**主动放过**的正常输出
# （2026-10-26 真机 12 条 503 全部如此），升级成硬失败是把「可能漏一个值」
# 换成「整条链路不可用」。
#
# 需要旧行为（命中就拦）的用户显式设 `MASKIT_EGRESS_BLOCK=1`。
_MASK_EGRESS_BLOCK = is_true(os.environ.get("MASKIT_EGRESS_BLOCK", "0"))

# 复检 flagged 事件的**降频窗口（秒）**：同一 (host, 值指纹) 在窗口内只记一条。
# 为什么必须降频（2026-12-09 真机）：930 条 flagged 事件里只有 10 个不同的值指纹
# —— 同一批账号/手机号在长会话里每轮重发，于是每隔十几秒就再报一次完全相同的
# 残留。这不是“发现 930 次新问题”，而是“同一个问题报了 930 次”，告警页被刷满后
# 用户不再看任何告警（与 `not_mentioned` 当年占 34% 是同一类失效）。
#
# 指纹只取 (label, length, preview) 三元组：这三项本来就要写进事件（且不含原文），
# 拿它们做键不会新增任何敏感值持有面。窗口内被抑制的条数不丢弃，而是累加到
# 下一条事件的 `suppressed` 字段上——「一共发生了几次」依然可查，只是不再占 930 行。
_MASK_EGRESS_DEDUP_WINDOW_S = max(0.0, _env_float("MASKIT_EGRESS_DEDUP_WINDOW_S", 600.0))
_EGRESS_FLAGGED_SEEN = {}      # (host, fingerprint) -> (last_ts, suppressed_count)
_EGRESS_FLAGGED_SEEN_MAX = 512  # 防无界增长（长跑进程里 host×值指纹 理论上可无限多）

# `SCAN_WARN` 的**降频窗口（秒）**：同一 (host, 值指纹) 在窗口内只记一条。
#
# 为什么与复检分开一份表：两者语义不同——复检说的是「该遮的没遮」（引擎自身的
# 缺陷面），SCAN_WARN 说的是「响应里出现了模型自己生成的 PII」（上游行为）。
# 合表会让一边的抑制偷到另一边，排障时无法归因。
#
# 2026-12-09 真机：切 astrlink 后当天 SCAN_WARN 里 SECRET 从 3 条涨到 216 条，
# 511 次命中全是同一个 6 位形态（模型在讨论脱敏代码，反复写 `token=xxx` 示例）。
# **判定不改**（它确实匹配了未脱敏过的凭据形态），只抑制重复行。
_SCAN_WARN_DEDUP_WINDOW_S = max(0.0, _env_float("MASKIT_SCAN_WARN_DEDUP_WINDOW_S", 600.0))
_SCAN_WARN_SEEN = {}           # (host, fingerprint) -> (last_ts, suppressed_count)
_SCAN_WARN_SEEN_MAX = 512
# 短凭据的降频分界（字符数）。≤ 该长度的凭据类命中按「形状 + 长度」归并，
# 因为它们是代码示例的高发形态（2026-12-14 真机：4987 项 SECRET 全是 6 位）。
# 更长的一律按 digest 区分——那是可能真被换掉的密钥，不能合并。
_SCAN_WARN_SHORT_CRED_MAX = 12


# 复检的「同口径复判」表：label -> (规则正则, 捕获组, 值校验)。
#
# 为什么必须有（2026-10-26 真机 12 条 503 的根因）：复检旧实现是**裸精确子串**，
# 于是「规则看过并明确决定不遮」的位置也被判成泄漏 ——
#   · `139…5050` 落在 `139…50501`（12 位）里 → ID_BOUND_R 不满足，规则主动拒绝；
#   · `139…5050` 落在 `ID139…5050X` 里 → 两侧字母边界都不满足；
#   · 邮箱落在 `https://<user>@<host>…` 与 `…<host>.` 里 →
#     EMAIL 的右边界排除 `.`、左边界排除 `:` 与词法字符。
# 这些残留是规则的**正常输出**，不是漏检。把「AI 在正文里讨论过某个号码」这件事
# 判成泄漏，会让请求恒定 503（真机就是这样：模型分析文本里写了 12 位示例）。
#
# 判据：needle 的每个出现位置，用**该 needle 自己的 label** 对应的规则去复判 ——
# 规则在该位置会匹配、且值校验通过，才算「该遮没遮」。
#
# 非内置标签（自定义词 TERM/编号/密级、NER 的 NAME/ORG/ADDR）**不在此表**：
# 它们的语义本来就是无边界子串匹配（`_literal_word_pattern` 对 >=2 字词无边界），
# 所以精确子串命中即泄漏，行为保持不变。
_MASK_EGRESS_LABEL_RX = {}
# 建表锁（2026-10-26 复核发现）：`_mask_egress_verify` 跑在 `_MASK_POOL`
# 专职线程里（并发宽度可配），两个 worker 可能同时首次调用。原实现是
# 「判非空 → 逐条 append」，于是第二个线程会看到**非空但残缺**的表就返回 ——
# 那个 label 查不到 matcher 就落到 `return True`（判泄漏）。方向是误报不是漏报，
# 但配上 `MASKIT_EGRESS_BLOCK=1` 就是假 503。改成锁内建到局部、最后一次发布。
_MASK_EGRESS_LABEL_LOCK = threading.Lock()


def _mask_egress_label_matchers():
    """构建（并缓存）label -> (正则, 捕获组, 值校验) 表。

    懒构建的原因：`RULES` 与 `_xxx_ok` 都在本模块后面的位置定义，模块导入期
    取不到；而且这份表**只读**，构建一次即可（`RULES` 是模块常量，不热重载）。

    值校验必须与扫描侧同一批函数（`_phone_ok` / `_email_ok` / …）：漏一个就是
    第二套口径 —— 复检认为「规则会遮」，扫描侧却因校验拒绝而不遮，反而制造
    假阴性（真泄漏被放过）。
    """
    if _MASK_EGRESS_LABEL_RX:
        return _MASK_EGRESS_LABEL_RX
    with _MASK_EGRESS_LABEL_LOCK:
        # 双重检查：另一个线程可能已经建好了（锁外那次快查是为了不付锁代价）
        if _MASK_EGRESS_LABEL_RX:
            return _MASK_EGRESS_LABEL_RX
        try:
            validators = {
                # ORG_NAME 的语法护栏（2026-12-21 收紧误报）：复检必须与脱敏同口径，
                # 否则规则已经拒遮的「获取银行」这类句子碎片会被当成「规则会遮」→ 误报泄漏。
                "ORG_NAME": _org_name_rule_ok,
                "CARD": _card_ok,
                "IDCARD": _idcard_ok,
                "PHONE": _phone_ok,
                "LANDLINE": _landline_ok,
                "EMAIL": _email_ok,
                "IBAN": _iban_ok,
                "JWT": _jwt_ok,
                "IP_PUBLIC": _ip_public_ok,
                "IPV6_PRIVATE": _ipv6_private_ok,
                "USCC": _uscc_ok,
            }
            built = {}
            for rx, label, group_idx in RULES:
                # 同名 label 有多条规则时（IP_PRIVATE 就有两条）：
                # 任一规则能命中即视为「规则会遮」，所以存成列表。
                built.setdefault(label, []).append(
                    (rx, group_idx, validators.get(label)))
            # **建完再一次性发布**：并发线程不会看到「非空但残缺」的表。
            _MASK_EGRESS_LABEL_RX.update(built)
        except Exception:
            # 表建不起来 → 复检退回「裸精确子串」（保守方向：宁可误报也不漏报）。
            # 不静默：调用点拿到的空表就是退化信号（本函数只在首次调用时跑，
            # 异常即代码缺陷）。
            return {}
    return _MASK_EGRESS_LABEL_RX


def _mask_egress_span_is_rule_owned(text, needle, pos, label):
    """该 needle 在 `pos` 处的这次出现，**扫描规则会不会遮它**？

    返回 True = 规则在该位置会匹配并遮住（所以残留是真泄漏）；
    False = 规则主动拒绝（形态合法地不该遮），不算泄漏。

    判定必须在 `pos` **附近**重新跑一遍规则，而不是只看子串：边界断言
    （`ID_BOUND_L/R`）、分隔符反向引用、以及 `_xxx_ok` 的值语义都要一起生效。
    搜索窗口取 `[pos - 窗口, pos + len(needle) + 窗口]`：边界断言最多看 1 个字符，
    但 EMAIL/CONNSTR 这类规则可能从更早的位置起匹配，给 120 字符足够覆盖
    （needle 自身长度已含在内）。
    """
    matchers = _mask_egress_label_matchers().get(label)
    if not matchers:
        # 非内置标签（自定义词 / NER）：语义就是无边界子串匹配 → 命中即泄漏
        return True
    end = pos + len(needle)
    start = max(0, pos - 120)
    # 窗口右界必须**封顶**（2026-10-26）：`finditer` 没有 endpos 时，只要该位置
    # 之后再无匹配就会一路扫到文本末尾 —— 真机 984KB × 24 needle × 多次命中
    # 实测 473ms（超过脱敏本身）。真正要看的是「从 `start` 起、能否有一个匹配
    # 覆盖到 `pos`」，所以右界取 `end + 120` 就够：边界断言最多看 1 字符，
    # EMAIL/CONNSTR 这类规则不会需要更长前瞻。
    stop = min(len(text), end + 120)
    for rx, group_idx, validator in matchers:
        try:
            for m in rx.finditer(text, start, stop):
                if m.start() > pos:
                    break
                gs, ge = m.span(group_idx)
                if gs <= pos and ge >= end:
                    # 规则覆盖了这个位置：只有值校验也通过，扫描侧才真的会遮它
                    if validator is None:
                        return True
                    try:
                        if validator(m.group(group_idx)):
                            return True
                    except Exception:
                        # 校验器自身异常 → 按「会遮」处理（保守：宁可报泄漏）
                        return True
        except Exception:
            continue
    return False


def _egress_flagged_reset():
    """清空 flagged 降频表（**只给测试与「清空映射」动作**用）。

    降频表是**跨请求**状态（这正是它的作用），所以每个用例都必须从空表开始——
    否则上一个用例放行过的 (host, 指纹) 会把下一个用例的事件吞掉，表现为
    「事件丢了」（2026-12-09 实测：test_egress_record_only 与 test_egress_verify
    各有一条因此假红）。
    """
    try:
        _EGRESS_FLAGGED_SEEN.clear()
    except Exception:
        pass


def _egress_flagged_dedup(host, leaked):
    """同一 (host, 值指纹) 在降频窗口内只放行第一条，返回 (是否新, 被抑制条数)。

    为什么在**事件层**降频而不是改复检逻辑：复检本身是对的（它确实每轮都看到
    残留），要改的是「要不要为此多写一行日志」。把它放在事件层，复检的判定能力
    一点不损——`egress_skipped` / `egress_passed` / `leaked` 明细仍然逐请求计算。

    指纹只用 (label, length, preview)：事件里本来就写这三项，不引入原文。
    按集合而非按顺序拼接，因为 `_leaked_values` 的输出顺序依赖 needle 遍历顺序，
    同一批值换个顺序不该算作新问题。

    被抑制的条数不丢：累加到下次放行那条的 `suppressed` 字段，于是
    「一共发生了 930 次」依然可查，只是不再占 930 行。

    永不抛异常（热路径）：出错时保守地「放行这条」——宁可多一条日志，不能因为
    降频代码自身出错而把真泄漏吞掉。
    """
    try:
        if _MASK_EGRESS_DEDUP_WINDOW_S <= 0:
            return True, 0
        fp = tuple(sorted(
            (str(x.get("label") or ""), int(x.get("length") or 0), str(x.get("preview") or ""))
            for x in (leaked or []) if isinstance(x, dict)
        ))
        if not fp:
            return True, 0
        now = time.time()
        key = (str(host or ""), fp)
        prev = _EGRESS_FLAGGED_SEEN.get(key)
        if prev and (now - float(prev[0] or 0)) < _MASK_EGRESS_DEDUP_WINDOW_S:
            _EGRESS_FLAGGED_SEEN[key] = (float(prev[0] or 0), int(prev[1] or 0) + 1)
            return False, 0
        suppressed = int(prev[1] or 0) if prev else 0
        # 过期条目清一下（不设定时器：只在写入时懒清，与本文件其它缓存同一做法）。
        if len(_EGRESS_FLAGGED_SEEN) >= _EGRESS_FLAGGED_SEEN_MAX:
            cutoff = now - _MASK_EGRESS_DEDUP_WINDOW_S
            for k, v in list(_EGRESS_FLAGGED_SEEN.items()):
                if float(v[0] or 0) < cutoff:
                    del _EGRESS_FLAGGED_SEEN[k]
            if len(_EGRESS_FLAGGED_SEEN) >= _EGRESS_FLAGGED_SEEN_MAX:
                _EGRESS_FLAGGED_SEEN.clear()
        _EGRESS_FLAGGED_SEEN[key] = (now, 0)
        return True, suppressed
    except Exception:
        return True, 0


def _scan_warn_item_fp(x):
    """单条 SCAN_WARN 命中项的降频指纹（不含原文）。

    ⚠️ 2026-12-14 真机复盘：旧口径对本文件自己引入的「短凭据噪声」完全失效 ——
    近 7 天 4987 项 SECRET 命中里 4987 项长度恰为 6，却因为 `digest` 逐值不同而
    造出 4646 个不同指纹，于是 `suppressed` 合计 **0**：同一类「模型在代码里写
    `token=abc123` 示例」被当成 4646 个新问题，482 行/天。

    凭据类没有原文（只有 digest/preview/length），所以短值改用**形状**做键：
    `(label, "short", length)` —— 长度 ≤ `_SCAN_WARN_SHORT_CRED_MAX` 的凭据几乎
    都是代码示例/占位串，按形状归并才符合「同一类问题只报一次」的本意。
    长值（真正的 key/token）仍按 digest 区分：那是会被当成事故追查的对象，
    合并会让「换了把钥匙」这件事看不见。

    非凭据类（手机号/邮箱等）继续用 preview：它本来就是掩码形态，且同一值的
    preview 稳定，不影响去重精度。
    """
    label = str(x.get("label") or "")
    length = int(x.get("length") or 0)
    if x.get("cred") and 0 < length <= _SCAN_WARN_SHORT_CRED_MAX:
        return (label, "short", length)
    return (label, str(x.get("digest") or x.get("preview") or ""), length)


def _scan_warn_dedup(host, items):
    """同一 (host, 值指纹) 在降频窗口内只放行第一条 SCAN_WARN，返回 (是否新, 被抑制条数)。

    与 `_egress_flagged_dedup` 同构，但**独立一张表**：两者语义不同（引擎自身缺陷
    vs 上游模型行为），合表会让一边的抑制偷到另一边。

    指纹见 `_scan_warn_item_fp`：**绝不用 original 做键**，否则等于把明文引进一个
    长生命周期进程内字典（本函数所在的降频表不会被会话回收）。

    判定口径零变化：被抑制的只是**重复行**，不是判定结果；`suppressed` 字段保留累计数。
    永不抛异常（热路径）：出错时保守放行。
    """
    try:
        if _SCAN_WARN_DEDUP_WINDOW_S <= 0:
            return True, 0
        fp = tuple(sorted(
            _scan_warn_item_fp(x) for x in (items or []) if isinstance(x, dict)
        ))
        if not fp:
            return True, 0
        now = time.time()
        key = (str(host or ""), fp)
        prev = _SCAN_WARN_SEEN.get(key)
        if prev and (now - float(prev[0] or 0)) < _SCAN_WARN_DEDUP_WINDOW_S:
            _SCAN_WARN_SEEN[key] = (float(prev[0] or 0), int(prev[1] or 0) + 1)
            return False, 0
        suppressed = int(prev[1] or 0) if prev else 0
        if len(_SCAN_WARN_SEEN) >= _SCAN_WARN_SEEN_MAX:
            cutoff = now - _SCAN_WARN_DEDUP_WINDOW_S
            for k, v in list(_SCAN_WARN_SEEN.items()):
                if float(v[0] or 0) < cutoff:
                    del _SCAN_WARN_SEEN[k]
            if len(_SCAN_WARN_SEEN) >= _SCAN_WARN_SEEN_MAX:
                _SCAN_WARN_SEEN.clear()
        _SCAN_WARN_SEEN[key] = (now, 0)
        return True, suppressed
    except Exception:
        return True, 0


def _scan_warn_reset():
    """清空 SCAN_WARN 降频表（**只给测试与「清空映射」动作**用）。"""
    try:
        _SCAN_WARN_SEEN.clear()
    except Exception:
        pass


def _leaked_values(masked_text, needles, labels, limit=8):
    """列出复检命中的值（**掩码预览 + 条数**，不写原文）。

    为什么事件里要有它：只记一条「有泄漏」等于让用户自己重放整包去猜。
    真机 2026-10-26 的事故里，用户看到 503 后完全不知道是哪个值、哪个规则 ——
    只能让 AI 回放事件库才能定位。

    安全：残留值本身就是已经出网的明文，但事件库是本地、只有用户自己能看，
    而且它不进 MASK 的 items（那份受 `CREDENTIAL_LABELS` 保护）。所以这里只给
    **label + 长度 + 掩码预览**，不给原文 —— 与 SCAN_WARN 同一口径。

    `labels` 由调用方传入（不读全局/会话状态）：本函数可能在专职线程里被并发
    调用，从全局或会话反查 sid 会拿到别人的数据。
    """
    out = []
    try:
        labels = labels or {}
        for n in needles:
            if len(out) >= limit:
                break
            try:
                cnt = masked_text.count(n)
            except Exception:
                continue
            if not cnt:
                continue
            _lbl = str(labels.get(n) or "")
            out.append({
                "label": _lbl[:24],
                "length": len(n),
                "count": cnt,
                "preview": _preview(n, _lbl),
            })
    except Exception:
        pass
    return out


def _mask_egress_note_pass(sid, n):
    """记录「复检命中了 needle、但按规则同口径判定为不该遮」的条数。

    为什么必须留痕（与 `egress_skipped` 同一纪律，AGENTS.md §3.8）：
    「复检放过了某处残留」是**漏检路径的豁免**。静默放行等于用户以为复检
    什么都没看到，而实际上它看到了 N 处并主动不报 —— 将来规则改坏时，
    用户无法区分「复检没跑」与「复检跑了但全放行」。

    累加在会话上、由 MASK 事件取走并清零，语义是「本次请求」。
    """
    s = _session_get(sid) if sid else None
    if isinstance(s, dict) and n:
        s["egress_passed"] = int(s.get("egress_passed") or 0) + int(n)


def _take_egress_pass(sid):
    """取走本轮的「复检放过」计数并清零（**请求级**语义）。"""
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0
    return int(s.pop("egress_passed", 0) or 0)


def _mask_egress_note_skip(sid, reason):
    """记录「本轮复检被跳过」及原因（**必须留痕**，不能静默）。

    与 `_note_signed_block_skip` / `_note_definition_skip` 同一纪律：豁免是
    漏检路径，静默豁免等于用户以为跑了、其实没跑。

    会话不存在时不建（探测/单测路径不能凭空造会话）：生产链路上脱敏阶段
    一定已建过会话，这里只是补记。
    """
    s = _session_get(sid) if sid else None
    if isinstance(s, dict):
        s["egress_skipped"] = True
        s["egress_skip_reason"] = str(reason or "")[:64]


def _mask_egress_needles(fwd, labels, new_orig=None):
    """从**本次请求**的映射里挑出可以当 needle 的原文。

    ⚠️ `fwd` 是**会话累计**表（跨请求复用窗口），必须用 `new_orig`（本轮新增）
    收窄 —— 否则 needle 集合随会话单调增长，一旦超过 `_MASK_EGRESS_MAX_NEEDLES`
    就**此后每轮都走 `needles_over_budget`**，闸门等于永久关掉（2026-10-25 复核
    发现的 P1：真机长会话 fwd 可达数百条）。

    `new_orig` 为 None 时退回全表（兼容旧调用点），但生产路径必须传。

    排除（每一条都有理由）：
      · 短于 `_MASK_EGRESS_MIN_NEEDLE`：误报率过高；
      · **凭据类**（`CREDENTIAL_LABELS`）：它们的原文要被写进正则对象，而
        `re.compile` 的 pattern 会进异常信息/日志 —— 等于把凭据原文放到诊断面；
      · 本身是占位符：防套娃。
    """
    out = []
    try:
        pool = new_orig if new_orig is not None else (fwd or {})
        for orig in pool:
            if not isinstance(orig, str) or len(orig) < _MASK_EGRESS_MIN_NEEDLE:
                continue
            if is_credential((labels or {}).get(orig)):
                continue
            if _PLACEHOLDER_RX.match(orig):
                continue
            out.append(orig)
        return out
    except Exception:
        return []


def _mask_egress_verify(masked_text, values, sid=""):
    """复检：脱敏后的文本里还有没有原文？返回 True 表示**发现泄漏**。

    判据顺序（每一步都必要）：
      1. 预算：needle 数 / body 大小超限 → 记 `egress_skipped` 并返回 False（不阻断）；
      2. 占位符位置填**分隔符**（不是删掉，见下），占位符是**已脱敏**形态；
      3. 逐 needle 定位 + 同口径规则复判（`_mask_egress_span_is_rule_owned`）。

    绝不抛异常（热路径）：出错按「没发现泄漏」处理并留痕，因为阻断的代价
    远大于漏这一道网（fail-closed 主闸仍在前面）。
    """
    try:
        if not _MASK_EGRESS_ON:
            return False
        needles = [v for v in (values or []) if isinstance(v, str)
                   and len(v) >= _MASK_EGRESS_MIN_NEEDLE]
        if not needles:
            return False
        if len(needles) > _MASK_EGRESS_MAX_NEEDLES:
            _mask_egress_note_skip(sid, "needles_over_budget")
            return False
        if len(masked_text) > _MASK_EGRESS_MAX_BYTES:
            _mask_egress_note_skip(sid, "body_over_budget")
            return False
        # 占位符是已脱敏形态，不能参与泄漏判定；但**必须换成不可拼接的分隔符**，
        # 不能直接删掉。
        #
        # 为什么（2026-10-26 真机第二类 503 的根因）：`sub("")` 会让占位符两侧的
        # 文本拼在一起 —— AI 在正文里写「部分被遮」的示例
        # `13996{{PHONE_xxxxxx}}825050` 时，删掉占位符就拼出了完整号码，复检
        # 报泄漏、请求 503。而实际上行的那份字节里中间是占位符，号码**并没有**
        # 明文出网 —— 那是删占位符造出来的假阳性。
        #
        # NUL 选为分隔符：不在任何 needle 里（needle 是正常文本），也不是
        # `[A-Za-z0-9]` 等边界字符类的一员，所以不会改变规则的边界判定。
        stripped = _PLACEHOLDER_RX.sub("\x00", masked_text)
        if not stripped:
            return False
        # 剔除**按协议契约整块豁免**的区域（签名思考块 / 密文句柄）：它们本就要
        # 原样上行，是已接受的取舍（`signed_blocks_skipped` 计数）。对它们做
        # 「泄漏判定」等于把豁免升级成硬失败 —— 实测会让带 thinking 回放的
        # Claude 会话直接 503（2026-10-25 复核发现的 P1）。
        #
        # 为什么不能简单 `replace(块原文, "")`：豁免块记录的是**该块自己的 JSON**
        # （键顺序/转义与整包不同），在整包文本里找不到等长子串。改按「值」判：
        # 每个 needle 若**全部出现位置都落在某个豁免块的原文里**，则不算泄漏。
        _exempt = [b for b in _take_exempt_blocks(sid) if b]
        if _exempt:
            _leaks = []
            for _n in needles:
                _total = stripped.count(_n)
                if not _total:
                    continue
                _in_exempt = sum(b.count(_n) for b in _exempt)
                # 豁免块之外的命中数 > 0 才算真泄漏（块内命中是协议允许的原样上行）
                if _total - _in_exempt > 0:
                    _leaks.append(_n)
            return bool(_leaks)
        # 逐 needle 定位，再对每个位置做「同口径复判」（见
        # `_mask_egress_span_is_rule_owned`）。
        #
        # 为什么不再用单条 alternation 一次扫完：`str.find` 循环本身是 C 速度，
        # 命中位置通常只有几十处，复判只在命中处跑规则，成本远低于「扫全量 + 全部
        # 当泄漏」。真机长会话实测：24 needle / 790KB → 判完 < 20ms。
        #
        # 需要 label 才能复判，所以这里直接从 needle 原文反查 label；
        # 反查不到（理论上不会发生）按「会遮」处理 —— 保守方向是报泄漏。
        labels_map = None
        _passed = 0
        for _n in needles:
            _pos = stripped.find(_n)
            if _pos < 0:
                continue
            if labels_map is None:
                _s = _session_get(sid) if sid else None
                labels_map = (_s.get("labels") or {}) if isinstance(_s, dict) else {}
            _label = labels_map.get(_n) or ""
            while _pos >= 0:
                if _mask_egress_span_is_rule_owned(stripped, _n, _pos, _label):
                    return True
                # 这处残留被判定为「规则主动放过」→ 计入留痕（不静默豁免）
                _passed += 1
                _pos = stripped.find(_n, _pos + 1)
        if _passed:
            _mask_egress_note_pass(sid, _passed)
        return False
    except Exception as e:
        # 复检自身出错 → 按「没发现」处理并留痕。**不阻断**：主闸（fail-closed）
        # 已经在前面，这里只是加一道网；把复检的 bug 变成 503 是反向伤害。
        _mask_egress_note_skip(sid, "verify_error:%s" % type(e).__name__)
        return False

# 自定义敏感词持久化映射表（仅内存常驻，不随 TTL/LRU 淘汰）：
# 解决长任务、Agent 工具调用时因超过复用表 TTL 或引擎重启导致无法还原的问题。
# 自定义敏感词来自用户明确配置的 CUSTOM_WORDS，其原文已在配置文件中受控持久化，
# 因此其内存映射在运行时永久常驻，且通过确定性派生算法保证跨重启后缀一致。
_CUSTOM_WORD_FWD = {}  # orig -> token
_CUSTOM_WORD_REV = {}  # token -> [orig, label, ts]


def _deterministic_suffix(orig, used_suffixes=None):
    """为自定义敏感词生成确定性的 6 位纯辅音后缀。

    使用 SHA-256 确定性派生，在词表内发生碰撞时递增计数器避让。
    保证相同的敏感词在多次重启、跨会话中始终获得稳定相同的占位符，
    最大化上游 Prompt Cache 命中率并保证长任务工具调用可靠还原。
    """
    counter = 0
    while True:
        seed = f"maskit_cw:{counter}:{orig}".encode("utf-8")
        h = hashlib.sha256(seed).digest()
        suffix = "".join(_TOKEN_ALPHABET[b % len(_TOKEN_ALPHABET)] for b in h[:6])
        if used_suffixes is None or suffix not in used_suffixes:
            return suffix
        counter += 1


def _is_custom_word_orig(orig):
    """该原文是否属于**当前启用**的自定义敏感词（决定是否永久豁免 TTL/LRU）。

    必须连启用状态一起判：词或整组被禁用后仍返回 True 的话，它的映射会绕过
    TTL 与 LRU 永久驻留，与「复用表到期即失效」的原文驻留窗口契约冲突
    （见 SECURITY.md）。label 优先取已签发的 REV 记录，退回配置里的 label。
    """
    tables = _tables()
    tok = tables.cw_fwd.get(orig)
    if tok is not None:
        rec = tables.cw_rev.get(tok)
        return _custom_word_enabled(orig, (rec[1] if rec else None) or CUSTOM_WORDS.get(orig, ""))
    if orig in CUSTOM_WORDS:
        return _custom_word_enabled(orig, CUSTOM_WORDS.get(orig, ""))
    return False


def _is_custom_word_token(tok):
    return tok in _tables().cw_rev
# 启动预热时最多回读的事件条数（见 _warmup_recent_from_db）。复用表本来就有
# _RECENT_MAX 封顶，读再多也留不住，这个上限只是防止重度使用下几万条事件
# 逐条 json.loads 把引擎启动拖慢。
_WARMUP_MAX_EVENTS = 5000

# 后缀索引：6 位后缀 -> 完整 token。**只是 _RECENT_REV 的指针，不存原文**，
# 所以它不会延长原文在内存里的存活窗口，也不需要独立的 TTL。
#
# 解决什么：模型会把占位符的标签改写掉——`{{IPPRIVATE_x}}` 写成
# `{{IP_PRIVATE_x}}`（自己补回下划线）或 `{{ipprivate_x}}`（整段小写）。
# 标签一变，按完整 token 查表必然落空，而 6 位后缀是随机指纹、模型改不动它，
# 于是「按后缀反查」就能把它们救回来。
#
# 三条硬约束（都来自实测，不是保守起见）：
# 1. **只收录纯辅音后缀**。给正则加 IGNORECASE 之后，`config_abc123` /
#    `sha_abcdef` 这类「小写标识符 + `_hex6`」会命中宽松形态（实测）。今天
#    只是白查一次表，可一旦后缀索引介入就会把整段替换成明文，直接改坏用户
#    代码。hex6 后缀是存量格式、且在代码里天然常见，所以一律不进索引，
#    继续只走完整 token 精确匹配。
# 2. **只在带花括号的调用点使用**（restore 的严格遍与转义遍）。流式响应里
#    裸 token 被 chunk 切开后，残片（实测 `ATE_zwndfk`）会被宽松正则命中；
#    后缀索引一旦介入就会把残片替换成明文，拼出一条错的命令。
# 3. **标签归一化后必须相等，或属于同一凭据互通族**（见 _suffix_real_token 与 _labels_compatible）。
#    后缀只有 47M 分之一的碰撞概率，但一旦碰撞就是静默替换错值（把 A 的内网 IP 填到 B 的位置）。
#    普通标签如 `{{HOST_x}}` 这种整段换名不认，走 unresolved；但凭据族内部（大模型把 CONNSTR
#    改写为 PASSWORD / SECRET）属于同义互通族，且撞车后缀会被 _SUFFIX_AMBIGUOUS 剔除，
#    允许语义兼容反查。
#
# 维护：_suffix_index_add / _suffix_index_del 是唯一入口，必须与
# _RECENT_FWD / _RECENT_REV 的写入、淘汰**成对出现**（见 _prune_recent、
# _warmup_recent_from_db、_recall_token 三处）。
_RECENT_SUFFIX = {}
# 后缀撞车标记：同一个后缀被两个存活 token 占用时写进索引值。
# 撞车后**永不参与兜底匹配**——「保留先来的那个」会把 A 的原文答给 B，
# 属于静默替换错值；拒答的代价只是这个后缀不再兜底，退化成改动前的行为。
_SUFFIX_AMBIGUOUS = object()


class _TokenTables:
    """一组占位符映射表（复用窗口 FWD/REV/后缀索引 + 自定义词永久映射）。

    存在的唯一理由是**演示隔离**：`/api/demo/lab` 要在不给真实会话留痕的前提下
    回答「同样的原文会得到什么占位符」。只靠 sid 做不到这件事——sid 只隔离
    `sessions`，而签发 token 用的复用表是进程级全局的，演示样本一旦写进去就会
    进入真实请求的复用窗口（反过来，真实请求也会复用演示的 token）。

    所以参数化的是「表」而不是「sid」：默认表组（`_GlobalTables`）动态读模块
    全局，演示作用域（`demo_store_scope`）注入本类的独立实例；本文件的脱敏/还原
    路径一律经 `_tables()` 取表，不再直接引用全局名（预热与词表重载两条全局
    生命周期路径除外，它们有意写全局表）。
    """

    __slots__ = ("fwd", "rev", "suffix", "cw_fwd", "cw_rev")

    def __init__(self, fwd, rev, suffix, cw_fwd, cw_rev):
        self.fwd = fwd
        self.rev = rev
        self.suffix = suffix
        self.cw_fwd = cw_fwd
        self.cw_rev = cw_rev


class _GlobalTables:
    """默认表组：字段在**每次访问时**读模块全局，不持引用。

    持引用会在两处静默出错：
    - `_sync_custom_words` 在词表/标签变更时**整体换对象**
      （`_CUSTOM_WORD_FWD = new_fwd`），持引用会让访问器继续看上一代表 ——
      词表改了却识别不到；
    - 测试与压测会整体替换 `_RECENT_FWD`（如 `_IterationWindowDict` 探并发遍历），
      持引用等于把它们替换的那张表绕过。
    一次属性读只是一次模块字典查找，相比热点路径上的正则扫描可以忽略。
    """

    __slots__ = ()

    @property
    def fwd(self):
        return _RECENT_FWD

    @property
    def rev(self):
        return _RECENT_REV

    @property
    def suffix(self):
        return _RECENT_SUFFIX

    @property
    def cw_fwd(self):
        return _CUSTOM_WORD_FWD

    @property
    def cw_rev(self):
        return _CUSTOM_WORD_REV


_DEFAULT_TABLES = _GlobalTables()
# 线程本地覆盖：**只对设置了它的线程生效**。脱敏工作线程（_MASK_POOL）、代理
# 事件循环、事件库写入线程从不设置它，因此一律看到全局表 —— 演示作用域不会
# 把它们拽进来（这正是选线程本地而不是「临时换模块全局名」的理由：后者是
# 进程级的，演示那段窗口里并发的真实请求会把 token 签进演示仓，换回后全部丢失）。
_TABLES_TLS = threading.local()


def _tables():
    """当前线程生效的表组；未设置覆盖时为全局表。"""
    cur = _TABLES_TLS.__dict__.get("cur")
    return cur if cur is not None else _DEFAULT_TABLES


@contextlib.contextmanager
def demo_store_scope(seed_recent=True):
    """把**当前线程**的表组切到演示专用仓（退出时必然还原，异常也一样）。

    种子策略（默认 `seed_recent=True`）：复用窗口与后缀索引取只读快照，自定义词
    永久映射取独立拷贝。为什么不是空表：演示的意义是「真实请求会得到什么」，
    而同一原文若本机已有存活 token，真实请求会沿用它 —— 空表会让演示显示一个
    现实中不会出现的后缀，这个功能就失去了意义。而演示期间的**所有写入只落在
    副本上**：真实复用窗口一条不增、一条不减、时间戳一点都不动。

    快照必须在 `_STATE_LOCK` 内做：别的线程正在签发/淘汰时遍历这些 dict 会抛
    `RuntimeError: dictionary changed size during iteration`。拷贝很快，脱敏
    （慢的那段）留在锁外。
    """
    with _STATE_LOCK:
        tables = _TokenTables(
            fwd={k: list(v) for k, v in _RECENT_FWD.items()},
            rev={k: list(v) for k, v in _RECENT_REV.items()},
            suffix=dict(_RECENT_SUFFIX),
            cw_fwd=dict(_CUSTOM_WORD_FWD),
            cw_rev={k: list(v) for k, v in _CUSTOM_WORD_REV.items()},
        )
    prev = _TABLES_TLS.__dict__.get("cur")
    _TABLES_TLS.cur = tables
    try:
        yield tables
    finally:
        # 还原而不是直接删属性：demo 作用域可以嵌套（回归测试会连续进入），
        # 删掉会把外层那一层一起扯掉。
        if prev is None:
            _TABLES_TLS.__dict__.pop("cur", None)
        else:
            _TABLES_TLS.cur = prev


# ── 文件工作台隔离作用域（file_workbench，2026-11-24）─────────────────────────
# 复用 _TokenTables / _TABLES_TLS 表组机制（与 demo_store_scope 同源），但**空表不种子**：
# 文件任务不需要模拟真实请求的复用行为，空表让 token 签发与 apply 完全自包含，也不复用
# 代理会话的 token。所有脱敏路径经 _tables() 取表，因此复用窗口/后缀索引/自定义词映射
# 自动落在任务本地表，全局 _RECENT_* 一条不增不减、时间戳不动（自定义词仍由 CUSTOM_WORDS
# 配置驱动检测，只是不沿用永久 token，改签任务本地新 token，apply 时一并替换）。
#
# 不走表组的全局副作用（_known_add / _sent_store / _sent_lookup / _known_lookup_spans /
# _recent_in_use_add）由 _is_isolated() 旁路——否则表组隔离是假的（审计核验：这些函数
# 直接写模块全局，不受 _tables() 约束）。
#
# 后缀互避：空表签发只避让自身后缀，可能与全局活跃 token 撞车（凭据 token 会留在成品里，
# 撞车后成品贴进聊天被跨会话还原成别人的值）。_FILE_SUFFIX_ACTIVE 是进程级活跃文件任务
# 后缀并集（_STATE_LOCK 保护），_new_token 避让集并入它与全局 _RECENT_SUFFIX，全局签发
# 路径同样避让文件任务后缀——双向互避，不动 _RECENT_* 的「索引与 FWD/REV 成对」不变量。
_FILE_JOB_SUFFIXES = {}      # job_id -> set(suffix)
_FILE_SUFFIX_ACTIVE = set()  # 所有活跃文件任务后缀的并集（O(1) 成员判定）


def _is_isolated():
    """当前线程是否处于文件任务隔离作用域。代理/扩展/事件库线程从不设置，恒 False。"""
    return bool(_TABLES_TLS.__dict__.get("isolated"))


def _current_file_job():
    """当前线程的文件任务 id（隔离作用域内才有）。"""
    return _TABLES_TLS.__dict__.get("file_job_id")


def new_file_token_tables():
    """创建供文件脱敏工作台单任务或同批次多文件共享的空表组。"""
    return _TokenTables(fwd={}, rev={}, suffix={}, cw_fwd={}, cw_rev={})


@contextlib.contextmanager
def file_store_scope(job_id, shared_tables=None):
    """把当前工作线程切到文件任务专用**空表组**（退出必然还原，异常也一样）。

    与 demo_store_scope 的区别：不种子（空表），并置 isolated 标记旁路全局副作用。
    当传入 shared_tables 时，同批次多文件共享同一份映射表以保持占位符一致性。
    嵌套时逐层还原（与 demo 同口径），不删外层属性。
    """
    tables = shared_tables if shared_tables is not None else _TokenTables(
        fwd={}, rev={}, suffix={}, cw_fwd={}, cw_rev={}
    )
    prev_cur = _TABLES_TLS.__dict__.get("cur")
    prev_iso = _TABLES_TLS.__dict__.get("isolated")
    prev_job = _TABLES_TLS.__dict__.get("file_job_id")
    _TABLES_TLS.cur = tables
    _TABLES_TLS.isolated = True
    _TABLES_TLS.file_job_id = job_id
    try:
        yield tables
    finally:
        if prev_cur is None:
            _TABLES_TLS.__dict__.pop("cur", None)
        else:
            _TABLES_TLS.cur = prev_cur
        if prev_iso is None:
            _TABLES_TLS.__dict__.pop("isolated", None)
        else:
            _TABLES_TLS.isolated = prev_iso
        if prev_job is None:
            _TABLES_TLS.__dict__.pop("file_job_id", None)
        else:
            _TABLES_TLS.file_job_id = prev_job


def file_suffix_unregister(job_id):
    """任务结束/取消：精确移除本任务登记的后缀（绝不碰他人条目）。"""
    with _STATE_LOCK:
        sfxs = _FILE_JOB_SUFFIXES.pop(job_id, None)
        if sfxs:
            _FILE_SUFFIX_ACTIVE.difference_update(sfxs)


# 复用表用独立 TTL，不跟着 SESSION_TTL（默认 600s）走。
#
# 起因（实测）：agent 类客户端一个任务动辄跑几十分钟，上下文里始终带着几十轮前
# 的占位符。SESSION_TTL 一到，_RECENT_REV 里的映射就被清掉，之后模型回复里的
# 占位符查不到原文 → 原样透传给客户端 → 用户看到裸露的 {{IPPRIVATE_c81792}}，
# agent 把它当成真值去执行，命令直接失败。表现出来就是「还原功能坏了」，
# 实际是映射过期。
#
# 为什么不干脆调大 SESSION_TTL：那个值同时管 sessions 的回收，长对话的 fwd/rev
# 可能几千条且无上限，调大它是拿内存换命中率。复用表本身有 _RECENT_MAX=2000 封顶，
# 单独放宽到 24h 的内存代价是有界的（2000 条 × 两个方向）。
#
# 这张表本身仍不落盘：里面是原文明文，主动写盘等于把凭据写进磁盘，与
# 「凭据永不落库」直接冲突。
#
# 但 0.1.12 起启动时会从**事件库**做一次只读预热（_warmup_recent_from_db）：
# 那些 original 是用户明确要求落的日志（约束 5），本来就在盘上，读它不产生
# 任何新的磁盘写入，凭据类在库里也只有 digest 没有原文。所以
# 「引擎重启后历史占位符不可还原」这句自 0.1.12 起不再成立——
# 48h 内的普通 PII 映射能恢复，更早的仍然丢。
RECENT_TTL = 24 * 3600


def _recent_ttl():
    """复用表 TTL：至少 24h，用户把 session_ttl 调得更大时跟随。"""
    return max(RECENT_TTL, SESSION_TTL)


def _prune_recent(now=None):
    """清理复用表（持 `_STATE_LOCK` 后交给实体）。

    任一链路线程都可能调到，成批删改三张全局表，必须与并发签发/登记互斥。
    """
    with _STATE_LOCK:
        return _prune_recent_locked(now)


# TTL 清理的节流窗口（秒）。
#
# `_recall_token` 每签发一个**新**占位符就调一次清理，而清理是全表扫描：表满
# _RECENT_MAX=2000 条时实测 **154µs/次**，一个 300 个新实体的请求光这项就约 46ms
# （对照 `mask_ms` p50≈230ms）。节流后代价降到「每个窗口一次」。
#
# 注意不能只写 `len <= _RECENT_MAX` 就跳：表**正好等于**上限时那个条件为真，
# 于是每次插入都跨过上限、每次签发都全集扫一遍（实测反而变成 143ms/300 次）。
# 所以窗口内允许小幅超出，到 `_PRUNE_SLACK` 倍才强制回收：内存上界仍是
# 「2000 × 1.25 条」（几十 KB 量级），代价从 O(1) 次全集扫变成每窗口一次。
#
# TTL 语义只放宽 ≤ 该窗口：过期条目最多多驻留 1 秒内存。这不影响正确性 ——
# `_recall_token` / `_lookup` 本来就按 ts 自行判过期，清理只负责回收内存与 PII 驻留；
# 且超出幅度到 `_PRUNE_SLACK` 时**不等窗口**，立刻回收。
_PRUNE_INTERVAL_S = 1.0
_PRUNE_SLACK = 1.25
_prune_last = [0.0]  # time.monotonic()，不受系统时钟回拨影响


def _prune_recent_throttled(now):
    """按窗口节流调用 `_prune_recent`（**热路径专用**）。

    调用方必须已持 `_STATE_LOCK`：读 `len(_tables().fwd)` 与写 `_prune_last` 要和签发
    同处一个临界区，否则节流窗口自身就变成了竞态。

    节流的只是**调用频率**，不是清理语义：`_prune_recent()` 本身逐字不变（含 TTL
    与超容量两条判据），启动预热等一次性路径仍直接调它。
    """
    mono = time.monotonic()
    if (mono - _prune_last[0] < _PRUNE_INTERVAL_S
            and len(_tables().fwd) <= int(_RECENT_MAX * _PRUNE_SLACK)):
        return
    _prune_last[0] = mono
    _prune_recent(now)


def _prune_recent_locked(now=None):
    """按 TTL + 条数上限清理复用表，防止无界增长。

    后缀索引必须跟着一起删：它是指向 _tables().rev 的指针，留着指向已淘汰
    token 的条目虽然不会答错（_lookup_by_suffix 还会回查 _tables().rev），
    但会让 _new_token 白白避开一个已经空出来的后缀。
    """
    now = now or time.time()
    tables = _tables()
    ttl = _recent_ttl()
    stale = [
        k for k, v in list(tables.fwd.items())
        if not _is_custom_word_orig(k) and now - v[2] > ttl
    ]
    for k in stale:
        tok = tables.fwd.pop(k, [None])[0]
        tables.rev.pop(tok, None)
        _suffix_index_del(tok)
    if len(tables.fwd) > _RECENT_MAX:
        evictable = [
            (k, v) for k, v in list(tables.fwd.items())
            if not _is_custom_word_orig(k)
        ]
        # 配额只按**可淘汰**条数算：自定义词的规模由词表封顶，不该挤占普通条目的额度。
        # 拿总长度算欠额，词表越大就越先清掉普通 PII 的复用条目——词表接近
        # _RECENT_MAX 时，刚签发的普通占位符会被当场淘汰（复用与后缀容错一起失效）。
        over = len(evictable) - _RECENT_MAX
        if over > 0:
            # @guard G612 先放过「正在用的」：只按 ts 排会把历史永远排在最前。
            #
            # 为什么（2026-11-10 脚本对照实测）：请求里「历史在前、新增在后」，
            # 历史叶子的续期 ts 必然早于同一请求里新增的叶子 —— 即使它们在
            # `_leaf_cache_lookup` 里被续期，下一次容量淘汰仍先删它们。
            # 实测（容量 120 / 历史 100 / 每轮新增 60）：重发第 2 轮 hit 0 miss 100，
            # `miss_token_gone=100`，整段历史重扫 + 重跑 NER（真机 19~28 s）。
            #
            # 判据：活跃会话 `rev` 里出现的 token = 本机正在用的映射，容量淘汰时
            # 不该动它们；只有「能被压回上限的余量不够」时才回退到按 ts 淘汰被引用的。
            # 现算而不是维护引用计数：引用计数要在会话销毁/清空/淘汰三处成对减，
            # 漏一处就是内存泄漏或误删；这里每 1s 至多算一次（`_prune_recent_throttled`
            # 节流），成本 ≈ 会话数 × 每会话 token 数（几百 × 几百 = 十万级 dict 查找）。
            # 谁算「正在用」= **本次请求里真的被替换/复用的 token**（`_recent_in_use()`），
            # 不是「任何会话的 fwd」：每条新签发的 token 也躺在它自己的会话 fwd 里，
            # 按会话收等于没有区分度，淘汰仍退化成纯 ts（2026-11-10 脚本实测：
            # 会话 pin 版本重发第 2 轮照样 hit 0 / miss 100）。
            # 请求级集合才有区分度：历史叶子在本请求里被 `_hit()` 登记，新增叶子也在，
            # 但**淘汰发生在新增把表顶爆的瞬间**，此时历史早已登记、新增还没轮到 ——
            # 先删的自然是「本请求还没用过且最老」的那批。
            pinned = _recent_in_use()
            free = [kv for kv in evictable if kv[1][0] not in pinned]
            free.sort(key=lambda kv: kv[1][2])
            victims = free[:over]
            if len(victims) < over:
                # 保底：全部都在用也必须压回上限，否则表无界增长（内存与清理成本双爆）。
                taken = {k for k, _v in victims}
                rest = [kv for kv in evictable if kv[0] not in taken]
                rest.sort(key=lambda kv: kv[1][2])
                victims += rest[:over - len(victims)]
            for k, v in victims:
                tables.fwd.pop(k, None)
                tables.rev.pop(v[0], None)
                _suffix_index_del(v[0])


def reset_mappings(reason="") -> dict:
    """清空「占位符 ↔ 原文」内存映射：会话表 + 复用窗口 + 后缀索引。

    这是 §D3.3 要求的**独立动作**（与清日志/清审计/清数字统计并列）：以前想清掉
    内存里的映射只能重启代理，而重启会一并断掉在飞请求与全部会话状态——
    比用户想要的东西重得多。

    清哪些：
      · `sessions`：每会话的 fwd/rev/labels 与流式收尾状态；
      · 复用窗口 `_RECENT_FWD` / `_RECENT_REV` / `_RECENT_SUFFIX`。
    不清哪些：
      · 自定义词永久映射（`_CUSTOM_WORD_*`）：它由用户自己的词表派生，词表本来就
        明文存在 config.json 里，且它的存在意义就是「词不被删就一直稳定」；
      · 事件库（历史日志）与统计——想清那些请用各自的独立动作。

    锁：`sessions` 的插入/删除靠 GIL 原子（见 B-1a 契约④），但 `_RECENT_*` 会被
    `_prune_recent_locked` 与词表重建遍历并成批删改，**必须持 `_STATE_LOCK`**，
    否则并发遍历会抛 `RuntimeError: dictionary changed size` 把在途请求直接打死。

    代价必须对用户说清楚（面板端点的确认文案会写）：清掉之后**当前对话里携带的
    历史占位符会全部还原不了**（原样透传给客户端），直到它们被重新扫描到；
    正在流式传输的响应也会因会话消失而停止还原。

    与在途请求的关系（下一个人必问）：本函数**不会**打断已经在跑的请求——
    持锁期与它们互斥，而锁外的单次读取（`sessions.get(sid)`）可能拿到一个
    已被从字典里移除的会话对象。那个请求自己的还原照样会完成（它拿着对象引用），
    但它的映射不会再被后续请求复用 —— 这正是本动作的语义，不是残留。
    """
    with _STATE_LOCK:
        n_sessions = len(sessions)
        sessions.clear()
        n_recent = len(_RECENT_FWD)
        _RECENT_FWD.clear()
        _RECENT_REV.clear()
        _RECENT_SUFFIX.clear()
    # 叶子缓存也一并清掉：它的命中判据就是「占位符还能在 rev 里查到」，
    # 映射清空后整张表必然全部未命中，留着只是白占内存（不清也不会有错值）。
    _leaf_cache_clear()
    # 推进跨进程增量同步高水位，避免清空之后把清空前已落盘的旧映射再拉回内存。
    _advance_db_sync_highwater()
    _log("[LLM Shield] 内存映射已清空: 会话=%d 复用条目=%d%s"
         % (n_sessions, n_recent, (" reason=" + str(reason)) if reason else ""))
    return {"ok": True, "sessions": n_sessions, "recent_entries": n_recent}


# 已处理的「清空映射」代号（None = 还没看过，首次只看不重置）。
# 用列表而不是裸全局：_maybe_apply_mapping_reset 要**写入**它，
# 而模块级全局在函数里必须 global 声明——列表让这条热路径少一个 global 噪音。
_MAPPING_RESET_SEEN = [None]


def ack_mapping_reset(gen) -> None:
    """把本进程已处理的「清空映射」代号登记为 `gen`，不触发清空。

    存在的理由：**面板也是消费方**（扩展桥接链路会把它的 `transparent` 副本清一次）。
    面板端点自己已经调过 `reset_mappings()` 了，如果不同步登记代号，面板进程会在
    下一个 `/api/ext/mask` 时把同一个代号再消费一次 —— 那时表里已经是**清空之后
    新产生**的映射，用户视角就是「刚清完又莫名少了一次」。

    引擎进程**不**需要、也不应该调这个：它必须靠代号变化来触发清空。
    """
    try:
        _MAPPING_RESET_SEEN[0] = int(gen or 0)
    except Exception:
        pass


def _maybe_apply_mapping_reset():
    """在请求路径上捕获「面板要求清空映射」的信号（跨进程，见 event_store）。

    面板与引擎是两个进程，面板清不到引擎的表，所以信号走数据目录的小文件；
    本函数只在代号**变化**时清一次。首次调用只记下当前代号而不清：否则引擎
    启动时 `load()` 刚用 `_warmup_recent_from_db()` 预热完的映射会被立刻抹掉。

    读盘由 `event_store._read_signals` 做 5s 节流，所以这里热路径只是一次
    缓存查找 + 整数比较，不新增 syscall（§G3：不在热路径加同步写盘/查库）。
    """
    try:
        import event_store as _es
        gen = _es.mapping_reset_generation()
    except Exception:
        return
    seen = _MAPPING_RESET_SEEN[0]
    if seen is None:
        _MAPPING_RESET_SEEN[0] = gen
        return
    if gen == seen:
        return
    _MAPPING_RESET_SEEN[0] = gen
    try:
        reset_mappings(reason="panel")
    except Exception as e:
        _log(f"[LLM Shield] 内存映射清空失败: {type(e).__name__}: {e}")


_DB_SYNC_LOCK = threading.Lock()
_DB_SYNC_STATE = {
    "enabled": False,
    "db_path": "",
    "last_id": None,
    "last_sync_at": 0.0,
}
_DB_SYNC_MIN_INTERVAL_S = 1.0
_DB_SYNC_BATCH_LIMIT = 200


def _events_db_path():
    env_dir = os.environ.get("LLM_SHIELD_DATA_DIR")
    if env_dir:
        return os.path.join(env_dir, "shield-events.sqlite3")
    appdata = os.environ.get("APPDATA")
    return os.path.join(appdata, "Maskit", "shield-events.sqlite3") if appdata else "shield-events.sqlite3"


def _advance_db_sync_highwater():
    """清空映射时把增量同步游标推进到当前库尾，防止历史条目复活。"""
    try:
        import sqlite3
        db_path = _events_db_path()
        with _DB_SYNC_LOCK:
            if not _DB_SYNC_STATE.get("enabled") or _DB_SYNC_STATE.get("db_path") != db_path:
                return
            max_id = 0
            if os.path.isfile(db_path):
                conn = sqlite3.connect(db_path, timeout=2)
                try:
                    row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
                    max_id = int((row[0] if row else 0) or 0)
                finally:
                    conn.close()
            _DB_SYNC_STATE["last_id"] = max_id
            _DB_SYNC_STATE["last_sync_at"] = time.time()
    except Exception:
        pass


def _sync_recent_from_db_if_needed(force=False):
    """跨进程（主代理 <-> 订阅代理）未命中时按 id 游标增量同步非凭据映射，受 1s 节流。"""
    if _is_isolated():
        return False
    db_path = _events_db_path()
    if not _DB_SYNC_STATE.get("enabled") or _DB_SYNC_STATE.get("db_path") != db_path:
        return False
    now = time.time()
    if not force and now - float(_DB_SYNC_STATE.get("last_sync_at") or 0.0) < _DB_SYNC_MIN_INTERVAL_S:
        return False
    # 先在锁外消费重置代数，避免与 reset_mappings -> _advance_db_sync_highwater 形成锁顺序反转
    _maybe_apply_mapping_reset()
    try:
        import sqlite3
        with _DB_SYNC_LOCK:
            if not _DB_SYNC_STATE.get("enabled") or _DB_SYNC_STATE.get("db_path") != db_path:
                return False
            last_id = _DB_SYNC_STATE.get("last_id")
            if last_id is None:
                return False
            now = time.time()
            if not force and now - float(_DB_SYNC_STATE.get("last_sync_at") or 0.0) < _DB_SYNC_MIN_INTERVAL_S:
                return False
            _DB_SYNC_STATE["last_sync_at"] = now
            if not os.path.isfile(db_path):
                return False
            conn = sqlite3.connect(db_path, timeout=1.0)
            try:
                rows = conn.execute(
                    "SELECT id, ts, payload FROM events WHERE id > ? ORDER BY id ASC LIMIT ?",
                    (int(last_id), _DB_SYNC_BATCH_LIMIT),
                ).fetchall()
            finally:
                conn.close()
            if not rows:
                return False
            ttl = _recent_ttl()
            collected = []
            issued = set()
            max_id = int(last_id)
            for row_id, row_ts, payload_str in rows:
                if int(row_id) > max_id:
                    max_id = int(row_id)
                try:
                    p = json.loads(payload_str)
                except Exception:
                    continue
                ev_ts = row_ts if row_ts is not None else p.get("ts")
                within_ttl = True
                if ev_ts is not None:
                    try:
                        within_ttl = (now - float(ev_ts)) <= ttl
                    except Exception:
                        within_ttl = True
                for it in p.get("items", []) or []:
                    tok = it.get("tok")
                    orig = it.get("original")
                    label = it.get("label") or ""
                    if not tok or not _PLACEHOLDER_RX.match(tok):
                        continue
                    sfx = _token_suffix(tok)
                    if sfx:
                        issued.add(sfx)
                    if not within_ttl or not orig or is_credential(label) or _PLACEHOLDER_RX.match(orig):
                        continue
                    collected.append((tok, orig, label))
            _DB_SYNC_STATE["last_id"] = max_id
        if not issued and not collected:
            return False
        with _STATE_LOCK:
            for sfx in issued:
                _note_issued_suffix(sfx)
            for tok, orig, label in collected:
                _RECENT_FWD[orig] = [tok, label, now]
                _RECENT_REV[tok] = [orig, label, now]
                _suffix_index_add(tok)
        if collected:
            _prune_recent(now)
        return bool(collected)
    except Exception:
        return False


def _warmup_recent_from_db():
    """引擎启动时从本地 SQLite 事件库预热恢复历史占位符映射。

    **有意直写模块全局表**（不走 `_tables()`）：这是进程启动路径，与请求无关，
    永远不会在演示作用域内执行。
    解决：引擎发版升级、重启或进程崩溃后，客户端长对话里携带的历史占位符
    因内存表清空而 100% 还原不了。

    与「复用表不落盘」那条取舍的关系：它指的是
    **不新增落盘**。这里读的是事件库里**本来就有**的 `items[].original`
    （日志含脱敏明文是产品既定行为），不产生任何新的磁盘写入，
    所以不与该取舍冲突。「引擎重启后历史占位符不可还原」那句
    自 0.1.12 起不再成立，已同步改文档。

    安全保证：
    - 凭据类（API_KEY/TOKEN/SECRET/JWT/ACCESS_KEY/CONNSTR/PRIVATE_KEY）在库里
      本来就只有 digest+preview、没有 original，双重过滤后绝不会被预热；
    - 只读，不写库；
    - **数据目录严格隔离**：设了 LLM_SHIELD_DATA_DIR 就只认该目录，
      库不存在就什么都不预热。0.1.12 曾在该目录无库时静默回落
      %APPDATA%\\Maskit，导致隔离测试实例把用户生产库的真实 PII
      （实测 420 条，含身份证/银行卡/手机号）载入内存——违反「隔离实例绝不读生产库」这条约定。
    """
    try:
        import sqlite3
        db_path = _events_db_path()
        now = time.time()
        if not os.path.isfile(db_path):
            with _DB_SYNC_LOCK:
                _DB_SYNC_STATE["enabled"] = True
                _DB_SYNC_STATE["db_path"] = db_path
                _DB_SYNC_STATE["last_id"] = 0
                _DB_SYNC_STATE["last_sync_at"] = now
            return

        cutoff = now - 48 * 3600  # 恢复最近 48 小时内的映射
        # LIMIT 兜底：重度使用下 48h 可能有几万条事件，逐条 json.loads 会把
        # 引擎启动拖慢。倒序取最近的 _WARMUP_MAX_EVENTS 条足够覆盖活跃会话，
        # 而复用表本来就有 _RECENT_MAX 上限，多读也留不住。
        # 注意：sqlite3 的 with 只管事务不关连接，句柄不释放会锁住数据目录
        # （Windows 下隔离测试实例 cleanup 直接 PermissionError）。
        conn = sqlite3.connect(db_path, timeout=5)
        try:
            rows = conn.execute(
                "SELECT id, payload FROM events WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                (cutoff, _WARMUP_MAX_EVENTS),
            ).fetchall()
            if rows:
                max_id = int(rows[0][0])
            else:
                mrow = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
                max_id = int((mrow[0] if mrow else 0) or 0)
        finally:
            conn.close()

        # 先按「最新事件优先」收集（rows 为 id 倒序），同一原文只留最新 token：
        # 旧 token 直接不登记，天然不产生 REV/后缀索引孤儿。
        seen_orig = set()
        collected = []
        issued = set()
        for _row_id, payload_str in rows:
            try:
                p = json.loads(payload_str)
                for it in p.get("items", []) or []:
                    tok = it.get("tok")
                    orig = it.get("original")
                    label = it.get("label") or ""
                    if not tok or not _PLACEHOLDER_RX.match(tok):
                        continue
                    # 签发台账先登记：凭据类在库里没有 original（只有 digest+preview），
                    # 会被下面的映射恢复过滤掉，但它同样是「本机签发过」的后缀——
                    # 不登记的话，凭据类一旦映射丢失就会被误判成「外来占位符」，
                    # 恰好把最该告警的那一类静默掉。
                    sfx = _token_suffix(tok)
                    if sfx:
                        issued.add(sfx)
                    if not orig or is_credential(label) or _PLACEHOLDER_RX.match(orig):
                        continue
                    if orig in seen_orig:
                        continue
                    seen_orig.add(orig)
                    collected.append((tok, orig, label))
            except Exception:
                pass
        # 再按时间正序（旧→新）写入：所有条目的 ts 都是同一个 now，_prune_recent
        # 超容量时的稳定排序按插入序删——正序插入保证先删**最旧**映射。
        # 曾按倒序直接写入：恢复 >2000 条时反而把最新的映射先删掉，重启后
        # 活跃会话最需要的占位符还原命中率倒挂（审计 P2）。
        with _STATE_LOCK:
            for sfx in issued:
                _note_issued_suffix(sfx)
            for tok, orig, label in reversed(collected):
                _RECENT_FWD[orig] = [tok, label, now]
                _RECENT_REV[tok] = [orig, label, now]
                _suffix_index_add(tok)
        with _DB_SYNC_LOCK:
            _DB_SYNC_STATE["enabled"] = True
            _DB_SYNC_STATE["db_path"] = db_path
            _DB_SYNC_STATE["last_id"] = max_id
            _DB_SYNC_STATE["last_sync_at"] = now
        count = len(collected)
        if count > 0:
            _prune_recent(now)
            _log(f"[shield-warmup] 从本地事件库预热 {count} 条占位符映射"
                 f"（复用表现有 {len(_RECENT_REV)} 条）")
    except Exception as e:
        _log(f"[shield-warmup] 预热映射失败 (静默跳过): {e}")


def _recall_token(orig, label):
    """取该原文的占位符：TTL 内复用旧的，否则新建并登记。

    整体持 `_STATE_LOCK`：本函数是**签发占位符的唯一入口**，内部「查后缀占用 →
    生成 token → 登记三张表」是多步序列，不原子会让两个线程签出同一后缀。
    """
    with _STATE_LOCK:
        return _recall_token_locked(orig, label)


def _recall_token_locked(orig, label):
    """`_recall_token` 的实体；调用方必须已持 `_STATE_LOCK`。"""
    tables = _tables()
    # 安全防套娃：如果 orig 自身就是占位符，严禁为其分配新 token！
    if isinstance(orig, str) and _PLACEHOLDER_RX.match(orig):
        # 尝试反查其真实明文
        rec = tables.rev.get(orig) or tables.cw_rev.get(orig)
        if rec and not _PLACEHOLDER_RX.match(rec[0]):
            orig = rec[0]
            label = rec[1] or label
        else:
            # 查不到真实明文，直接原样返回自身，绝不套娃生成新占位符
            return orig

    # 自定义敏感词优先使用稳定永久映射
    perm_token = tables.cw_fwd.get(orig)
    if perm_token:
        _touch_recent(perm_token, orig)
        _suffix_index_add(perm_token)
        return perm_token

    now = time.time()
    hit = tables.fwd.get(orig)
    if hit and (_is_custom_word_orig(orig) or now - hit[2] <= _recent_ttl()):
        hit[2] = now
        rev = tables.rev.get(hit[0])
        if rev:
            rev[2] = now
        # 幂等补登记：复用表里可能因预热撞车而没进索引（见 _suffix_index_add）
        _suffix_index_add(hit[0])
        return hit[0]
    token = _new_token(label)
    # 旧映射已过期：注销旧 token 的 REV / 后缀索引再覆盖 FWD。
    # 不注销的话旧条目成孤儿——_prune_recent 只扫 FWD 的值发现待删 token，
    # REV / _RECENT_SUFFIX 里的旧条目两个清理路径都碰不到，长驻进程缓慢泄漏。
    prev = tables.fwd.get(orig)
    if prev and prev[0] != token:
        tables.rev.pop(prev[0], None)
        _suffix_index_del(prev[0])
    tables.fwd[orig] = [token, label, now]
    tables.rev[token] = [orig, label, now]
    _suffix_index_add(token)
    _prune_recent_throttled(now)
    return token


def _remember(fwd, labels, orig, label):
    """登记原文→占位符映射；返回 True 表示沿用了复用表里的旧 token。

    返回值只用于诊断（MASK 事件的 `suffix_reused`）：沿用旧 token 说明占位符
    后缀与前缀都没变，上游按前缀做的 Prompt Cache 仍有机会命中；本次全新签发
    则意味着缓存必然从这个位置起失效。
    """
    if orig not in fwd:
        tables = _tables()
        perm_token = tables.cw_fwd.get(orig)
        if perm_token:
            fwd[orig] = perm_token
            labels[orig] = label
            _touch_recent(perm_token, orig)
            _known_add(orig, perm_token, label)
            return True
        hit = tables.fwd.get(orig)
        reused = bool(hit) and (_is_custom_word_orig(orig) or time.time() - hit[2] <= _recent_ttl())
        fwd[orig] = _recall_token(orig, label)
        labels[orig] = label
        # 登记到 known：这个值从今以后**任何位置**出现都要遮（见 `_KNOWN_*` 注释）。
        # 凭据类/短值会被 `_known_add` 自己挡掉，这里不用判。
        _known_add(orig, fwd[orig], label)
        return reused
    return False


# 按长度降序的敏感词表（长词优先匹配，保证同一位置长词先命中）。
# 唯一消费者是 _custom_words_plan，而它只在执行计划缓存未命中时才会走到这里，
# 所以下面的排序不进 mask 热路径。
_CUSTOM_WORDS_SORTED = ()


def _sorted_custom_words():
    """CUSTOM_WORDS 按词长降序的元组（长词优先）。

    ⚠️ 本函数**遍历** `CUSTOM_WORDS`。生产路径一律「整体换对象」发布该变量
    （见 `_maybe_reload`），遍历时不会被并发改写；而直接就地 `clear()/update()`
    一旦与并发脱敏同时发生就会抛 `RuntimeError: dictionary changed size during
    iteration`（实测）。测试里改词表请直接赋新 dict。
    """
    return tuple(sorted(CUSTOM_WORDS.items(), key=lambda kv: len(kv[0]), reverse=True))


def _refresh_custom_words_sorted():
    """显式重建排序词表（热重载与测试直改词表后调用，用于预热）。"""
    global _CUSTOM_WORDS_SORTED
    with _STATE_LOCK:
        _CUSTOM_WORDS_SORTED = _sorted_custom_words()
    # 重建映射必须在**释放** `_STATE_LOCK` 之后调（锁序：_SYNC_LOCK → _STATE_LOCK）。
    _sync_custom_word_mappings()


def _custom_words_sorted():
    """取排序词表；**内容**变了才重建。

    曾只比长度（`len(cache) != len(CUSTOM_WORDS)`）：等长换词——例如把
    {张三, 李四} 换成 {密, 王五}——长度不变就不重建，于是继续沿用旧词表，
    新词不生效、旧词继续命中；现象还随用例/请求顺序漂移（曾让单字边界用例随机失败）。

    生产路径 reload_config 会显式重建，但把正确性寄托在「每个调用方都记得刷新」上
    太脆——任何绕过 reload 直改 CUSTOM_WORDS 的路径（主要是测试）都会中招。
    这里改成比内容，谁改词表都自动正确，不再依赖调用方纪律。
    """
    global _CUSTOM_WORDS_SORTED
    cur = _sorted_custom_words()
    # 比较与赋值必须原子：两个线程同时发现内容变了会各自发布一代，先发布的那代
    # 可能随即被覆盖，而 `_sync_custom_word_mappings` 已经按它登记过映射。
    with _STATE_LOCK:
        changed = cur != _CUSTOM_WORDS_SORTED
        if changed:
            _CUSTOM_WORDS_SORTED = cur
        out = _CUSTOM_WORDS_SORTED
    # 重建映射在锁外调（它自己先拿 `_SYNC_LOCK` 再拿 `_STATE_LOCK`，不能反过来）。
    if changed:
        _sync_custom_word_mappings()
    return out


# 凭据的「结构前缀」——这部分不是秘密，是各家公开的格式标记（sk-proj- 就是
# OpenAI 项目密钥，ghp_ 就是 GitHub PAT）。原样显示零风险，却是排查时最有用的信息。
_CRED_PREFIX_RX = re.compile(
    r"^(?:sk-proj-|sk-ant-[a-z0-9]{2,10}-|sk-|gh[pousr]_|github_pat_|AIza|AKIA|ASIA"
    r"|AKID|LTAI|xox[baprs]-|[sr]k_(?:live|test)_|cli_|ding|eyJ)"
)
# 机器生成的高熵凭据：给「前缀 + 末 4 位」足够定位是哪一把，剩余熵仍在天文数字级。
# 人选的低熵口令（SECRET/CONNSTR）不在此列——一个 10 位口令露首尾就等于露了大半。
_HIGH_ENTROPY_LABELS = {"API_KEY", "ACCESS_KEY", "TOKEN", "JWT"}


def _cred_preview(orig, label):
    """凭据预览：可识别，不可用。

    产品红线是「日志被人拿走也拿不到你的 key」，但一律打成 **** 走到了另一个极端——
    用户看到告警却不知道是哪一把泄露了，没法去吊销，安全能力等于零。
    折中按凭据类型分档：

      PRIVATE_KEY  只给密钥类型（RSA/EC/OPENSSH）。私钥任何一段都不能露。
      高熵凭据      结构前缀 + 末 4 位。前缀是公开格式标记，末 4 位与各家控制台
                   列表里的显示方式一致（GitHub/Stripe/AWS 都这么做），够你对上号。
      低熵口令      一个字符都不给，只给长度。数据库密码常常只有 8-12 位，
                   露首尾就是露大半。靠 digest 做同一性比对。

    精确定位始终可以用 digest（sha256 前 16 位）：本地对你手上的 key 算一次
    sha256 一比就知道是不是它，而 digest 本身不可逆。
    """
    s = str(orig or "")
    n = len(s)
    if label == "PRIVATE_KEY":
        m = re.search(r"BEGIN (?:(RSA|EC|DSA|OPENSSH|PGP) )?PRIVATE KEY", s)
        kind = (m.group(1) if m and m.group(1) else "PEM") if m else "PEM"
        return f"<{kind} 私钥 {n} 字节>"
    if label in _HIGH_ENTROPY_LABELS and n >= 20:
        m = _CRED_PREFIX_RX.match(s)
        head = m.group(0) if m else s[:4]
        return f"{head}…{s[-4:]}"
    # 低熵口令 / 太短的凭据：不给任何字符
    return f"<{label} {n} 位>"


def _preview(orig, label):
    """生成脱敏预览：凭据类不泄露可用信息，其他类型保留少量上下文。"""
    if is_credential(label):
        return _cred_preview(orig, label)
    n = len(orig)
    if n <= 2:
        return orig[0] + "*" if n else ""
    if n <= 5:
        return orig[0] + "*" * (n - 1)
    if n <= 12:
        return orig[:1] + "*" * (n - 2) + orig[-1:]
    return orig[:2] + "**" + orig[-2:]


def _cred_digest(orig):
    """凭据的不可逆摘要（sha256 前 16 位）：日志/导出里可做同一性对照，不落明文。"""
    try:
        return hashlib.sha256(str(orig).encode("utf-8")).hexdigest()[:16]
    except Exception:
        return ""


def _redact_credentials(text):
    """把文本里所有凭据形态的值抹成 [REDACTED]（日志 dialog/preview 落库前清洗）。

    还原后的响应文本可能复述了模型见到的 api_key/token 原文，直接进事件库等于
    凭据明文落盘。这里用内置凭据规则 + 用户前缀规则过一遍，命中即抹掉。
    """
    if not isinstance(text, str) or not text:
        return text
    try:
        for rx, label, _g in RULES:
            if is_credential(label):
                text = rx.sub("[REDACTED]", text)
        pref = _prefix_secret_regex()
        if pref:
            text = pref.sub("[REDACTED]", text)
    except Exception:
        pass
    return text


def _redact_session_credentials(text, s):
    """把**本会话脱敏过的凭据原文**从文本里精确抹掉（与 `_redact_credentials` 互补）。

    `_redact_credentials` 只按「凭据形态」跑正则，防的是「用户自己贴的、本会话没
    脱敏过的凭据」。它防不住另一种：还原后的响应里模型**只复述了值本身**——
    CONNSTR 的规则要求完整 `scheme://user:pass@host`，PRIVATE_KEY 要求 PEM 头，
    裸值都不命中形态正则，于是明文跟着 resp_dialog / resp_preview 落进 SQLite。

    引擎本来就知道原文（`s["fwd"]` 的 key 就是原文），所以这里做精确串替换。

    长度下限 `_MIN_SCRUB_LEN`：内置规则里最短的凭据捕获是 CONNSTR 的 `{4,}`，自定义
    前缀规则要求前缀后至少 8 位，SECRET 是 6-64——即**任何真实凭据原文都不会短于 4**。
    更短的只可能是「用户把 1-3 字符短词放进凭据类分类」这种配置，无法安全定位，
    整段不下发（见下方取舍说明）。
    """
    if not isinstance(text, str) or not text:
        return text
    try:
        labels = s.get("labels") or {}
        unsafe_short = False
        # 收集所有已知凭据原文：
        # 1. 本会话请求阶段自身脱敏的凭据（s["fwd"]）
        # 2. 跨请求从 _RECENT_REV 还原出来的历史凭据（s["restored_tokens"]）
        candidate_origs = set()
        for orig in (s.get("fwd") or {}):
            if is_credential(labels.get(orig, "")):
                candidate_origs.add(orig)
        for tok in (s.get("restored_tokens") or set()):
            rec = _RECENT_REV.get(tok)
            if rec and len(rec) >= 2:
                orig, label = rec[0], rec[1]
                if is_credential(label) and orig:
                    candidate_origs.add(orig)

        for orig in candidate_origs:
            if orig not in text:
                continue
            if len(orig) < _MIN_SCRUB_LEN:
                unsafe_short = True
                continue
            text = text.replace(orig, "[REDACTED]")
        if unsafe_short:
            # 1-3 字符的原文无法安全定位：全局替换会把整段文本打成筛子（每个 "id"
            # 都变 [REDACTED]）。内置规则里最短的凭据捕获是 CONNSTR 的 {4,}、自定义
            # 前缀要求前缀后 ≥8 位，所以走到这里只可能是「用户把 1-3 字符的短词放进
            # 了凭据类分类」这种配置。与 `_scrub_legacy_event` 同一取舍：拿不准就整段
            # 不下发——放行原文是最坏结果。
            return "[REDACTED]"
    except Exception:
        pass
    return text


def _label_for_orig(s, orig):
    return s.get("labels", {}).get(orig, "")


def _host_matches(host, domain):
    host = (host or "").lower().rstrip(".")
    domain = (domain or "").lower().rstrip(".")
    return bool(domain) and (host == domain or host.endswith("." + domain))


def _path_matches(path, prefix):
    path = (path or "").split("?", 1)[0]
    prefix = prefix or ""
    return bool(prefix) and (path == prefix or path.startswith(prefix.rstrip("/") + "/"))


def is_target(host, path):
    if not any(_path_matches(path, p) for p in API_PATHS):
        return False
    for d in TARGET_DOMAINS:
        if _host_matches(host, d) and not any(_host_matches(host, off) for off in DOMAINS_DISABLED):
            return True
    return False


# ========== 反向代理路由 ==========

def _parse_upstream_target(target):
    """'https://api.openai.com' -> ('api.openai.com', 443, 'https', '', '')
    'https://api.example.com/v1?api-version=2024-02-15' -> (host, 443, 'https', '/v1', 'api-version=2024-02-15')

    target 带路径时（如 /v1、/zen/go/v1），透传层（panel）会拼回路径前缀；
    这里同样返回 path_prefix 与 query_prefix，反向代理路由转发时拼回，
    保证 Azure OpenAI、Gemini 或带版本号的上游 query 参数不丢失。
    """
    parsed = urlparse(target)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scheme = parsed.scheme or "https"
    path_prefix = parsed.path.rstrip("/")
    query_prefix = parsed.query or ""
    return host, port, scheme, path_prefix, query_prefix


def _merge_path_and_query(path_prefix, target_query, client_path):
    """合并上游 target 前缀/query 与客户端请求路径/query，保证 api-version 等参数绝不丢失。"""
    if "?" in (client_path or ""):
        client_pure, client_q = client_path.split("?", 1)
    else:
        client_pure, client_q = client_path or "", ""

    if path_prefix:
        merged_path = path_prefix + (client_pure if client_pure.startswith("/") else "/" + client_pure)
    else:
        merged_path = client_pure or "/"

    queries = [q for q in (target_query, client_q) if q]
    merged_q = "&".join(queries)
    return merged_path + ("?" + merged_q if merged_q else "")


def _extract_conn_port(sock):
    if not sock:
        return None
    try:
        if isinstance(sock, (list, tuple)) and len(sock) >= 2:
            return int(sock[1])
        port = getattr(sock, "port", None)
        if port is not None:
            return int(port)
        text = str(sock)
        if ":" in text:
            return int(text.rsplit(":", 1)[1])
    except Exception:
        return None
    return None


def _sock_port(conn, allow_address_fallback=True):
    """提取 mitmproxy 连接对象本地监听端口。

    优先读取 `sockname` 与 `proxy_mode.listen_port`；`allow_address_fallback=False`
    用于 `tls_clienthello`（mitmproxy 12 中 `client.address` 为 peername 远端端口）。
    """
    if not conn:
        return None
    sock = getattr(conn, "sockname", None)
    if callable(sock):
        try:
            sock = sock()
        except Exception:
            sock = None
    port = _extract_conn_port(sock)
    if port is not None:
        return port
    try:
        pm = getattr(conn, "proxy_mode", None)
        lp = getattr(pm, "listen_port", None)
        val = lp() if callable(lp) else lp
        if isinstance(val, int) and val > 0:
            return val
    except Exception:
        pass
    if allow_address_fallback:
        addr = getattr(conn, "address", None)
        if callable(addr):
            try:
                addr = addr()
            except Exception:
                addr = None
        return _extract_conn_port(addr)
    return None


def _listener_port(flow):
    """获取 mitmproxy 本地监听端口（用于多端口模式路由）。"""
    return _sock_port(getattr(flow, "client_conn", None), allow_address_fallback=True)


def _active_mitm_hosts_for_port(listener_port):
    """Subscription TLS policy belongs only to its dedicated child process."""
    if not _SUBSCRIPTION_SIDECAR:
        return None
    return subscription_mitm_hosts(SUBSCRIPTION_PROXY)


def _is_subscription_flow(flow):
    """The dedicated process, not a shared main listener, owns subscription requests."""
    return _SUBSCRIPTION_SIDECAR


def _is_flow_intercepted(flow, host, path):
    """判断响应钩子中的 flow 是否属于本代理拦截范围（请求与响应共用单源判据）。"""
    if getattr(flow, "metadata", None) and flow.metadata.get("shield_subscription_profile"):
        return True
    if _SUBSCRIPTION_SIDECAR:
        return False
    if CAPTURE_MODE == "reverse":
        return True
    return is_target(host, path)


def _match_upstream_by_port(port):
    """多端口模式：按入站端口匹配 upstream。"""
    if not port:
        return None
    for up in UPSTREAMS:
        if int(up.get("port") or 0) == port:
            return up
    return None


def _match_upstream(path):
    """单端口前缀模式：按请求路径前缀匹配反向代理 upstream。
    返回 (upstream_dict, stripped_path) 或 (None, path)。
    base_path=/openai, 请求 /openai/v1/chat/completions?api-version=1 -> 剩余 /v1/chat/completions?api-version=1
    """
    clean = (path or "").split("?", 1)[0]
    query = ("?" + (path or "").split("?", 1)[1]) if "?" in (path or "") else ""
    for up in UPSTREAMS:
        base = (up.get("base_path") or "").rstrip("/")
        if not base:
            continue
        if clean == base:
            return up, "/" + query
        if clean.startswith(base + "/"):
            return up, (clean[len(base):] or "/") + query
    return None, path


def _upstream_path_ok(upstream, stripped_path, final_path=None):
    """检查路径是否在该 upstream 的 paths 白名单。

    target 带路径前缀时（如 /v1），白名单命中最终路径（带前缀）或剥前缀后的
    路径任一即可——上游配置的 paths 是 API 真实路径（如 /v1/chat/completions）。
    """
    paths = upstream.get("paths") or API_PATHS
    candidates = [final_path, stripped_path] if final_path else [stripped_path]
    for cand in candidates:
        sp = (cand or "").split("?", 1)[0]
        if any(_path_matches(sp, p) for p in paths):
            return True
    return False


def apply_reverse_routing(flow):
    """反向代理模式路由。优先多端口（按入站端口），回退单端口前缀（按 base_path）。
    多端口模式：客户端 base_url=http://127.0.0.1:<port>，不剥前缀，直接转发。
    单端口模式：客户端 base_url=http://127.0.0.1:5802/<base_path>，剥前缀后转发。
    返回 (matched_upstream_or_None, final_path)。未匹配时不动 flow。
    """
    path = getattr(flow.request, "path", "") or ""
    # 1. 多端口模式：按入站端口匹配
    port = _listener_port(flow)
    up = _match_upstream_by_port(port)
    if up:
        # C1 接管：takeover=true 时改写到 sidecar，跳过原上游直连
        takeover_final = _c1_apply_takeover(flow, up, path)
        if takeover_final is not None:
            try:
                flow.request.path = takeover_final
            except Exception:
                pass
            return up, takeover_final
        host, up_port, scheme, path_prefix, query_prefix = _parse_upstream_target(up["target"])
        try:
            flow.request.host = host
            flow.request.port = up_port
            flow.request.scheme = scheme
            flow.request.headers["Host"] = host
        except Exception:
            pass
        final = _merge_path_and_query(path_prefix, query_prefix, path)
        try:
            flow.request.path = final
        except Exception:
            pass
        return up, final
    # 2. 单端口前缀模式回退：按 base_path 匹配并剥前缀
    up, stripped = _match_upstream(path)
    if not up:
        return None, path
    # C1 接管（单端口模式）：stripped 已去掉 base_path，前缀由 sidecar 头里的 origin 补
    takeover_final = _c1_apply_takeover(flow, up, stripped)
    if takeover_final is not None:
        try:
            flow.request.path = takeover_final
        except Exception:
            pass
        return up, takeover_final
    host, up_port, scheme, path_prefix, query_prefix = _parse_upstream_target(up["target"])
    try:
        flow.request.host = host
        flow.request.port = up_port
        flow.request.scheme = scheme
        flow.request.headers["Host"] = host
        flow.request.path = stripped
    except Exception:
        # 测试用 SimpleNamespace 可能没有可写属性，退回只改 path
        try:
            flow.request.path = stripped
        except Exception:
            pass
    final = _merge_path_and_query(path_prefix, query_prefix, stripped)
    try:
        flow.request.path = final
    except Exception:
        pass
    return up, final


# 注入请求头的占位符形态：**整个值**就是 <...>（可带 Bearer 前缀）。
# 只匹配「整体就是占位符」，不做子串匹配——真实 header 值（application/json、
# 真 key、URL）里不会整值长这样，所以不会误伤正常配置。
_EXTRA_HEADER_PLACEHOLDER_RX = re.compile(r"^\s*(?:Bearer\s+)?<[^<>]{1,64}>\s*$", re.IGNORECASE)

# 凭据类请求头：语义就是「承载身份凭据」，一律禁止通过 extra_headers 注入。
#
# 为什么单列一份名单：Maskit 的定位是**只配 URL 的透明转发网关**，凭据归客户端所有
# （Claude Code / Cursor 等都会自带）。在这个字段里填凭据没有任何正当场景，只会把
# 客户端自带的真 key 覆盖成配置里的值——填错就是必然 401，而用户从上游看到的只有
# 「无效的令牌」，根本联想不到是自己的配置造成的（实测 anyrouter 中转站报障即此因）。
#
# 与凭据无关的协议头不受影响，例如 anthropic-version、anthropic-beta
# （实测 claude-sonnet-4-5 必须带 anthropic-beta: context-1m-2025-08-07 才能用 1M 上下文）。
#
# 比对方式：头名转小写后精确匹配（HTTP 头名大小写不敏感），不做子串匹配，
# 所以 x-api-key-version 这类自造头不会被误伤。
_CREDENTIAL_HEADER_NAMES = frozenset({
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "apikey",
    "x-goog-api-key",
    "x-auth-token",
    "x-access-token",
    "x-token",
    "x-session-token",
    "private-token",
    "x-gitlab-token",
    "x-github-token",
    "x-amz-security-token",
    "x-amz-credential",
    "x-client-secret",
    "client-secret",
})

# 同一 (客户端, 头名) 只告警一次，避免每个请求刷一行日志；config reload 时清空。
_EXTRA_HEADER_SKIP_WARNED = set()


def _apply_extra_headers(flow, upstream):
    """按 upstream 配置注入静态请求头（extra_headers）。

    场景：上游要求某个**与凭据无关**的协议头，但客户端根本不发
    （典型：anthropic-beta: context-1m-2025-08-07），在转发前注入。
    仅 reverse 模式（客户端流量必经本钩子）；值含敏感信息只进内存配置，不落日志。

    **三类值一律跳过注入**：

      1. 凭据头（authorization / x-api-key / cookie …，见 `_CREDENTIAL_HEADER_NAMES`）：
         凭据属于客户端，Maskit 只做 URL 转发。在这里填凭据只会覆盖客户端自带的真 key，
         换回一个必然 401——而上游报的只是「无效的令牌」，用户看不出是自己配置造成的。
      2. 占位符值（整个值就是 `<...>`，可带 Bearer 前缀，如 `<YOUR_API_KEY>`）：
         永远不可能是真实凭据，注入等于用一个假 key 顶掉真 key。
      3. 空值：空字符串不是凭据，注入等于把客户端的头清掉，比不注入更糟。

    三者都跳过之后，请求退回「客户端自带凭据」的正常路径：用户即使没填也不会挂，
    真要注入的协议头照常按真实值覆盖。
    """
    try:
        extra = (upstream or {}).get("extra_headers") or {}
        if not isinstance(extra, dict) or not extra:
            return
        up_name = str((upstream or {}).get("name") or "")
        for key, value in extra.items():
            k = str(key or "").strip()
            if not k:
                continue
            v = str(value)
            if k.lower() in _CREDENTIAL_HEADER_NAMES:
                if (up_name, k) not in _EXTRA_HEADER_SKIP_WARNED:
                    _EXTRA_HEADER_SKIP_WARNED.add((up_name, k))
                    _log(f"[mask] 客户端「{up_name}」的注入请求头 {k} 属于凭据头，已跳过注入"
                         f"（凭据请配在客户端里，Maskit 只做透明转发；"
                         f"此处填凭据会覆盖客户端自带的真凭据并导致上游 401）")
                continue
            if not v.strip() or _EXTRA_HEADER_PLACEHOLDER_RX.match(v):
                if (up_name, k) not in _EXTRA_HEADER_SKIP_WARNED:
                    _EXTRA_HEADER_SKIP_WARNED.add((up_name, k))
                    why = "值为空" if not v.strip() else f"仍是占位符 {v}"
                    _log(f"[mask] 客户端「{up_name}」的注入请求头 {k} {why}，已跳过注入"
                         f"（请在设置页填入真实值或删除该行；跳过不会影响客户端自带的凭据）")
                continue
            try:
                flow.request.headers[k] = v
            except Exception:
                pass
    except Exception:
        pass


def _apply_egress_proxy(flow, upstream):
    """按 upstream 配置决定本次转发是否经由出口代理（Shield → 上游方向）。

    机制：mitmproxy 的 `flow.server_conn.via` 是**按连接**的上游代理指定，
    `make_server_connection()` 建连时读取（本项目用 `connection_strategy=lazy`，
    连接在 request 钩子之后才建，时机正好）。因此同一个 mitmdump 进程里可以
    「境内中转直连 + 境外官方 API 走代理」并存，不必像环境变量方案那样一刀切。

    **必须在 request() 里所有 return 分支之前调用**：`/v1/models`、健康检查这类
    「路由命中但不脱敏、提前 return」的请求同样要走代理，漏掉就会直连境外上游，
    表现为「聊天能用但客户端初始化失败」这种极难归因的半残状态。

    实测注意：即便目标是明文 http，mitmproxy 也通过 CONNECT 隧道走代理，
    所以上游代理必须支持 CONNECT（Clash/v2ray 的 http 端口都支持）。
    仅 reverse 模式生效；explicit 模式另有 `--mode upstream:` 机制，不在此处理。
    """
    if not EGRESS_PROXY or not isinstance(upstream, dict) or not upstream.get("use_proxy"):
        return
    # takeover 模式：出口代理由 sidecar 处理，mitmproxy 只需直连本地 sidecar
    if upstream.get("takeover") and _C1_SIDECAR is not None and _C1_SIDECAR.is_running:
        return
    try:
        flow.server_conn.via = EGRESS_PROXY
        flow.metadata["shield_via_proxy"] = True
    except Exception as e:
        # 设不上就照常直连，绝不因此打断转发；但要留痕，否则「代理没生效」无从发现
        _log(f"[egress] 设置出口代理失败 {EGRESS_PROXY}: {type(e).__name__}: {e}")


def _target_miss_reason(host, path):
    path_ok = any(_path_matches(path, p) for p in API_PATHS)
    domain_ok = any(_host_matches(host, d) for d in TARGET_DOMAINS)
    disabled = any(_host_matches(host, off) for off in DOMAINS_DISABLED)
    if disabled:
        return "domain_disabled"
    if not domain_ok:
        return "host_not_configured"
    if not path_ok:
        return "path_not_configured"
    return ""


# 无请求体的方法：直接转发（/v1/models 之类）
_READONLY_METHODS = {"GET", "HEAD", "OPTIONS"}

# ── WebSocket（OpenAI Responses）────────────────────────────────────────────
# WS 的“请求”是逐帧的，不能复用 HTTP 的 request/response 生命周期。这里只保存
# 连接级记账；真正的文本映射仍在 sessions[conn_sid] 里，所以 mask_body /
# _restore_sse_data / NER / 出口复检全部走既有路径，没有第二套脱敏实现。
_WS_CONNS: dict[str, _wsproto.WsConnection] = {}
_WS_LOCK = threading.RLock()
_WS_MAX_CONNECTIONS = max(1, min(512, _env_int("MASKIT_WS_MAX_CONNECTIONS", 64)))
# 连接静默上限：正常长生成会持续有帧；12 小时是“连接已死但 TCP 未断”的硬回收线。
_WS_MAX_IDLE_S = max(60, _env_int("MASKIT_WS_IDLE_S", 12 * 3600))
_WS_MAX_TURNS = max(1, min(1024, _env_int("MASKIT_WS_MAX_TURNS", 256)))
# _restore_sse_data 的 final_prefixes=None 表示“全部通道收尾”；空元组不会匹配
# 任何通道。WS 里统一传一个永不匹配的前缀，语义更明确，也避免以后误改成 None。
_WS_NO_FINAL_PREFIXES = ("\x00maskit-ws-no-final",)
# 服务端方向坏帧「丢帧 + 注入 error + 记事件」的次数上限。超过后只丢帧不再注入：
# 上游把整条流换成二进制时每帧都注入 error，会在客户端堆出几十条错误事件。
_WS_MAX_DROP_EVENTS = max(1, min(32, _env_int("MASKIT_WS_MAX_DROP_EVENTS", 3)))
# 额外的 WS 端点后缀（逗号分隔）。`_ws_mode_for_path` 收紧后只认 `/v1/responses`
# 与裸 `/responses`；自建中转若用别的形态（如 `/openai/responses`）在这里补。
_WS_EXTRA_PATHS = tuple(
    p.strip().rstrip("/") for p in (os.environ.get("MASKIT_WS_EXTRA_PATHS", "") or "").split(",")
    if p.strip()
)

# GET 轮询（Responses background / Assistants / Batch / Files）资源 ID → 会话。
# 只登记“可能被再次 GET”的资源，且只保存 ID 与 sid；不保存正文。
# 第三元是**来源指纹**（见 `_poll_client_fp`）：命中资源 ID 还不算，必须是同一个
# 来源（IP + 上游凭据 + UA）才允许把占位符还原成明文。
_POLL_SESSIONS: "collections.OrderedDict[str, tuple]" = collections.OrderedDict()
_POLL_LOCK = threading.RLock()
_POLL_MAX = max(32, min(4096, _env_int("MASKIT_POLL_MAX", 512)))
_POLL_TTL = max(60, _env_int("MASKIT_POLL_TTL_S", 24 * 3600))
_POLL_PATH_PREFIXES = ("/v1/responses", "/v1/batches", "/v1/files",
                       "/v1/threads", "/v1/vector_stores")
# 轮询映射的来源校验开关：`strict`（默认，来源不一致就不还原）或 `loose`（旧行为，
# 只按资源 ID 命中即还原）。loose 会让同机共用同一个上游 key 的另一个应用拿到别人
# 会话的明文，只在确认「这台机器上只有一个应用用这把 key」时才设。
_POLL_BIND = (os.environ.get("MASKIT_POLL_BIND", "strict") or "strict").strip().lower()
# LLM 请求体特征键（判断一个 POST 是否值得走脱敏管线）。
# 前 6 个是 OpenAI/Anthropic/Gemini/Responses/Ollama 的标准键；后面几个来自实测漏检：
# Cohere v1 chat 用 message（单数）、Bedrock Titan 用 inputText、讯飞星火用 payload、
# HuggingFace Inference 用 inputs —— 都不在原名单里，整包原文透传
# （SHIELD-SHAPE-WHITELIST-001）。名单只是快速路径，真正的兜底见 request() 里
# 「已配置上游 + fail_closed 一律脱敏」的分支：白名单追不上新协议，不能只靠它。
_LLM_BODY_KEYS = (
    "messages", "prompt", "input", "instructions", "system", "contents",
    "message", "inputText", "inputs", "payload", "chat_history", "query",
    "documents",
)


_NO_BODY = object()          # 哨兵：区分"没传 body"与"解析结果就是 None/False"


def _has_llm_body_keys(body):
    """判断 JSON dict 是否符合标准 LLM 请求形态（含 CCPA 外层 `request` 信封）。"""
    if not isinstance(body, dict):
        return False
    if any(k in body for k in _LLM_BODY_KEYS):
        return True
    inner = body.get("request")
    return isinstance(inner, dict) and any(k in inner for k in _LLM_BODY_KEYS)


def _is_ccpa_request_envelope(obj):
    """Control fields are opaque only in the actual wrapped contents request."""
    return (isinstance(obj, dict) and isinstance(obj.get("request"), dict)
            and isinstance(obj["request"].get("contents"), list)
            and any(k in obj for k in ("project", "requestId", "requestType", "userAgent")))


def _ccpa_inner(body):
    """解包 CCPA 请求内层 `request` 字典；非 CCPA 形态返回原对象。"""
    if isinstance(body, dict) and isinstance(body.get("request"), dict):
        return body["request"]
    return body


def _candidates_of(data):
    """安全提取 Gemini / CCPA `candidates` 数组（兼容顶层或 `response` 信封内）。"""
    if not isinstance(data, dict):
        return []
    c = data.get("candidates")
    if isinstance(c, list):
        return c
    resp = data.get("response")
    if isinstance(resp, dict):
        rc = resp.get("candidates")
        if isinstance(rc, list):
            return rc
    return []


def _looks_like_llm_request(flow, body=_NO_BODY):
    """请求体是否像 LLM 补全请求。用于放行非白名单路径上的非 LLM 调用。

    `body` 传入**已解析**的请求体时跳过解析：主管线在调用本函数之前已经解析过一次
    （`_load_json_pairs`），再解一次就是纯粹的重复开销 —— 实测 1MB 请求体
    `json.loads` 约 1.2ms，**在事件循环上是白付的**（B-3 的真实形态：不是"解析该不该
    下池"，而是"同一份 body 被解析了两遍"）。必须用哨兵而不是 `None` 作默认值：
    `json.loads("null")` 的合法结果就是 None，用它表意会把"解析成功但为 null"误判成
    "没传 body"。
    """
    ct = (flow.request.headers.get("content-type", "") or "").lower()
    if "json" not in ct:
        return False
    if body is _NO_BODY:
        try:
            raw = flow.request.content or b""
        except Exception:
            return True
        # 超大 body 不在事件循环上解析。闸门用 `AUDIT_PARSE_MAX`（2MB）而**不是**
        # 请求体积闸（32MB）：这条调用点在 32MB 闸门之前（未列入白名单的路径要先问
        # "像不像 LLM 请求"），拿 32MB 当闸等于放行"2~32MB 的 JSON 在循环上解析"
        # —— `json.loads` 在 1MB 级 JSON 上的实测约 90~95µs/KB（本机 3.13，
        # 见 scripts/bench_mask.py 的 parse 段），30MB 约 2.8s，正是 A-1/A-3 要
        # 消灭的冻结类。⚠️ 别拿它跟下面 29µs/KB（逐规则正则）、0.11ms/KB（三信号扫描）
        # 比大小：三者量的是**不同**的东西（解析 vs 单规则正则 vs 三信号正则）。
        # 返回 True 是**安全侧**默认：主管线随后按体积闸判定，非 LLM 形态在
        # fail_closed 下同样会脱敏，不会因这里返回 True 而放行原文。
        if len(raw) > AUDIT_PARSE_MAX:
            return True
        try:
            body = json.loads(raw)
        except Exception:
            return True  # 声明 JSON 却解析失败，交给主管线按 fail-closed 处理
    return _has_llm_body_keys(body)


def _emit_skip(host, method, path, reason, content_type="", source=None, force=False, upstream=""):
    """记录未脱敏/透传类事件。

    规则：
    - 已命中配置的客户端端口（upstream 非空）：每条都记，绝不去重 —— 用户要「过网关必有日志」
    - 未命中路由（no_reverse_route / not_target）：10s 去重，避免乱扫端口刷屏
    - force=True：强制记一条
    """
    global _skip_seen_last_purge
    clean_path = (path or "").split("?", 1)[0]
    src = dict(source or {})
    # 已配置客户端的流量：不去重
    hit_client = bool(upstream) or force
    dedupe = (not hit_client) and reason in {
        "no_reverse_route", "not_target", "host_not_configured", "path_not_configured",
    }
    key = (host, method, clean_path, reason)
    now = time.time()
    if dedupe:
        if now - _skip_seen.get(key, 0) < 10:
            return
        _skip_seen[key] = now
        if now - _skip_seen_last_purge > 30:
            stale = [k for k, ts in _skip_seen.items() if now - ts > 60]
            for k in stale:
                del _skip_seen[k]
            _skip_seen_last_purge = now
    _emit(
        "SKIP" if not hit_client else "PASS",
        host=host,
        method=method,
        path=clean_path,
        reason=reason,
        content_type=str(content_type or "")[:80],
        count=0,
        upstream=upstream or "",
        # 统一检测口径（§B1）：明确直通不是「0 命中」，要能与「扫了没命中」区分开。
        **inspection.report_for_skip(reason=reason, blocked=False),
        **src,
    )


def _body_preview(raw, limit=1200, total_len=None):
    """请求/响应体预览（截断、去空白）。绝不包含敏感原文。
    先截断再正则：2MB body 全文空白折叠曾耗时 23ms/请求，截断后只剩 limit 字符。
    截断前必须先存原长，否则折叠后算 len-text 会得到负数（曾显示 …(+N字) 负数）。

    `total_len`：调用方已经只给了**前缀**时，用真实总长计算 "+N字" 尾巴，
    避免显示成"前缀长度"（否则 4MB 响应的预览会写 …(+261344字) 这种假数字）。
    """
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    raw_len = len(text) if total_len is None else int(total_len)
    if raw_len > limit:
        text = re.sub(r"\s+", " ", text[:limit]).strip()
        return text + f"…(+{raw_len - limit}字)"
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _msg_text(content, skip_tool_results=False):
    """把 message.content（str 或 content blocks）抽成纯文本。

    兼容各协议的 content 形态：
    - OpenAI Chat / Responses / Anthropic / Gemini：str 或 [{"text": "..."}]
    - OpenAI Assistants：{"type": "text", "text": {"value": "..."}}
    - Anthropic tool_result：{"content": [{"type": "text", "text": "..."}]}
    - 拒答块：{"refusal": "..."}
    未知对象返回空串而不是 str(dict)，避免把结构 JSON 当正文显示。
    skip_tool_results=True 时跳过工具结果块（供「用户问题」摘要使用，
    不把整段工具输出塞进对话；脱敏归因仍用默认 False 保留全部文本）。
    """
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        if skip_tool_results and str(content.get("type") or "") in (
                "thinking", "redacted_thinking", "tool_use", "tool_result",
                "image", "input_image", "image_url", "input_audio",
                "audio", "document"):
            return ""
        t = content.get("text")
        if isinstance(t, dict):
            v = t.get("value")
            return v if isinstance(v, str) else ""
        if isinstance(t, str):
            return t
        ref = content.get("refusal")
        if isinstance(ref, str) and ref:
            return ref
        v = content.get("value")
        if isinstance(v, str) and v:
            return v
        c = content.get("content")
        if isinstance(c, (str, list, dict)):
            return _msg_text(c, skip_tool_results=skip_tool_results)
        return ""
    if isinstance(content, list):
        parts = []
        for blk in content:
            if isinstance(blk, str):
                if blk:
                    parts.append(blk)
            elif isinstance(blk, dict):
                if skip_tool_results and str(blk.get("type") or "") in (
                        "thinking", "redacted_thinking", "tool_use", "tool_result",
                        "image", "input_image", "image_url", "input_audio",
                        "audio", "document"):
                    continue
                t = blk.get("text")
                if isinstance(t, dict):
                    # OpenAI Assistants 消息块：text.value
                    val = t.get("value")
                    if isinstance(val, str) and val:
                        parts.append(val)
                        continue
                if isinstance(t, str) and t:
                    parts.append(t)
                    continue
                ref = blk.get("refusal")
                if isinstance(ref, str) and ref:
                    parts.append(ref)
                    continue
                c = blk.get("content")
                if isinstance(c, str) and c:
                    parts.append(c)
                elif isinstance(c, (list, dict)):
                    nested = _msg_text(c, skip_tool_results=skip_tool_results)
                    if nested:
                        parts.append(nested)
        return "\n".join(parts)
    return str(content)


def _assistant_dialog_sections(reasoning_parts=None, content_parts=None):
    """把思考与正文分段；事件详情弹窗与 WS RESTORE 共用同一口径。"""
    sections = []
    thinking = "".join(x for x in (reasoning_parts or []) if isinstance(x, str))
    answer = "".join(x for x in (content_parts or []) if isinstance(x, str))
    if thinking.strip():
        sections.append(f"【助手思考】\n{thinking.strip()}")
    if answer.strip():
        sections.append(f"【助手】\n{answer.strip()}")
    return sections


def _fit_dialog_lines(lines, limit):
    if not lines:
        return ""
    out = "\n\n".join(lines)
    if len(out) > limit:
        return out[:limit] + f"…(+{len(out) - limit}字)"
    return out


def _extract_chat_dialog(raw, limit=4000):
    """从请求/响应 body 抽出「对话内容」便于日志阅读。

    请求：只保留 user 消息（跳过 system 长指令），但按协议提取全部用户轮次。
    响应：从各供应商的 JSON / SSE / NDJSON 里还原 assistant 思考与正文。

    覆盖的协议形态（与 _sse_text_slots / extract_usage 的支持面保持一致）：
    - OpenAI Chat Completions（含旧版 Completions 的 prompt / choices[].text）
    - OpenAI Responses API（请求 input、output、SSE delta/.done/completed）
    - OpenAI Assistants（thread.message.delta/.completed、消息对象的 text.value）
    - Anthropic Messages（content blocks、message_start/content_block_start/delta）
    - Google Gemini / CCPA（contents、candidates、thought parts）
    - 阿里云 DashScope 原生（input.messages/prompt、output.choices/output.text）
    - 讯飞星火（payload.message.text、payload.choices.text[]）
    - 百度 ERNIE 原生（result + is_end/is_truncated）
    - Cohere v1/v2（message/chat_history/text、content-delta、text-generation）
    - Ollama /api/chat 与 /api/generate（JSON 与 NDJSON，message/response/thinking）
    - Bedrock Titan（inputText / results[].outputText）、HuggingFace（inputs / generated_text）
    返回可读纯文本，不是整包 JSON。
    """
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        text = raw.decode("utf-8", errors="replace")
    else:
        text = str(raw)
    text = text.strip()
    if not text:
        return ""

    def _collect_gemini_parts(parts_obj):
        t_parts, a_parts = [], []
        if not isinstance(parts_obj, list):
            return t_parts, a_parts
        for part in parts_obj:
            if not isinstance(part, dict):
                continue
            txt = part.get("text")
            if isinstance(txt, str) and txt:
                if part.get("thought") is True:
                    t_parts.append(txt)
                else:
                    a_parts.append(txt)
        return t_parts, a_parts

    def _chat_message_parts(src):
        """OpenAI Chat 的 message/delta 对象 → (思考列表, 正文列表)。"""
        think, ans = [], []
        if not isinstance(src, dict):
            return think, ans
        c = src.get("content")
        if c is not None:
            txt = _msg_text(c)
            if txt:
                ans.append(txt)
        rc = src.get("reasoning_content")
        if not (isinstance(rc, str) and rc):
            rc = src.get("reasoning")
        if isinstance(rc, str) and rc:
            think.append(rc)
        else:
            # OpenRouter reasoning_details / LiteLLM thinking_blocks
            rds = src.get("reasoning_details")
            if isinstance(rds, list):
                for rd in rds:
                    if isinstance(rd, dict) and isinstance(rd.get("text"), str) and rd["text"]:
                        think.append(rd["text"])
            tbs = src.get("thinking_blocks")
            if isinstance(tbs, list):
                for tb in tbs:
                    if isinstance(tb, dict) and isinstance(tb.get("thinking"), str) and tb["thinking"]:
                        think.append(tb["thinking"])
        return think, ans

    def _responses_output_parts(out_items):
        """Responses API output/response.output → (思考列表, 正文列表)。"""
        think, ans = [], []
        if not isinstance(out_items, list):
            return think, ans
        for item in out_items:
            if not isinstance(item, dict):
                continue
            itype = str(item.get("type") or "")
            if itype == "reasoning":
                c_parts, s_parts = [], []
                cont = item.get("content")
                if isinstance(cont, list):
                    for b in cont:
                        if isinstance(b, dict) and isinstance(b.get("text"), str) and b["text"]:
                            c_parts.append(b["text"])
                summ = item.get("summary")
                if isinstance(summ, list):
                    for b in summ:
                        if isinstance(b, dict) and isinstance(b.get("text"), str) and b["text"]:
                            s_parts.append(b["text"])
                think.extend(c_parts or s_parts)
            elif itype in ("message", "") or str(item.get("role") or "") == "assistant":
                content = item.get("content")
                if isinstance(content, list):
                    for b in content:
                        if isinstance(b, dict):
                            t = _msg_text([b])
                            if t.strip():
                                ans.append(t)
                elif isinstance(content, str) and content:
                    ans.append(content)
        return think, ans

    def _spark_texts(obj):
        out = []
        payload = obj.get("payload") if isinstance(obj, dict) else None
        if not isinstance(payload, dict):
            return out
        choices = payload.get("choices")
        if not isinstance(choices, dict):
            return out
        texts = choices.get("text")
        if isinstance(texts, list):
            for item in texts:
                if not isinstance(item, dict):
                    continue
                c = item.get("content")
                if isinstance(c, str) and c:
                    out.append(c)
        return out

    def _ollama_parts(obj):
        think, ans = [], []
        if not isinstance(obj, dict):
            return think, ans
        msg = obj.get("message")
        if isinstance(msg, dict):
            c = _msg_text(msg.get("content"))
            if c:
                ans.append(c)
            th = msg.get("thinking")
            if isinstance(th, str) and th:
                think.append(th)
        resp = obj.get("response")
        if isinstance(resp, str) and resp:
            ans.append(resp)
        th = obj.get("thinking")
        if isinstance(th, str) and th:
            think.append(th)
        return think, ans

    # 1) JSON 请求/非流式响应（NDJSON 整包解析失败后走下方 NDJSON 分支）
    parsed_json = False
    try:
        body = json.loads(text)
        parsed_json = True
    except Exception:
        body = None
    if parsed_json:
        lines = []

        def _user_line(txt):
            if isinstance(txt, str) and txt.strip():
                lines.append("【用户】\n" + txt.strip())

        def _collect_users(msgs):
            if not isinstance(msgs, list):
                return
            for m in msgs:
                if not isinstance(m, dict):
                    continue
                role = str(m.get("role") or "").lower()
                if role not in ("user", "human"):
                    continue
                txt = _msg_text(m.get("content"), skip_tool_results=True)
                if txt.strip():
                    lines.append("【用户】\n" + txt.strip())

        if isinstance(body, dict):
            # ── 请求侧：各协议的 user 消息 ──
            # OpenAI Chat / Anthropic / Ollama / Cohere v2 / ERNIE 新版等
            _collect_users(body.get("messages"))
            # OpenAI Responses API：input 可以是字符串或消息项列表
            # （Codex 等客户端走 /v1/responses，没有 messages 字段）
            resp_in = body.get("input")
            if not lines and isinstance(resp_in, str):
                _user_line(resp_in)
            elif not lines and isinstance(resp_in, list):
                _collect_users(resp_in)
            elif not lines and isinstance(resp_in, dict):
                # 阿里云 DashScope 原生：input.messages / input.prompt
                _collect_users(resp_in.get("messages"))
                if not lines:
                    _user_line(resp_in.get("prompt"))
            # Gemini / CCPA 请求体 contents
            if not lines:
                inner = _ccpa_inner(body)
                contents = inner.get("contents") if isinstance(inner, dict) else None
                if isinstance(contents, list):
                    for m in contents:
                        if not isinstance(m, dict):
                            continue
                        role = str(m.get("role") or "user").lower()
                        if role not in ("user", "human", ""):
                            continue
                        parts = m.get("parts")
                        if not isinstance(parts, list):
                            continue
                        user_texts = [
                            p.get("text") for p in parts
                            if isinstance(p, dict) and isinstance(p.get("text"), str)
                            and p.get("text") and p.get("thought") is not True
                        ]
                        if user_texts:
                            _user_line("\n".join(user_texts))
            # Cohere v1 chat：chat_history + message（单数）
            if not lines:
                hist = body.get("chat_history")
                if isinstance(hist, list):
                    for m in hist:
                        if not isinstance(m, dict):
                            continue
                        if str(m.get("role") or "").lower() not in ("user", "human"):
                            continue
                        _user_line(_msg_text(m.get("message") if "message" in m else m.get("content"),
                                             skip_tool_results=True))
                cur = body.get("message")
                if isinstance(cur, str):
                    _user_line(cur)
            # 讯飞星火：payload.message.text[]
            if not lines:
                payload = body.get("payload")
                pmsg = payload.get("message") if isinstance(payload, dict) else None
                if isinstance(pmsg, dict):
                    for item in (pmsg.get("text") or []):
                        if not isinstance(item, dict):
                            continue
                        if str(item.get("role") or "").lower() not in ("user", "human", ""):
                            continue
                        _user_line(_msg_text(item.get("content"), skip_tool_results=True))
            # 旧版 OpenAI Completions / Ollama /api/generate：prompt
            if not lines:
                p = body.get("prompt")
                if isinstance(p, str):
                    _user_line(p)
                elif isinstance(p, list) and p and all(isinstance(x, str) for x in p):
                    _user_line("\n".join(x for x in p if x))
            # Bedrock Titan / HuggingFace Inference
            if not lines and isinstance(body.get("inputText"), str):
                _user_line(body.get("inputText"))
            if not lines and isinstance(body.get("inputs"), str):
                _user_line(body.get("inputs"))
            # OpenAI Assistants 创建消息：顶层 role/content（无 messages 包裹）
            if not lines and str(body.get("role") or "").lower() in ("user", "human"):
                _user_line(_msg_text(body.get("content"), skip_tool_results=True))

            # ── 响应侧：按协议抽 assistant 思考/正文 ──
            if not lines:
                ch = _choices_of(body)
                if ch and isinstance(ch[0], dict):
                    c0 = ch[0]
                    msg = c0.get("message") if isinstance(c0.get("message"), dict) else None
                    think, ans = _chat_message_parts(msg) if msg else ([], [])
                    if not ans:
                        txt = c0.get("text")
                        if isinstance(txt, str) and txt:
                            ans = [txt]
                    if not think and not ans and c0.get("delta") is not None:
                        think, ans = _chat_message_parts(c0.get("delta"))
                    lines.extend(_assistant_dialog_sections(think, ans))
            # Anthropic Messages / OpenAI Assistants 消息对象：顶层 content blocks
            if not lines:
                cont = body.get("content")
                if isinstance(cont, list):
                    think, ans = [], []
                    for b in cont:
                        if not isinstance(b, dict):
                            continue
                        if isinstance(b.get("thinking"), str) and b["thinking"]:
                            think.append(b["thinking"])
                        t = _msg_text([b])
                        if t.strip():
                            ans.append(t)
                    lines.extend(_assistant_dialog_sections(think, ans))
            # Gemini / CCPA candidates 响应
            if not lines:
                cands = _candidates_of(body)
                if cands:
                    g_think, g_ans = [], []
                    for c in cands:
                        if not isinstance(c, dict):
                            continue
                        c_content = c.get("content")
                        parts_obj = c_content.get("parts") if isinstance(c_content, dict) else None
                        tp, ap = _collect_gemini_parts(parts_obj)
                        g_think.extend(tp)
                        g_ans.extend(ap)
                    lines.extend(_assistant_dialog_sections(g_think, g_ans))
            # OpenAI Responses API 非流式响应：正文在 output[].content[].text，
            # 思考在 output[].summary[].text / content[].text（type=reasoning）。
            # 也兼容 "response" 信封（background / 中转包装）。
            if not lines:
                r_think, r_ans = _responses_output_parts(body.get("output"))
                if not r_think and not r_ans:
                    env = body.get("response")
                    if isinstance(env, dict):
                        r_think, r_ans = _responses_output_parts(env.get("output"))
                        if not r_ans and isinstance(env.get("output_text"), str):
                            r_ans.append(env["output_text"])
                if not r_ans and isinstance(body.get("output_text"), str):
                    r_ans.append(body["output_text"])
                lines.extend(_assistant_dialog_sections(r_think, r_ans))
            # Ollama /api/chat 与 /api/generate（整包 JSON，带 done 标记）
            if not lines and ("done" in body or "total_duration" in body):
                ot, oa = _ollama_parts(body)
                lines.extend(_assistant_dialog_sections(ot, oa))
            # Cohere v2：message.content[].text / message.content 字符串
            if not lines:
                msg_obj = body.get("message")
                if isinstance(msg_obj, dict):
                    txt = _msg_text(msg_obj.get("content"))
                    if txt.strip():
                        lines.extend(_assistant_dialog_sections([], [txt]))
            # Cohere v1：顶层 text（配合 meta / finish_reason / generation_id 判别）
            if not lines and isinstance(body.get("text"), str) and body["text"].strip():
                if any(k in body for k in ("meta", "finish_reason", "generation_id", "citations")):
                    lines.extend(_assistant_dialog_sections([], [body["text"]]))
            # 阿里云 DashScope 原生：output.text / output.message.content
            if not lines:
                out_obj = body.get("output")
                if isinstance(out_obj, dict):
                    out_msg = out_obj.get("message")
                    if isinstance(out_msg, dict):
                        txt = _msg_text(out_msg.get("content"))
                        if txt.strip():
                            lines.extend(_assistant_dialog_sections([], [txt]))
                    elif isinstance(out_obj.get("text"), str) and out_obj["text"].strip():
                        lines.extend(_assistant_dialog_sections([], [out_obj["text"]]))
            # 讯飞星火：payload.choices.text[].content
            if not lines:
                sp = _spark_texts(body)
                if sp:
                    lines.extend(_assistant_dialog_sections([], sp))
            # 百度 ERNIE 原生：result + is_end / is_truncated
            if not lines and isinstance(body.get("result"), str) and ("is_end" in body or "is_truncated" in body):
                lines.extend(_assistant_dialog_sections([], [body["result"]]))
            # Bedrock Titan：results[].outputText
            if not lines:
                results = body.get("results")
                if isinstance(results, list):
                    outs = [r.get("outputText") for r in results
                            if isinstance(r, dict) and isinstance(r.get("outputText"), str)
                            and r.get("outputText")]
                    if outs:
                        lines.extend(_assistant_dialog_sections([], outs))
            # HuggingFace Inference（非列表形态）
            if not lines and isinstance(body.get("generated_text"), str) and body["generated_text"].strip():
                lines.extend(_assistant_dialog_sections([], [body["generated_text"]]))
            # OpenAI Assistants 消息列表：只取最后一条 assistant 消息
            if not lines and isinstance(body.get("data"), list) and str(body.get("object") or "").startswith("list"):
                for item in reversed(body["data"]):
                    if isinstance(item, dict) and str(item.get("role") or "") == "assistant":
                        txt = _msg_text(item.get("content"))
                        if txt.strip():
                            lines.extend(_assistant_dialog_sections([], [txt]))
                            break
            if lines:
                return _fit_dialog_lines(lines, limit)
        elif isinstance(body, list):
            # HuggingFace Inference 等：[{"generated_text": "..."}]
            ans = []
            for item in body:
                if not isinstance(item, dict):
                    continue
                for key in ("generated_text", "summary_text", "translation_text"):
                    v = item.get(key)
                    if isinstance(v, str) and v:
                        ans.append(v)
                        break
            lines.extend(_assistant_dialog_sections([], ans))
            if lines:
                return _fit_dialog_lines(lines, limit)
        # JSON 已解析且没有可读对话：不再回退整包 JSON 预览
        return ""

    # 2) SSE 流式：各协议的增量事件（NDJSON 每行以 { 开头，留给下面的分支）
    if "data:" in text and not text.startswith("{") and not text.startswith("["):
        reasoning_buf = []
        summary_buf = []
        content_buf = []
        done_reasoning = []
        done_summary = []
        done_content = []
        snapshot_reasoning = []
        snapshot_content = []
        fallback_msg_reasoning = []
        fallback_msg_content = []
        # 早退：输出最终只保留 limit 字，正文攒够 limit 就不再解析后续事件。
        # 用 JSONDecoder.raw_decode 顺序推进游标，而不是按行 startswith("data:")：
        # 有的网关会把 `event:...` 与 `data:{...}` 压在同一行/同一行多帧，
        # 按行解析会一条都认不出来，dialog 抽空 → 弹窗回退显示整包 SSE 预览。
        _content_chars = 0
        _decoder = json.JSONDecoder()
        _data_rx = re.compile(r"(?<![A-Za-z0-9_])data:\s*")
        _pos = 0
        while _content_chars < limit:
            m = _data_rx.search(text, _pos)
            if not m:
                break
            start = m.end()
            _pos = start
            if text.startswith("[DONE]", start):
                _pos = start + 6
                continue
            try:
                obj, end = _decoder.raw_decode(text, start)
            except ValueError:
                nl = text.find("\n", start)
                _pos = nl + 1 if nl >= 0 else len(text)
                continue
            _pos = end
            if not isinstance(obj, dict):
                continue
            # OpenAI Chat Completions / Completions / DashScope output.choices
            ch = _choices_of(obj)
            if ch and isinstance(ch[0], dict):
                c0 = ch[0]
                delta = c0.get("delta") if isinstance(c0.get("delta"), dict) else None
                msg = c0.get("message") if isinstance(c0.get("message"), dict) else None
                if delta is not None:
                    t_think, t_ans = _chat_message_parts(delta)
                    reasoning_buf.extend(t_think)
                    for x in t_ans:
                        content_buf.append(x)
                        _content_chars += len(x)
                txt = c0.get("text")
                if isinstance(txt, str) and txt:
                    content_buf.append(txt)
                    _content_chars += len(txt)
                if msg is not None:
                    m_think, m_ans = _chat_message_parts(msg)
                    fallback_msg_reasoning.extend(m_think)
                    fallback_msg_content.extend(m_ans)
            # 阿里云 DashScope 原生流：output.text
            out_obj = obj.get("output")
            if isinstance(out_obj, dict) and isinstance(out_obj.get("text"), str) and out_obj["text"]:
                content_buf.append(out_obj["text"])
                _content_chars += len(out_obj["text"])
            # 讯飞星火：payload.choices.text[].content
            for sx in _spark_texts(obj):
                content_buf.append(sx)
                _content_chars += len(sx)
            # 百度 ERNIE：result + is_end/is_truncated
            if isinstance(obj.get("result"), str) and obj["result"] and ("is_end" in obj or "is_truncated" in obj):
                content_buf.append(obj["result"])
                _content_chars += len(obj["result"])
            # Anthropic Messages SSE
            et = obj.get("type") if isinstance(obj.get("type"), str) else ""
            if et == "content_block_start":
                cb = obj.get("content_block") if isinstance(obj.get("content_block"), dict) else {}
                if isinstance(cb.get("thinking"), str) and cb["thinking"]:
                    reasoning_buf.append(cb["thinking"])
                if isinstance(cb.get("text"), str) and cb["text"]:
                    content_buf.append(cb["text"])
                    _content_chars += len(cb["text"])
            elif et == "content_block_delta":
                delta_obj = obj.get("delta")
                delta = delta_obj if isinstance(delta_obj, dict) else {}
                if isinstance(delta.get("thinking"), str) and delta["thinking"]:
                    reasoning_buf.append(delta["thinking"])
                if isinstance(delta.get("text"), str) and delta["text"]:
                    content_buf.append(delta["text"])
                    _content_chars += len(delta["text"])
            elif et == "message_start":
                # message_start 通常 content=[]；若部分中转把初始块放在这里，
                # 它与后续 delta 是前后衔接关系，必须进 live 缓冲而非兜底快照。
                m_msg = obj.get("message") if isinstance(obj.get("message"), dict) else None
                if m_msg and isinstance(m_msg.get("content"), list):
                    for b in m_msg["content"]:
                        if not isinstance(b, dict):
                            continue
                        if isinstance(b.get("thinking"), str) and b["thinking"]:
                            reasoning_buf.append(b["thinking"])
                        bt = _msg_text([b])
                        if bt:
                            content_buf.append(bt)
                            _content_chars += len(bt)
            # OpenAI Responses API SSE
            if et == "response.output_text.delta" and isinstance(obj.get("delta"), str):
                content_buf.append(obj["delta"])
                _content_chars += len(obj["delta"])
            elif et == "response.reasoning_text.delta" and isinstance(obj.get("delta"), str):
                reasoning_buf.append(obj["delta"])
            elif et == "response.reasoning_summary_text.delta" and isinstance(obj.get("delta"), str):
                # 思考摘要与原始思考分开收集：两者同现时只展示原始思考，
                # 避免同一段内容重复拼两遍。
                summary_buf.append(obj["delta"])
            elif et == "response.refusal.delta" and isinstance(obj.get("delta"), str):
                content_buf.append(obj["delta"])
                _content_chars += len(obj["delta"])
            elif et == "response.output_text.done" and isinstance(obj.get("text"), str) and obj["text"]:
                done_content.append(obj["text"])
            elif et == "response.reasoning_text.done" and isinstance(obj.get("text"), str) and obj["text"]:
                done_reasoning.append(obj["text"])
            elif et == "response.reasoning_summary_text.done" and isinstance(obj.get("text"), str) and obj["text"]:
                done_summary.append(obj["text"])
            elif et == "response.refusal.done" and isinstance(obj.get("refusal"), str) and obj["refusal"]:
                done_content.append(obj["refusal"])
            elif et == "response.output_item.done":
                item = obj.get("item")
                if isinstance(item, dict):
                    rt, ra = _responses_output_parts([item])
                    if rt and not snapshot_reasoning:
                        snapshot_reasoning.extend(rt)
                    if ra and not snapshot_content:
                        snapshot_content.extend(ra)
            elif et in ("response.completed", "response.incomplete", "response.failed"):
                resp = obj.get("response") if isinstance(obj.get("response"), dict) else None
                if resp:
                    rt, ra = _responses_output_parts(resp.get("output"))
                    if rt and not snapshot_reasoning:
                        snapshot_reasoning.extend(rt)
                    if ra and not snapshot_content:
                        snapshot_content.extend(ra)
                    if not ra and isinstance(resp.get("output_text"), str) and not snapshot_content:
                        snapshot_content.append(resp["output_text"])
            # Cohere v2：content-start / content-delta
            if et in ("content-start", "content-delta"):
                co_delta = obj.get("delta") if isinstance(obj.get("delta"), dict) else {}
                co_msg = co_delta.get("message") if isinstance(co_delta.get("message"), dict) else {}
                co_content = co_msg.get("content") if isinstance(co_msg.get("content"), dict) else {}
                if isinstance(co_content.get("text"), str) and co_content["text"]:
                    content_buf.append(co_content["text"])
                    _content_chars += len(co_content["text"])
            # Cohere v1：event_type = text-generation / stream-end
            ev_type = obj.get("event_type")
            if isinstance(ev_type, str):
                if ev_type == "text-generation" and isinstance(obj.get("text"), str) and obj["text"]:
                    content_buf.append(obj["text"])
                    _content_chars += len(obj["text"])
                elif ev_type == "stream-end":
                    co_resp = obj.get("response") if isinstance(obj.get("response"), dict) else {}
                    if isinstance(co_resp.get("text"), str) and co_resp["text"] and not done_content:
                        done_content.append(co_resp["text"])
            # OpenAI Assistants：thread.message.delta / thread.message.completed
            asst_kind = ""
            for _k in ("object", "type", "event"):
                _v = obj.get(_k)
                if isinstance(_v, str) and _v.startswith("thread.message."):
                    asst_kind = _v
                    break
            if asst_kind:
                outer = obj.get("data") if isinstance(obj.get("data"), dict) else obj
                if asst_kind.startswith("thread.message.delta"):
                    adelta = outer.get("delta") if isinstance(outer.get("delta"), dict) else {}
                    for part in (adelta.get("content") or []) if isinstance(adelta.get("content"), list) else []:
                        if isinstance(part, dict):
                            t = part.get("text")
                            if isinstance(t, dict) and isinstance(t.get("value"), str) and t["value"]:
                                content_buf.append(t["value"])
                                _content_chars += len(t["value"])
                elif asst_kind.startswith("thread.message.completed"):
                    if isinstance(outer.get("content"), list) and not done_content:
                        txt = _msg_text(outer["content"])
                        if txt:
                            done_content.append(txt)
            # Gemini / CCPA SSE candidates
            for cand in _candidates_of(obj):
                if not isinstance(cand, dict):
                    continue
                c_content = cand.get("content")
                parts_obj = c_content.get("parts") if isinstance(c_content, dict) else None
                tp, ap = _collect_gemini_parts(parts_obj)
                if tp:
                    reasoning_buf.extend(tp)
                if ap:
                    content_buf.extend(ap)
                    _content_chars += sum(len(x) for x in ap)
        think = (reasoning_buf or summary_buf or done_reasoning or done_summary
                 or snapshot_reasoning or fallback_msg_reasoning)
        content = (content_buf or done_content or snapshot_content or fallback_msg_content)
        sections = _assistant_dialog_sections(think, content)
        if sections:
            return _fit_dialog_lines(sections, limit)

    # 3) NDJSON（Ollama /api/chat、/api/generate）：每行一个 JSON 对象
    if not parsed_json and "\n" in text:
        nd_think, nd_content = [], []
        nd_chars = 0
        recognized = False
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            if "done" not in obj and not isinstance(obj.get("message"), dict) \
                    and not isinstance(obj.get("response"), str):
                continue
            recognized = True
            th, an = _ollama_parts(obj)
            nd_think.extend(th)
            for x in an:
                nd_content.append(x)
                nd_chars += len(x)
            if nd_chars >= limit:
                break
        if recognized:
            sections = _assistant_dialog_sections(nd_think, nd_content)
            if sections:
                return _fit_dialog_lines(sections, limit)
            return ""

    # JSON/SSE 能解析但没有对话正文时保持为空；原始协议内容另存 req/resp_preview。
    # 详情默认只展示对话，不能再把 system prompt/整包 SSE 当作对话回退显示。
    if text.startswith("{") or text.startswith("[") or "data:" in text:
        return ""
    return _body_preview(text, min(limit, 800))


def _merge_dialog_tail(primary, tail):
    """主窗口只抽到思考段/空串时，用流尾窗口补出助手正文段。

    超长 SSE 流前 256KB 可能全是 tools/encrypted_content 首包；主窗口抽到
    思考段但没正文时不能直接丢弃尾部窗口（否则仍无【助手】段可展示）。
    """
    if not tail:
        return primary
    if not primary:
        return tail
    if "【助手】\n" in primary:
        return primary
    idx = tail.find("【助手】\n")
    if idx < 0:
        return primary
    return primary + "\n\n" + tail[idx:]


def _extract_model(body):
    if not isinstance(body, dict):
        return ""
    m = body.get("model")
    if not m and isinstance(body.get("request"), dict):
        m = body["request"].get("model")
    return str(m)[:120] if m else ""


def _rule_enabled(label):
    """内置规则是否启用；缺省 True。"""
    return bool(BUILTIN_RULES.get(label, True))


# ── per-kind 三态（2026-10-25，B-4）──────────────────────────────────
#
# 取值：`mask`（默认）/ `warn` / `block`。
#
#   mask  —— 改写为占位符（历史行为）；
#   warn  —— **只提醒、不改写、不阻断**。原文照常上行，仅记 `warned` 计数与
#            `warned_labels`。这是「先观察误报率再决定」的入口，但**它不安全**：
#            设成 warn 就是明文出网。UI 文案与 SECURITY.md 必须明说（见
#            `test_rule_actions.py::WarnActionTests` 的 docstring）。
#   block —— 遮 + 阻断该请求（`rule_blocked` 标记由请求钩子转成 503）。
#
# 为什么需要三态：只有「开/关」两态时，用户遇到误报只能整条规则关掉（漏检面
# 立刻扩大），遇到高风险类型又没法要求「命中就拦」。
RULE_ACTIONS = {}
RULE_ACTION_VALUES = ("mask", "warn", "block")


def _rule_action(label):
    """该规则的处置方式；非法/缺省一律回退 `mask`。

    回退方向是**保守**的：配置写错（`"banana"`）不能让规则变成「什么都不做」——
    那等于静默关掉脱敏。与 `is_true` 的「宁可少开，不可误开」同一取向。
    """
    a = RULE_ACTIONS.get(label)
    if a in RULE_ACTION_VALUES:
        return a
    return "mask"


def _take_known_hits(sid):
    """取走本轮的 known 正向打码命中数并清零（**请求级**语义）。

    为什么必须发出去：用户看到「没有锚点却被遮」时需要能归因 —— 否则会以为
    规则误报，进而去关规则（扩大漏检面）。`known_hits > 0` 就说明这是
    「已知值正向打码」，不是规则命中。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0
    return int(s.pop("known_hits", 0) or 0)


def _take_egress_skip(sid):
    """取走本轮的「出口复检被跳过」标记与原因并清零（**请求级**语义）。

    这是「超预算跳过必须留痕」这条承诺的唯一落点。不发出去等于静默跳过 ——
    用户以为复检跑过了，其实没跑。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return False, ""
    skipped = bool(s.pop("egress_skipped", False))
    reason = str(s.pop("egress_skip_reason", "") or "")
    return skipped, reason


def _take_warned(sid):
    """取走本轮的 `warned` 计数与标签并清零（**请求级**语义）。

    为什么必须有：`warn` 三态的价值就是「让用户看见哪些值被放行了」。
    只累加不发出等于用户设了 warn 之后**什么都看不到** —— 那和关掉规则
    没有区别，却还留着「我以为设了 warn 就安全」的误解。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0, []
    n = int(s.pop("warned", 0) or 0)
    labels = sorted(s.pop("warned_labels", set()) or [])
    return n, labels


def _take_rule_block(sid):
    """取走本轮的 `rule_blocked` 标记并清零（**请求级**语义）。

    为什么必须「取走即清」：标记累加在**会话**上，而它的语义是「**这次请求**
    命中了被设为 block 的类型」。同一 sid 的后续请求若不清零，会被前一个请求
    的标记误拦 —— 实测：req1 命中 `DB_PASSWORD`，req2 只是 `hello world`，
    也被 503（2026-10-25 复核）。与 `_take_signed_skips` / `_take_definition_skips`
    同一口径：会话上累加、事件侧取走清零，不让会话级累计值冒充本轮结论。

    返回 `(blocked, labels)`。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return False, []
    blocked = bool(s.pop("rule_blocked", False))
    labels = sorted(s.pop("rule_blocked_labels", set()) or [])
    return blocked, labels


def _allow_value_hit(value):
    """该值是否在值级白名单里（**整值**精确匹配，大小写不敏感）。

    为什么是整值而不是子串：白名单的语义是「这个**值**我确认可以放行」。
    做成子串匹配的话，放行 `Uint8Array` 会连带放行 `Uint8ArrayFoo`——
    那是一个完全不同（可能是真的）的凭据值。

    为什么大小写不敏感：与自定义词表的大小写折叠口径一致（`_custom_words_plan`
    对 literal 词也做 `lower()` 归一）。用户填 `Uint8Array` 时不该因为代码里
    写成 `uint8array` 就失效。
    """
    # 热路径：`_hit` 每次命中都调它，而白名单通常是空的。先做**零成本**短路
    # （空集合判断），再做字符串归一——顺序反过来就是给每个命中白付一次
    # `strip().lower()`（实测 1MB 文本 9800 次命中 ≈ 30ms，占完整 mask 的三分之一）。
    if not ALLOW_VALUES:
        return False
    if not value:
        return False
    try:
        return str(value).strip().lower() in ALLOW_VALUES
    except Exception:
        return False


def _custom_word_enabled(word, label):
    if label in SENSITIVE_DISABLED:
        return False
    disabled_words = SENSITIVE_WORD_DISABLED.get(label) or set()
    if word in disabled_words:
        return False
    return True


# 单字词两侧不能是 CJK/字母数字，避免「密」打中「密码」、「加」打中「加密」。
# 两字及以上仍子串匹配（「张三」左右常是汉字，加 CJK 边界会漏）；两字高频词靠 UI 禁用/默认关控制。
_SINGLE_WORD_BOUND = r"A-Za-z0-9_\u4e00-\u9fff"
# 整词开关用的边界**不含汉字**：汉字之间不存在词边界，`手机` 两侧几乎永远是汉字，
# 用 CJK 做边界等于该词永不命中——实测「开关整词匹配」会把中文词的脱敏整个关掉，
# 且界面上毫无提示（漏脱敏，不是误伤）。无分词器时中文词的「整词」无法表达，
# 退化回子串匹配（宁可多打码，不可漏打码）；ASCII 词边界照旧，Acme 不会命中 AcmeCorp。
_WHOLE_WORD_BOUND = r"A-Za-z0-9_"
_CUSTOM_WORD_RX_CACHE = {}
# 词表执行计划缓存：把全部启用词编译成一份**有序**执行计划。
# 500 词 × 10 万字符从 O(词数×长度) 降到 O(长度)（审计性能项）。
# 词表/禁用状态变化时 key 失效重建；key 计算是 O(词数) 的元组比较，微秒级。
#
# 计划元素（顺序即执行顺序，按词长降序 = 长词优先，与逐词替换语义一致）：
#   ("literal", rx, index)           连续普通词合并成的一条 alternation
#   ("regex",   rx, (word, label))   单个 re: 词，**独立编译**
#
# ⚠️ 为什么 re: 词必须独立编译、绝不能拼进同一条 alternation（2026-09-30 实测事故）：
# 用户写的 `re:(?i)(Beijing)` 单看合法（面板保存也是逐词编译 -> 放行），但只要词表里
# 存在比它更长的词，它就会落到 alternation 的非首位，整条编译抛
# `global flags not at the start of the expression`；旧实现把该异常兜成「词表降级为
# 空」-> **自定义词 + 内置敏感词组一起静默失效**，代理照常 200，只留一行进程日志。
# 用户看到的现象是「关掉 NER 后什么都不脱敏了」，而根因与 NER 毫无关系。
# 被隔离掉的同类问题还有：跨词同名命名组（redefinition of group name）、反向引用 \1
# 因别的词插进来导致组号漂移而指错组。隔离后这些写法各自独立成立，坏词只毁它自己。
#
# `key` 槽位与旧实现同名同义（None = 失效重建）：测试夹具直接改它来清缓存。
# （旧实现还有个 `rx` 槽位，执行计划上线后没有消费者了，已直接删除。）
_CUSTOM_COMBINED_CACHE = {"key": None, "plan": None}


# 词表问题登记表（词 -> 原因）。容量有限、同词只记首次，配置换代时清空。
# 存在的理由：这些问题以前**只在进程日志里留一行**，面板、事件、一键自检全看不见，
# 用户唯一能得出的结论是「脱敏坏了」。现在由 /api/status、一键自检与 MASK/RESTORE
# 事件详情共用它，把「哪个词、什么原因、怎么改」直接摆到用户面前。
_WORD_TABLE_ISSUES = {}
_WORD_TABLE_ISSUES_LOCK = threading.Lock()
_WORD_TABLE_ISSUES_MAX = 20


def _note_word_table_issue(word, reason):
    """登记一条词表问题（线程安全；同词只记首次，最多留 `_WORD_TABLE_ISSUES_MAX` 条）。"""
    try:
        key = str(word or "")[:200]
        with _WORD_TABLE_ISSUES_LOCK:
            if key in _WORD_TABLE_ISSUES or len(_WORD_TABLE_ISSUES) >= _WORD_TABLE_ISSUES_MAX:
                return
            _WORD_TABLE_ISSUES[key] = str(reason or "")[:200]
        _log(f"[mask] 词表问题：{key} —— {reason}")
    except Exception:
        pass


def word_table_issues():
    """当前词表问题快照（词 -> 原因）。空 dict = 全部词都能用。

    出口三处：`/api/status`（面板设置页）、一键自检、MASK/RESTORE 事件详情。
    """
    with _WORD_TABLE_ISSUES_LOCK:
        return dict(_WORD_TABLE_ISSUES)


def _clear_word_table_issues():
    """配置换代后清空：上一代词表的问题不该挂在新一代上（新词表会在下次构建计划时重评）。"""
    with _WORD_TABLE_ISSUES_LOCK:
        _WORD_TABLE_ISSUES.clear()


def _custom_word_regex(word):
    """自定义词匹配：≥2 字子串；单字带边界，降低误伤。

    大小写不敏感（审计规则专项 P2）：加 IGNORECASE，Acme 匹配 ACME/acme。
    防御：超长词（>200 字符）直接返回 None 跳过——
    面板保存时已限长，但 config 可能被手工写入/旧版本遗留，超长词 escape 后
    拖慢合并正则重建与扫描（审计 P1）。
    """
    if not word or len(word) > 200:
        return None
    cached = _CUSTOM_WORD_RX_CACHE.get(word)
    if cached is not None:
        return cached
    esc = re.escape(word)
    if len(word) == 1:
        rx = re.compile(rf"(?<![{_SINGLE_WORD_BOUND}]){esc}(?![{_SINGLE_WORD_BOUND}])", re.IGNORECASE)
    else:
        # 刻意**不加**词边界（2026-10-29 实测否决）：试过给纯 ASCII 词加
        # `(?<![A-Za-z0-9_])` 边界，结果 20 条协议契约测试全红——它们锁的是
        # 「同名键出现在编码块/标识符里也必须照常扫描」（`acme` 嵌在 base64 里
        # 必须被替换，`tests/test_protocol_contracts.py`）。
        # 编码块被改坏的根因是「媒体字段没有豁免」，不是词边界：修在
        # `_media_value_exempt`，不要动这里的子串语义。
        rx = re.compile(esc, re.IGNORECASE)
    _CUSTOM_WORD_RX_CACHE[word] = rx
    return rx


def _literal_word_pattern(word):
    """普通词 -> 一条**纯字面量**片段（escaped，永不编译失败）。

    边界规则与旧的合并实现完全一致（勿改）：
      · 单字词用 `_SINGLE_WORD_BOUND`（含汉字，避免「密」打中「密码」）；
      · 显式「整词匹配」的词用 `_WHOLE_WORD_BOUND`（不含汉字，否则中文词永不命中）；
      · 其余（>=2 字）无边界，子串匹配 —— 宁可多打码，不可漏打码。
    """
    esc = re.escape(word)
    if len(word) == 1 or word in SENSITIVE_WORD_WHOLE:
        bound = _SINGLE_WORD_BOUND if len(word) == 1 else _WHOLE_WORD_BOUND
        return rf"(?<![{bound}]){esc}(?![{bound}])"
    # 不加 ASCII 词边界：理由见 `_custom_word_regex` 同位置注释（20 条协议契约测试
    # 锁住「编码块/标识符里也要扫」）。两条路径必须**同口径**，否则单测过、线上漂。
    return esc


def _custom_words_plan_key():
    """计划缓存键：完整覆盖词表内容与禁用状态（`_custom_word_enabled` 只读这两个集合）。"""
    return (
        tuple(CUSTOM_WORDS.items()),
        tuple(sorted(SENSITIVE_DISABLED)),
        tuple(sorted((l, w) for l, ws in SENSITIVE_WORD_DISABLED.items() for w in ws)),
        tuple(sorted(SENSITIVE_WORD_WHOLE)),
    )


def _custom_words_plan():
    """构建（或取缓存）词表执行计划，语义见 `_CUSTOM_COMBINED_CACHE` 的注释。

    两遍：① 按长词优先顺序把启用词摊成 `word` / `regex` 两种条目（`re:` 词在此单独
    编译，坏词只跳过它自己并登记原因）；② 把**连续**的 `word` 条目合并成一条
    alternation（`re:` 词天然成为分界线），逐字面量段编译。

    任何编译失败都**只影响它自己**：段编译失败退化为逐词 pattern，单词失败只跳过该词。
    旧实现在这一步失败时把**整张词表**置空（自定义词 + 内置敏感词组一起失效），
    是本轮修复的核心缺陷。
    """
    key = _custom_words_plan_key()
    cache = _CUSTOM_COMBINED_CACHE
    if cache["key"] == key and cache["plan"] is not None:
        return cache["plan"]

    items = []          # ("word", word, label) | ("regex", compiled_rx, word, label)
    for word, label in _custom_words_sorted():
        if not word or not _custom_word_enabled(word, label):
            continue
        if word.startswith("re:"):
            try:
                rx = re.compile(word[3:], re.IGNORECASE)
            except re.error as e:
                # 非法正则只跳过它自己（旧行为），但必须留痕给面板/自检/事件
                _note_word_table_issue(word, f"正则无效，已跳过该词：{e}")
                continue
            items.append(("regex", rx, word, label))
        else:
            items.append(("word", word, label))

    # 大小写索引：命中文本 -> (词表里的原始 key, 标签)，让 ACME/acme 复用同一个原词与
    # 占位符。旧实现是**每次命中**都对 CUSTOM_WORDS 做一次 O(词数) 的 `next()` 线性
    # 扫描（5000 词表 + 上千命中 = 百万级比较），这里只建一次。冲突时取词表中**首个**
    # 匹配（与旧实现 `next(...)` 同义）。
    index = {}
    for it in items:
        if it[0] == "word":
            index.setdefault(it[1].lower(), (it[1], it[2]))

    plan = []
    batch = []

    def _flush():
        if not batch:
            return
        try:
            rx = re.compile("|".join(_literal_word_pattern(w) for w, _l in batch),
                            re.IGNORECASE)
        except re.error as e:                       # 纯 escaped 字面量，理论上不可达
            rx = None
            _note_word_table_issue(batch[0][0],
                                   f"普通词合并编译失败，已改为逐词匹配：{e}")
        if rx is not None:
            plan.append(("literal", rx, index))
        else:
            # 兜底：逐词独立 pattern。**绝不整表置空** —— 那等于把用户整张词表废掉
            plan.extend(("literal", re.compile(_literal_word_pattern(w), re.IGNORECASE), index)
                        for w, _l in batch)
        del batch[:]

    for it in items:
        if it[0] == "word":
            batch.append((it[1], it[2]))
        else:
            _flush()
            plan.append(("regex", it[1], it[3]))
    _flush()

    cache["key"] = key
    cache["plan"] = plan
    # 词表执行计划换代 ⇒ 叶子结果缓存整体作废（计划变了，同一段文本的命中结果
    # 可能不同）。不能指望每个改词表的路径都记得清缓存，所以在“计划真的重建”
    # 这个唯一出口上挂钩。
    _leaf_cache_bump()
    return plan


def _sync_custom_word_mappings():
    """同步自定义敏感词的永久映射表（持 `_SYNC_LOCK` 后交给实体）。

    这里拿的是 `_SYNC_LOCK` 而不是 `_STATE_LOCK`：整表重建里最贵的是**逐词派生**
    （SHA-256 + 避让探测），词表上千时持 `_STATE_LOCK` 就是百毫秒级，配置保存时
    在途脱敏只能干等（压测实测 2.4~5.1s 的最坏值就是这类长持锁群众贡献的）。
    现在只有「取快照」与「换表 + 补登记」两段微秒级临界区碰 `_STATE_LOCK`。

    并发重建由 `_SYNC_LOCK` 串行化：两次重建若并发派生，各自基于同一份旧快照可能
    派生出同一个后缀 —— 后缀撞车就是把 A 的原文填到 B 的位置，所以派生与落表必须
    在同一把锁内完成。
    """
    with _SYNC_LOCK:
        return _sync_custom_word_mappings_inner()


def _sync_custom_word_mappings_inner():
    """同步自定义敏感词的永久映射表（调用方必须已持 `_SYNC_LOCK`）。

    在启动、热重载或 CUSTOM_WORDS 变动时调用。
    为启用的自定义敏感词生成稳定、跨会话确定性的 6 位纯辅音占位符并永久常驻，
    永不被 TTL 清理或超量淘汰，确保多轮会话或长任务调用工具时稳定还原。

    三阶段：① 锁内取快照 → ② 锁外派生目标映射 → ③ 锁内换表并补 `_RECENT_*`。
    """
    global _CUSTOM_WORD_FWD, _CUSTOM_WORD_REV
    now = time.time()
    # ⚠️ 这里必须用纯函数 `_sorted_custom_words()`，**不能**用带缓存的
    # `_custom_words_sorted()`：后者在发现词表变化时会回调 `_sync_custom_word_mappings()`，
    # 而 `_SYNC_LOCK` 是不可重入的 `Lock` —— 同线程二次获取直接自锁死
    # （实测：单测套件卡在 CustomWordSuffixCollisionTests，整个门禁被超时杀掉）。
    # 我们就是同步本身，不需要（也不应该）再触发一次同步。
    active_words = {}
    for word, label in _sorted_custom_words():
        if word and _custom_word_enabled(word, label):
            active_words[word] = label

    # ① 快照。避让集合必须并入**全局后缀索引**（_RECENT_SUFFIX，含规则/NER/历史已签发的
    #    活跃 token），不能只避让自定义词自己的后缀：否则新词一旦撞上某个活跃 token 的
    #    后缀（标签相同时 = 完整 token 相同），下面 `_RECENT_REV[tok] = ...` 会把那个
    #    token 静默改指向新词——换会话 / 会话过期后 restore 会把 A 的原文填到 B 的位置上。
    #    后缀空间 19^6≈4700 万、活跃至多 8000 条（_RECENT_MAX，2026-11-02 由 2000 提升），
#    实测约 1.7e-4/词，撞上即静默错值。
    with _STATE_LOCK:
        prev_fwd = dict(_CUSTOM_WORD_FWD)                              # word -> token
        prev_labels = {tok: rec[1] for tok, rec in _CUSTOM_WORD_REV.items()}
        used_suffixes = {
            _token_suffix(tok) for tok in _CUSTOM_WORD_REV
        } | set(_RECENT_SUFFIX)

    # ② 锁外派生：只有「新增词」与「标签变更词」要真的算后缀，未变词直接沿用。
    new_fwd, new_rev, reissued = {}, {}, []
    for word, label in active_words.items():
        tok = prev_fwd.get(word)
        if tok is not None and prev_labels.get(tok) == label:
            new_fwd[word] = tok
            new_rev[tok] = [word, label, now]
            continue
        # 旧 token 的后缀**故意不**从 used_suffixes 释放：释放后新词可能复用刚被
        # 换掉的 token 形态（标签相同时就是同一个 token），客户端历史里那条旧
        # 占位符会被还原成新词的原文 —— 替换错值比不替换危险得多。
        suffix = _deterministic_suffix(word, used_suffixes)
        used_suffixes.add(suffix)
        tok = "{{%s_%s}}" % (_safe_label(label), suffix)
        new_fwd[word] = tok
        new_rev[tok] = [word, label, now]
        reissued.append((word, tok, label))

    # ③ 锁内换表（整体换对象发布，读者只会看到上一代或新一代）。
    with _STATE_LOCK:
        for word, prev_tok in prev_fwd.items():
            tok = new_fwd.get(word)
            if tok is None:
                # 词被移除 / 禁用：只从**永久映射**里摘掉（下面的换表已经做到），
                # `_RECENT_FWD/_REV` 里那条必须留着 —— 客户端历史里已签发的占位符
                # 还得靠复用表还原，TTL 到期由 `_prune_recent` 回收。
                # 曾在这里连 `_RECENT_REV` 一起 pop，直接让 FWD/REV 不互逆
                # （压测实测 30 例），且旧占位符再也还原不出来。
                continue
            if tok != prev_tok:
                # 标签变更 → 换了 token：旧 token 要连 `_RECENT_REV` 与后缀索引
                # 一起注销，否则它会带着旧标签长驻成孤儿（`_prune_recent` 只按 FWD
                # 扫，碰不到）。
                _CUSTOM_WORD_REV.pop(prev_tok, None)
                _RECENT_REV.pop(prev_tok, None)
                _suffix_index_del(prev_tok)
        _CUSTOM_WORD_FWD = new_fwd
        _CUSTOM_WORD_REV = new_rev
        for word, tok, label in reissued:
            prev = _RECENT_FWD.get(word)
            if prev and prev[0] != tok:
                # 预热/历史带进来的旧 token：换新 token 后必须注销，否则它会留在
                # REV 与后缀索引里长驻成孤儿（_prune_recent 只按 FWD 扫，碰不到）
                _RECENT_REV.pop(prev[0], None)
                _suffix_index_del(prev[0])
            _RECENT_FWD[word] = [tok, label, now]
            _RECENT_REV[tok] = [word, label, now]
            # 步②可能与并发签发抢同一后缀（快照到落表之间新签出的 token）：
            # `_suffix_index_add` 撞车时把该后缀标为歧义、退出兜底匹配 —— 只会少还原，
            # 不会还原成错值。
            _suffix_index_add(tok)


def _request_scope(body):
    """请求扫描范围摘要（只含计数，不落原文）。说明日志 dialog 为何可能远少于 count。"""
    scope = {
        "msg_count": 0,
        "roles": {},
        "has_system": False,
        "has_tools": False,
        "latest_user_len": 0,
        "scan": "full_body",  # 当前策略：messages/system/tools 等全量递归脱敏
    }
    if not isinstance(body, dict):
        return scope
    inner = _ccpa_inner(body)
    msgs = body.get("messages")
    if isinstance(msgs, list):
        scope["msg_count"] = len(msgs)
        for m in msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "other") or "other"
            scope["roles"][role] = scope["roles"].get(role, 0) + 1
            if role == "system":
                scope["has_system"] = True
            if role in ("tool", "function"):
                scope["has_tools"] = True
        for m in reversed(msgs):
            if isinstance(m, dict) and str(m.get("role") or "") == "user":
                t = _msg_text(m.get("content")) or ""
                scope["latest_user_len"] = len(t)
                break
    contents = inner.get("contents") if isinstance(inner, dict) else None
    if isinstance(contents, list):
        scope["msg_count"] = scope["msg_count"] or len(contents)
        for c in contents:
            if not isinstance(c, dict):
                continue
            role = str(c.get("role") or "other") or "other"
            scope["roles"][role] = scope["roles"].get(role, 0) + 1
            for part in (c.get("parts") or []):
                if isinstance(part, dict) and ("functionCall" in part or "functionResponse" in part):
                    scope["has_tools"] = True
        for c in reversed(contents):
            if isinstance(c, dict) and str(c.get("role") or "") == "user":
                u_parts = [p.get("text") for p in (c.get("parts") or [])
                           if isinstance(p, dict) and isinstance(p.get("text"), str)]
                if u_parts:
                    scope["latest_user_len"] = sum(len(x) for x in u_parts)
                break
    if body.get("system") or (isinstance(inner, dict) and (inner.get("systemInstruction") or inner.get("system_instruction"))):
        scope["has_system"] = True
        scope["roles"]["system"] = scope["roles"].get("system", 0) + 1
    if body.get("tools") or body.get("functions") or (isinstance(inner, dict) and inner.get("tools")):
        scope["has_tools"] = True
    for key in ("prompt", "input", "instructions", "contents"):
        target = inner if (key == "contents" and isinstance(inner, dict) and key not in body) else body
        if key in target and target[key] not in (None, "", [], {}):
            scope["roles"][key] = scope["roles"].get(key, 0) + 1
    return scope


def _collect_role_texts(body):
    """脱敏前各角色/字段文本，用于命中归因（仅内存，不写日志原文）。

    用 list 累积再 join，避免 += 字符串拼接的 O(n²) 复制（大 body 会话历史可上百 KB）。
    """
    bags = {}

    def add(role, text):
        if not isinstance(text, str) or not text:
            return
        bags.setdefault(role, []).append(text)

    if not isinstance(body, dict):
        return {k: "\n".join(v) for k, v in bags.items()}
    inner = _ccpa_inner(body)
    msgs = body.get("messages")
    if isinstance(msgs, list):
        for m in msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "other") or "other"
            add(role, _msg_text(m.get("content")))
            # tool_calls / function_call 参数常带历史真实值
            for tc in m.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
                args = fn.get("arguments")
                if isinstance(args, str):
                    add("tool", args)
            fc = m.get("function_call")
            if isinstance(fc, dict) and isinstance(fc.get("arguments"), str):
                add("tool", fc["arguments"])
    contents = inner.get("contents") if isinstance(inner, dict) else None
    if isinstance(contents, list):
        for c in contents:
            if not isinstance(c, dict):
                continue
            role = str(c.get("role") or "user") or "user"
            for part in (c.get("parts") or []):
                if not isinstance(part, dict):
                    continue
                if isinstance(part.get("text"), str):
                    add(role, part["text"])
                fcall = part.get("functionCall")
                if isinstance(fcall, dict) and "args" in fcall:
                    try:
                        add("tool", json.dumps(fcall["args"], ensure_ascii=False))
                    except Exception:
                        pass
                fresp = part.get("functionResponse")
                if isinstance(fresp, dict) and "response" in fresp:
                    try:
                        add("tool", json.dumps(fresp["response"], ensure_ascii=False))
                    except Exception:
                        pass
    if isinstance(inner, dict):
        for skey in ("systemInstruction", "system_instruction"):
            si = inner.get(skey)
            if isinstance(si, dict):
                for part in (si.get("parts") or []):
                    if isinstance(part, dict) and isinstance(part.get("text"), str):
                        add("system", part["text"])
    for key in ("system", "prompt", "instructions"):
        v = body.get(key)
        if isinstance(v, str):
            add(key if key != "system" else "system", v)
        elif isinstance(v, list):
            add(key, _msg_text(v))
    inp = body.get("input")
    if isinstance(inp, str):
        add("input", inp)
    elif isinstance(inp, list):
        for part in inp:
            if isinstance(part, str):
                add("input", part)
            elif isinstance(part, dict):
                add(str(part.get("role") or "input"), _msg_text(part.get("content")))
    return {k: "\n".join(v) for k, v in bags.items()}


def _hit_roles_for(orig, role_texts):
    if not orig or not role_texts:
        return []
    hit = []
    for role, text in role_texts.items():
        if orig in text:
            hit.append(role)
    return hit


# ===== 占位符后缀字符集（0.1.13 起改用纯辅音，旧的 hex6 仍然认） =====
#
# 起因：模型会把 hex 后缀当成可以做算术的数。实测生产库 8798 条 RESTORE 里
# 36 条（0.41%）有占位符没还原，其中 92/97 是 IPPRIVATE——模型看到
# {{IPPRIVATE_83fc6a}}（对应 192.168.119.5），把 83fc 当网段前缀、6a 当主机位，
# 于是自己造出 {{IPPRIVATE_83fc00}} 表示子网、{{IPPRIVATE_83fc02}} 表示网关。
# 这两个 token 我们从没签发过，还原不了，也绝不许猜（见 _lookup 的长注释）。
#
# 六位十六进制**长得就是一个能拆开计算的数**，这是诱因本身。换成纯辅音后
# 后缀没有任何数值可读性，模型没有「改后缀」这个动作可做。
# 注意这只降低诱因，不构成保证——真出现了仍然走 unresolved 如实上报。
#
# 为什么是辅音而不是全字母：
# - _LOOSE_PLACEHOLDER_RX 是**不带花括号**匹配的（模型常把 {{}} 剥掉）。若放宽成
#   [0-9a-z]{6}，`HTTP_status` / `MAX_buffer` 这类代码标识符会命中，每次白查一次表。
#   辅音表不含 aeiou，天然与英文单词不相交（status 含 a、u，匹配不上）。
# - 去掉 l/i/o 是因为与 1/0 形近，模型复述时容易串。
# 熵：19^6 ≈ 4700 万 > hex6 的 1677 万，冲突概率反而更低。
_TOKEN_ALPHABET = "bcdfghjkmnpqrstvwxz"
# 新旧后缀的并集。写并集而不是放宽字符类：存量占位符（客户端历史对话里、
# 事件库预热回来的）全是 hex6 必须继续认，同时不把匹配面扩到英文单词。
_SUFFIX_PAT = r"(?:[0-9a-f]{6}|[bcdfghjkmnpqrstvwxz]{6})"

# 标签字符类（唯一定义源）：ASCII 大写字母数字 + CJK 统一表意文字。
# 所有占位符正则都用它拼，避免「改一处漏一处」：漏改的那处会让中文标签的 token
# 静默不匹配（表现为打码正常、还原全丢，且事件里计成 unresolved）。
# 允许中文的理由见 `_LABEL_SAFE_RX` 上方注释。
_LABEL_PAT = r"[A-Z0-9\u4e00-\u9fff]{1,12}"
# 宽松修正遍额外允许小写与下划线（模型会改写大小写、把 IPPRIVATE 补成 IP_PRIVATE）
_LABEL_PAT_LOOSE = r"[A-Za-z0-9_\u4e00-\u9fff]{1,12}"
_LABEL_LOOSE_FULL_RX = re.compile(r"^" + _LABEL_PAT_LOOSE + r"$")

# 完整占位符 / 行尾半截占位符（流式时可能被切在两个 chunk 之间）
_PLACEHOLDER_RX = re.compile(r"\{\{" + _LABEL_PAT + r"_" + _SUFFIX_PAT + r"\}\}")
# 兼容内部空白与标签改写的双花括号占位符（用于还原时的容错第一遍）
# 覆盖模型习惯在 {{ 与标签之间加空格（如 Jinja 语法风格 `{{ APIKEY_xxxx }}`），
# 避免原先按宽松正则替换导致留下 `{{ ` 和 ` }}` 破坏工具命令。
_BRACED_PLACEHOLDER_RX = re.compile(
    r"\{\{\s*(" + _LABEL_PAT_LOOSE + r")_(" + _SUFFIX_PAT + r")\s*\}\}"
)
# 「裸露 / 半残」占位符：模型经常把 {{ }} 剥掉或只剩一半再吐回来。
#
# 实测（deepseek-v4-flash，真实调用）：让它把脱敏后的 token 拼进一条 curl，
# 输出是 `X-Setup-Token: SECRET_b5a53c` —— 花括号没了。原因很直白：
# {{...}} 在 Jinja/Handlebars/Vue 里就是模板语法，模型写命令时会顺手"整理"掉。
# 严格正则匹配不到 → 整个还原被跳过 → 用户拿到一个假 token 去执行。
#
# 这条只做兜底修复，且**只替换我们自己发过的 token**（必须能在会话/复用表里查到），
# 所以替换面上不存在误伤。但「LABEL_后缀 正常文本不会自然出现」只对**带花括号**形态成立：
# 无花括号的裸 hex6 形态会被日期串/短哈希命中（2026-10-13 真机实测），
# 替换查不到时原样放行，**计数**面上裸 hex6 已单独收紧（判据见 `_loose_sub`）。
_LOOSE_PLACEHOLDER_RX = re.compile(
    r"\{{1,2}\s*(" + _LABEL_PAT_LOOSE + r"_" + _SUFFIX_PAT + r")\s*\}{0,2}"
    r"|(" + _LABEL_PAT + r"_" + _SUFFIX_PAT + r")"
)
# 行尾半截占位符（流式时可能被切在两个 chunk 之间），需要扣住等下一块拼。
#
# 反斜杠必须进入缓冲范围：模型输出 `\{\{X\}\}` 时，chunk 边界可能正好落在
# 反斜杠与花括号之间（实测：不认反斜杠时 32 个切点里有 23 个会漏出 `\{\` 残渣，
# 因为第一个 chunk 只被扣下 `{`、反斜杠已经发出去了）。反斜杠必须和花括号
# 一起扣住才拼得回来。
#
# 花括号那一段必须写成 `(?:\\{0,3}\{){1,3}`，与 _ESCAPED_PLACEHOLDER_RX 同构：
# 两个花括号之间也夹着反斜杠（`\ { \ {`），写成 `\{\{?` 只能从内层花括号开始
# 匹配，外层反斜杠照样漏出去。
#
# **无上限的反斜杠量词必须封顶**（`\\*`→`\\{0,3}`、`\\+`→`\\{1,3}`）：否则本正则
# 在「连续反斜杠、末尾又不是反斜杠」的文本上会退化成 O(N²) 回溯。实测 8192 个
# 反斜杠：第一分支 `(?:\\*\{){1,3}...` 耗时 20ms，封顶后 0.12ms；`\\+$` 分支
# 耗时 133ms，封顶后 0.14ms —— **`\\+$` 才是主因**（无上限的 `\\+` 在每个非末尾
# 位置都要逐次回吐，每位置 O(N)）。封顶后整条正则为线性。
# 真实转义形态最多 3 个反斜杠（`\\\{\\\{`），3 够用；`\\{1,3}$` 与 `\\+$` 语义
# 等价（search 从最左成功位置开始），只是扣留范围由「全部反斜杠」收窄为
# 「末尾 1~3 个」—— 4 层以上转义不存在，收窄无影响。
#
# 末尾那个 `\\{1,3}$` 分支单独列出，是为了「切点正好落在反斜杠与花括号之间」：
# 此时 chunk 以裸反斜杠结尾，看不出来它后面要跟花括号，只能先扣住。代价是
# 普通文本里以反斜杠结尾的 chunk（Windows 路径 `C:\Users\`、行继续符）也会
# 多扣一个 chunk —— 内容不会丢，下一块或收尾时照常发出，只是晚一个 chunk。
# 换来的是转义形态在**全部 32 个切点**上都还原干净（不扣反斜杠时实测 23 个
# 切点会漏残渣，扣了之后为 0）。
#
# `{` 本身仍然是必需的——所以不含花括号的普通文本（`C:\Users\` 之外，
# 比如「今天天气」）不会被扣住。
_PARTIAL_RX = re.compile(
    r"(?:\\{0,3}\{){1,3}\s{0,4}[A-Za-z0-9_\u4e00-\u9fff]{0,20}\s{0,4}\\{0,3}\}?\\{0,3}$"
    r"|\\{1,3}$"
    r"|%7[Bb]%7[Bb](?:%20|\s){0,4}(?:[A-Za-z0-9_\u4e00-\u9fff\s]|%(?!7[Dd])[0-9A-Fa-f]{2}){0,56}(?:%7[Dd](?:%7?)?|%[0-9A-Fa-f]?)?$"
    r"|%7[Bb](?:%7?)?$"
    r"|%7?$")
# 扣留上限：必须 ≥ _PARTIAL_RX 能匹配出的最长片段，否则「扣不下」会退化成
# 「就地处理半截占位符」——比如此前是 24，而二次转义的完整片段长 25，
# 于是它总是不被扣留、还原后留下 `\\}` 残渣。
# 反斜杠与空白都封顶后，转义分支的理论上限 = 47；URL 编码分支（12 字中文标签
# 经 UTF-8 编码约 36 个 `%XX`，加上前后 `%7B%7B` / `%20` / `_后缀` / `%7D%7`）
# 理论上限 = 6 + 12 + 56×3 + 6 = 192，故放到 192。
#
# 注意：9265 行的扣留判据是 `len(m.group()) <= _PARTIAL_MAX`，所以**正则理论上限与
# `_PARTIAL_MAX` 必须同步**：正则放庿而上限不动，那些片段会被判成“扣不下”、退化成
# 就地处理半截占位符；反之上限大于正则则只是多留几十个字符（无损，但无意义）。
# 当前典型用量：12 字中文标签只占 43 项（middle 上限 56），余量 13 项；
# 能突破的那一条是长于 19 字的中文标签（每字 3 项），现有标签体系不会产生这种。
# 保持小而具体：只是「一段疑似半截占位符」，不是缓冲任意文本。
_PARTIAL_MAX = 192
# URL 百分号编码形态：`%7B%7B%E7%BC%96%E5%8F%B7_vrsmgp%7D%7D`（Markdown `file:///` 链接等）。
# 模型生成文件/网页链接时常把 `{{...}}` 与中文标签一起 percent-encode；若不还原，
# 不仅链接失效，UTF-8 编码末字节（如 `%B7`）还会与 `_后缀` 拼出 `B7_vrsmgp` 被
# `_LOOSE_PLACEHOLDER_RX` 误吃并报出大量 unresolved（2026-11-18 实测）。
# `[A-Za-z0-9_\u4e00-\u9fff]` 与 `%(?!7[Dd])[0-9A-Fa-f]{2}` 首字符完全不相交，线性匹配。
_URL_PLACEHOLDER_RX = re.compile(
    r"%7[Bb]%7[Bb](?:%20|\s){0,4}"
    r"((?:[A-Za-z0-9_\u4e00-\u9fff]|%(?!7[Dd])[0-9A-Fa-f]{2}){1,48}?)"
    r"(?:_|%5[Ff])(" + _SUFFIX_PAT + r")"
    r"(?:%20|\s){0,4}%7[Dd]%7[Dd]"
)
# 从完整占位符里拆出 label 与后缀。多处要用，别再各写各的正则——
# 0.1.12 就有三处各自写死 [0-9a-f]{6}，改格式时漏一处就是静默失效。
_PLACEHOLDER_PARTS_RX = re.compile(r"^\{\{(" + _LABEL_PAT + r")_(" + _SUFFIX_PAT + r")\}\}$")
# 转义形态：模型把 {{ }} 当成需要转义的字符，输出 \{\{X\}\}。
#
# 反斜杠要允许「每个花括号前后都有、且不止一个」，两个原因都是实测/推演出来的：
# - 反斜杠在**每个**花括号前后都要允许：真实输入是 `\ { \ { X \ } \ }`，两个
#   花括号**之间也夹着反斜杠**，`(?:\\)?\{\{(?:\\)?(...)` 这种写法连门都进不去；
# - 模型还会二次转义（`\\{\\{X\\}\\}`，它在按 JSON 的规则思考），只允许一个
#   反斜杠会剩下 `\\{\\` 残渣 —— 与不修没区别。
#
# 量词写成 `\\{0,3}` 而不是 `\\*`：**上限本身就是性能要求**。`\\*` 无上限时，
# 在「连续反斜杠、后面并没有花括号」的文本上，每个起始位置都要把剩余的反斜杠
# 全部回吐一遍才失败 → O(N²)。实测（N 个反斜杠 + 一个下划线）：
# 1024→0.30ms、4096→4.57ms、8192→18.2ms、16384→72.9ms、32768→293ms；
# 封顶后 0.013 / 0.052 / 0.105 / 0.224 / 0.405ms，线性。
# 3 足够（真实转义最多两层 `\\{\\{`），且 _PARTIAL_RX 取同一个上限，
# 两遍对同一形态的判定才不会错位。
#
# 花括号组写成 `{1,3}` 而不是 `{1,2}`：流式还原时 _PARTIAL_RX 会把行尾的裸
# 反斜杠也扣住（否则切点落在反斜杠与花括号之间就漏残渣），于是下一块拼起来的
# 文本可能多带一层反斜杠/花括号，这里要能容忍。
#
# 已知代价（写在这里以免日后当成 bug 追）：反斜杠紧贴在占位符左侧时会被一并
# 吃掉，所以「Windows 路径分隔符 + 标签被改写过的占位符」这种组合会少一个 `\`。
# 常规形态（标签完好）由严格遍先处理，走不到这里，所以暴露面很窄；而且一旦
# 查不到原文就原样放回，不会误吃。
#
# 与 _LOOSE_PLACEHOLDER_RX 的分工：这一条**必须带花括号**，因此只用在严格遍
# 与转义遍；不带花括号的形态仍交给宽松正则，且宽松正则不许走后缀索引
# （理由见 _RECENT_SUFFIX 的注释）。
_ESCAPED_PLACEHOLDER_RX = re.compile(
    r"(?:\\{0,3}\{){1,3}(?:\\{0,3})\s*(" + _LABEL_PAT_LOOSE + r")_(" + _SUFFIX_PAT + r")\s*(?:\\{0,3}\}){1,3}",
    re.IGNORECASE,
)
# 从「带花括号但标签可能被改写」的形态里取后缀。标签允许含下划线：
# 模型会自己把 `IPPRIVATE` 补成 `IP_PRIVATE`，用 _PLACEHOLDER_PARTS_RX
# （标签字符类不含下划线）解析不了这种。
_ANY_BRACED_SUFFIX_RX = re.compile(
    r"^\{\{\s*(" + _LABEL_PAT_LOOSE + r")_(" + _SUFFIX_PAT + r")\s*\}\}$",
    re.IGNORECASE,
)

# ── 「字母表外后缀」的双花括号占位符形态（只做归因/计数，绝不还原）────────────
# 实测（2026-12-21 真机）：Gemini 会把占位符抄错、或自己编一个后缀 ——
#   · `{{ORGNAME_mhtpjj}}`：后缀合法但从未签发 → 第一遍查表失败，计 foreign；
#   · `{{ORGNAME_ykhxjk}}`：后缀带 `y`，不在签发字母表 `bcdfghjkmnpqrstvwxz` 里，
#     连 `_SUFFIX_PAT` 都过不了 → 严格/宽松/转义/归因正则全不认它：
#     `placeholder_seen` 判 False（状态被错记成 `not_mentioned`，看起来像「模型
#     没提占位符」），`foreign` 计数也是 0（真机 RESTORE #313421）。
# 这条只认「双花括号 + Maskit 风格标签（`_LABEL_PAT`） + 6 位**纯小写**字母」：
#   · 只进归因（`_response_has_placeholder_shape`）与 `foreign` 计数
#     （`restore()` 第五遍 / `_count_orphans_without_session`）；
#   · 绝不进还原/查表路径 —— 没有映射可查，本来也还原不了；
#   · 标签要求大写/CJK、后缀要求纯小写字母：Jinja 模板 `{{ app_config }}`
#     这类正文写法因此不会命中；
#   · 合法后缀（`_SUFFIX_PAT`）在代码里排除 —— 它们已由第一遍还原/计账处理，
#     不能重复计。
_ODD_ALPHABET_BRACED_RX = re.compile(
    r"\{\{\s*(" + _LABEL_PAT + r")_([a-z]{6})\s*\}\}"
)
_VALID_SUFFIX_FULL_RX = re.compile(r"\A" + _SUFFIX_PAT + r"\Z")


def _odd_braced_placeholders(text):
    """产出「双花括号 + Maskit 风格标签 + 6 位小写字母但后缀不在签发字母表」的
    `(whole, suffix)`。仅用于归因 / `foreign` 计数，绝不参与还原（2026-12-21）。"""
    for m in _ODD_ALPHABET_BRACED_RX.finditer(text):
        suffix = m.group(2)
        if _VALID_SUFFIX_FULL_RX.match(suffix):
            continue
        yield m.group(0), suffix


def _token_suffix(token):
    """取 token 的 6 位后缀（小写）；形态不对返回空串。

    用字符串切分而不是正则：`{{LABEL_suffix}}` 里 label 由 _safe_label 保证
    不含下划线，所以最后一个下划线之后就是后缀；对模型改写过的
    `{{IP_PRIVATE_x}}` 同样成立。
    """
    if not isinstance(token, str) or not token.startswith("{{") or not token.endswith("}}"):
        return ""
    body = token[2:-2].strip()
    if "_" not in body:
        return ""
    return body.rsplit("_", 1)[1].lower()


def _token_label(token):
    """取 token 的标签部分（原样，未归一化）；形态不对返回空串。"""
    if not isinstance(token, str) or not token.startswith("{{") or not token.endswith("}}"):
        return ""
    body = token[2:-2].strip()
    if "_" not in body:
        return ""
    return body.rsplit("_", 1)[0]


def _suffix_indexable(suffix):
    """该后缀是否允许进索引：必须 6 位纯辅音。

    hex6 后缀不进索引，原因见 _RECENT_SUFFIX 注释（代码里 `_abc123` 太常见，
    进索引就会误替换）。
    """
    return len(suffix) == 6 and all(c in _TOKEN_ALPHABET for c in suffix)


# ── 已签发后缀台账：把「映射丢了」与「压根不是本机签的」分开 ──────────────
#
# 解决什么（真机事件库实测）：面板上的「还原失败」把两类东西混进同一个数字——
#   · 本机签发过、但映射已丢（复用表淘汰 / 会话被扫 / 重启后没预热回来）：
#     这是**真的要排查**的还原失败；
#   · 从未由本机签发过的占位符形态字符串：客户端历史里携带的外来 token、
#     对话里写的文档示例（后缀清一色同一个字母那种）、模型自己编的。本机无论
#     如何都还原不了它们，算成「还原失败」只会让指标长期虚高——实测当天 4 条
#     未还原里 0 条属于前者，15 条历史共 69 个样本 0 个命中已签发集合。
#
# 台账只存 6 位后缀本身（随机指纹），不含原文、不含标签，也不落盘：
# 启动时由 `_warmup_recent_from_db` 从事件库预热（与复用表同一份来源），运行期由
# `_suffix_index_add` 增量登记。因此它的语义是「**本机近期签发过**」——超出事件库
# 保留期/预热窗口的老 token 会落到「外来」一侧，而那时它们的映射本来也早已不可还原。
_ISSUED_SUFFIXES = {}          # suffix -> 登记时刻（dict 保插入序，封顶时按序淘汰）
_ISSUED_SUFFIXES_MAX = 200000  # 内存上界；正常用量（7 天约 700 条）远够


def _note_issued_suffix(suffix):
    """登记「本机签发过这个后缀」。调用方必须已持 `_STATE_LOCK`。

    封顶后按登记顺序淘汰最老的一批：判据退化成「近期签发过」，老 token 落到
    「外来」一侧——这与事实相符（那时它们的映射早已过了 TTL，本来就还原不回来）。
    """
    sfx = str(suffix or "").lower()
    if len(sfx) != 6:
        return
    if sfx in _ISSUED_SUFFIXES:
        _ISSUED_SUFFIXES[sfx] = time.time()
        return
    if len(_ISSUED_SUFFIXES) >= _ISSUED_SUFFIXES_MAX:
        for _ in range(max(1, _ISSUED_SUFFIXES_MAX // 10)):
            _ISSUED_SUFFIXES.pop(next(iter(_ISSUED_SUFFIXES)), None)
    _ISSUED_SUFFIXES[sfx] = time.time()


def _issued_suffix(suffix):
    """该后缀是否由本机签发过。

    自带 `_STATE_LOCK`（RLock，可重入）：热路径调用点已在锁内，而
    `_count_orphans_without_session` 这类计数路径在锁外，统一由本函数持锁。
    """
    sfx = str(suffix or "").lower()
    if not sfx:
        return False
    with _STATE_LOCK:
        return sfx in _ISSUED_SUFFIXES


def _suffix_index_add(token):
    """登记后缀索引。**撞车即置为不可用，绝不覆盖、也绝不保留其一。**

    新 token 由 _new_token 保证后缀不与索引冲突，所以撞车只可能来自事件库
    预热/客户端历史带进来的历史 token。无论保留哪一个，都会让「按后缀反查」
    把 A 的原文答到 B 的位置上，所以撞车后该后缀直接退出兜底匹配——代价只是
    这个后缀不参与兜底，退化成改动前的行为。**替换错值比不替换危险得多。**

    **必须值比较（!=），不能对象身份比较（is not）**：预热走 json.loads、
    客户端历史走 sqlite 取出，拿到的 token 与索引里已存的那个**值相等但对象
    不同**。用 `is not` 会让「同一个 token 被登记两次」被误判成撞车，后缀
    永久退出兜底（且运行时补登记救不回来，见 _recall_token）。实测：预热里
    同一 token 出现 ≥2 条事件是常态（复用表的设计目的就是跨请求复用），
    于是大面积静默失效、用户只看到占位符没被还原。
    """
    sfx = _token_suffix(token)
    if not _suffix_indexable(sfx):
        return
    tables = _tables()
    with _STATE_LOCK:
        # 签发台账与后缀索引同处一个临界区：判据读的就是这里写进去的东西，
        # 分开加锁会让「刚签发的 token 立刻被判定为外来」出现窗口。
        # @guard G746 文件任务后缀登记进活跃注册表（供全局/并发任务双向避让）；
        # 隔离作用域不写全局签发台账（_note_issued_suffix 是进程级诊断 ledger）。
        job = _current_file_job()
        if job is not None:
            _FILE_JOB_SUFFIXES.setdefault(job, set()).add(sfx)
            _FILE_SUFFIX_ACTIVE.add(sfx)
        else:
            _note_issued_suffix(sfx)
        cur = tables.suffix.get(sfx)
        if cur is None:
            tables.suffix[sfx] = token
        elif cur != token:
            # _SUFFIX_AMBIGUOUS 是 object()，与任何字符串 != 恒真 -> 撞车标记不会被
            # 后续登记抹掉；真撞车（两个不同 token 抢同一后缀）的语义不变。
            tables.suffix[sfx] = _SUFFIX_AMBIGUOUS


def _suffix_index_del(token):
    """注销后缀索引。只删「确实指向本 token」的条目。

    撞车标记不会被删：它本来就不指向任何具体 token，而恢复成「指向剩下的那个」
    又会重新引入歧义。撞车只在预热历史数据时可能发生（新 token 已保证后缀唯一），
    条数极少，留着不影响内存。
    """
    sfx = _token_suffix(token)
    tables = _tables()
    with _STATE_LOCK:
        if sfx and tables.suffix.get(sfx) == token:
            tables.suffix.pop(sfx, None)


def _suffix_real_token(token):
    """按后缀反查出**真实签发的 token**；不满足全部条件返回 None。

    与 _lookup_by_suffix 拆开，是为了让调用方能拿到真实 token 去做记账
    （restored_tokens 里存的是签发时的原 token，不是模型改写后的形态）。

    调用点必须**已经保证 token 带花括号**（严格遍与转义遍）。裸 token 不许
    走这里：流式响应里它可能只是被 chunk 切开的残片（实测 `ATE_zwndfk`），
    按后缀命中后会把残片替换成明文，拼出一条错的命令。

    **标签必须归一化后相等，或属于同一凭据互通族**（`_safe_label` 去大小写、去下划线）：
    - `{{IP_PRIVATE_x}}` / `{{ipprivate_x}}` → 归一到 `IPPRIVATE`，命中；
    - `{{PASSWORD_x}}` / `{{SECRET_x}}` 与 `CONNSTR` → 同属凭据互通族，命中；
    - `{{HOST_x}}` → `HOST` != `IPPRIVATE` 且不属同族，**拒绝**，原样放回并计入 unresolved。

    为什么不做「只看后缀、标签随便」的完全宽松匹配：后缀虽然只有 47M 分之一
    的碰撞概率，但一旦碰撞就是**把 A 的原文（真实内网 IP、手机号）替换到 B 的
    位置上**，属于静默替换错值。凭据族同义互通安全是因为撞车后缀已被剔除且
    同属凭据范畴；其他标签仍坚持相等校验。
    """
    m = _ANY_BRACED_SUFFIX_RX.match(token)
    if not m:
        return None
    real = _tables().suffix.get(m.group(2).lower())
    if not isinstance(real, str) or real == token:
        # None = 没登记过；_SUFFIX_AMBIGUOUS = 该后缀撞车、已退出兜底；
        # real == token 说明精确路径刚查过且落空，再查一次没意义
        return None
    lab_in = _safe_label(m.group(1))
    lab_real = _safe_label(_token_label(real))
    if not _labels_compatible(lab_in, lab_real):
        return None
    return real


def _lookup_by_suffix(token, sid):
    """按后缀反查原文（容错路径）。判定逻辑见 _suffix_real_token。"""
    real = _suffix_real_token(token)
    if real is None:
        return None
    return _lookup(real, sid)


class Edit(NamedTuple):
    """一次「原文 → 占位符」替换，坐标为**该次替换发生时**的文本坐标系。"""
    start: int      # 闭
    end: int        # 开
    token: str      # 替换后的占位符（部分替换时仅为替换捕获组的占位符）


def _mask_excluding_placeholders_ed(text, rx, sub_fn, group_idx=0):
    """同 _mask_excluding_placeholders，额外返回本次替换产生的 Edit 列表。

    Edit 坐标为**入参 text 的坐标系**（即本趟开始时的坐标系）。
    对 text 做正则替换，但跳过已有的占位符片段（防污染）。
    """
    if not text:
        return text, []

    edits = []
    result = []
    last_end = 0

    def _process_chunk(chunk, base):
        chunk_out = []
        c_last = 0
        for m in rx.finditer(chunk):
            repl = sub_fn(m)
            chunk_out.append(chunk[c_last:m.start()])
            chunk_out.append(repl)
            c_last = m.end()
            if repl != m.group(0):
                if group_idx == 0:
                    edits.append(Edit(base + m.start(), base + m.end(), repl))
                else:
                    gs, ge = m.span(group_idx)
                    prefix_len = gs - m.start()
                    suffix_len = m.end() - ge
                    tok = repl[prefix_len:len(repl) - suffix_len] if suffix_len else repl[prefix_len:]
                    edits.append(Edit(base + gs, base + ge, tok))
        chunk_out.append(chunk[c_last:])
        return "".join(chunk_out)

    for m in _PLACEHOLDER_RX.finditer(text):
        before = text[last_end:m.start()]
        if before:
            result.append(_process_chunk(before, last_end))
        result.append(m.group())
        last_end = m.end()

    tail = text[last_end:]
    if tail:
        result.append(_process_chunk(tail, last_end))

    if not edits and last_end == 0:
        return text, []

    return "".join(result), edits


def _mask_excluding_placeholders(text, rx, sub_fn, group_idx=0):
    """对 text 做正则替换，但跳过已有的占位符片段（防污染）。

    薄封装：转调 _mask_excluding_placeholders_ed 并丢弃 edits。
    """
    new_text, _ = _mask_excluding_placeholders_ed(text, rx, sub_fn, group_idx=group_idx)
    return new_text


# ── NER（语义实体识别）辅助 ───────────────────────────────────────────────────
# NER 是概率模型，与上面那套确定性规则之间有三条硬边界：
#   1. 必须排在确定性规则之后跑，同一原文以确定性命中为准；
#   2. 只能**按区间**替换，且与已有占位符相交时只脱敏「非占位符片段」；
#   3. 长度上限 / 时间预算 / 失败可见性由 ner_engine 负责（见该模块头部成本模型）。
# 先前的实现在这里踩了两个坑（均实测复现，2026-09-19）：
#   - `not _PLACEHOLDER_RX.search(orig)` 守卫是**整段丢弃**：多轮历史带回的占位符
#     会把同一实体（含其中的明文）整段放过；
#   - 用 `re.compile(re.escape(orig))` 做**全文子串替换**：实体在长文本里出现 N 次
#     就扫 N 遍全文（10 万字符实测 69 秒），而这段跑在 mitmproxy 的 asyncio 事件
#     循环上，会冻结全部 upstream 端口的连接。
_NER_WARNED = set()


def _ner_warn_once(key, msg):
    """NER 的失败必须可见（静默降级等于「以为开了、其实没脱」），但同类只记一次。"""
    try:
        import ner_engine
        if hasattr(ner_engine, "record_skip"):
            ner_engine.record_skip(key, msg)
    except Exception:
        pass
    if key in _NER_WARNED:
        return
    _NER_WARNED.add(key)
    try:
        _log(f"[transparent] {msg}")
    except Exception:
        pass


@contextlib.contextmanager
def _ner_doc_budget(seconds, *, deadline=None, cancel_event=None, patient=False):
    """给一段连续调用（如整份 Office 文档逐 run 脱敏）设 NER 总预算。

    单条短文本实测约 10ms，几千个 run 会线性堆到分钟级，而扩展侧 HTTP 超时更短，
    用户看到的就是「文件没脱敏」。超预算后只停用语义识别，确定性规则照常生效。
    """
    try:
        import ner_engine
    except Exception:
        yield
        return
    if deadline is None and cancel_event is None and not patient:
        ner_engine.begin_budget(seconds)
    else:
        ner_engine.begin_budget(seconds, deadline=deadline, cancel_event=cancel_event, patient=patient)
    try:
        yield
    finally:
        ner_engine.end_budget()


def _overlaps_any_placeholder(text, start, end):
    """区间 `[start, end)` 是否与 `text` 里任何占位符重叠。

    与 `_mask_excluding_placeholders_ed` 的「跳过占位符片段」同一目的，但那是
    替换辅助函数、按正则分块处理；这里需要在**替换之前**判断一个已知区间，
    所以单独实现。共用 `_PLACEHOLDER_RX`（唯一定义源），不另写格式。
    """
    try:
        for m in _PLACEHOLDER_RX.finditer(text, max(0, start - 64), min(len(text), end + 64)):
            if m.start() < end and m.end() > start:
                return True
        return False
    except Exception:
        # 判不出来时按「重叠」处理（跳过）——宁可少遮一处，也不劈开既有占位符
        return True


def _zh_name_spans(text, ner_entities):
    """中文姓名启发层：补 NER 漏检、剔 NER 过检（2026-10-25，C-1）。

    为什么必须有这一层：NER 是概率模型，`客户某甲` 这类「角色词 + 姓名」的
    固定句式经常漏检，而 `张开的括号` / `王国的军队` 会被误标成人名（实测见
    `tests/test_zh_names.py` 头部）。`engine/zh_names.py` 用纯 stdlib 的
    姓氏表 + 上下文证据 + 反例词表双向修正。

    **只在 NER 开启时生效**：它是 NER 的后处理，不是独立检测器——关掉 NER 时
    跑它等于给用户一个他没开的检测面。

    返回 `(补充的实体列表, 应当删除的实体列表)`：
      · 补充：`[{"start": s, "end": e, "type": "NAME"}]`，坐标是**伤疤文本**坐标系
        （与 `_ner_entity_spans` 的输入同坐标系，调用方直接合并即可）；
      · 删除：NER 原始实体里那些「反例词」形态的区间。
    """
    try:
        if not NER_ENABLED or not text:
            return [], [], False
        import zh_names

        # 剔误：从 NER 原始实体里挑出反例词形态的
        raw = [(e.get("start", 0), e.get("end", 0), e.get("type", ""))
               for e in (ner_entities or []) if isinstance(e, dict)]
        drop_idx = set()
        for sp in zh_names.rejected_spans(text, raw):
            for i, r in enumerate(raw):
                if (r[0], r[1]) == (sp[0], sp[1]):
                    drop_idx.add(i)
        removed = [ner_entities[i] for i in sorted(drop_idx)]
        # 补漏：只在**未被 NER 覆盖**的区域找（已覆盖的不重复标，免得区间打架）
        covered = [(r[0], r[1]) for i, r in enumerate(raw) if i not in drop_idx]
        found = []
        # 截断标志由**本调用方**带出（模块级计数会跨 worker 线程串号，见
        # `zh_names.find_names` 的注释）
        _spans, _truncated = zh_names.find_names(text, return_truncated=True)
        for s0, e0, lbl in _spans:
            if any(s0 < ce and e0 > cs for cs, ce in covered):
                continue
            found.append({"start": s0, "end": e0, "type": lbl})
        return found, removed, _truncated
    except Exception as e:
        _ner_warn_once("zh_names", "中文姓名启发层降级: %s: %s" % (type(e).__name__, e))
        return [], [], False


def _mask_by_spans_ed(text, spans):
    """同 `_mask_by_spans`，额外返回本次重建的 `Edit` 列表（坐标为**入参** text）。

    为什么必须同时给 Edit（2026-10-28 真机 `om_compose` 的根因）：旧实现只重建
    text、不让调用方更新 `OffsetMap`，于是下一次 `_update_om(edits, curr_len)` 里
    `om.dst_len != curr_len` → `compose` 抛 ValueError → `om_broken` → 这条请求
    **整段跳过语义识别**。known 正向打码在长会话第二轮起必然命中，实测 10-28
    有 3025/5800 条 MASK 事件因此被记成 `om_compose` 降级（partial）。
    调用方拿到 Edit 后必须 `_update_om(edits, len(text) 替换前)`。
    """
    if not spans:
        return text, []
    out = []
    edits = []
    cursor = 0
    for start, end, repl in spans:
        if start < cursor:
            continue          # 与已接受区间重叠：整段跳过，防错位且防还原重复吐字
        out.append(text[cursor:start])
        out.append(repl)
        edits.append(Edit(start, end, repl))
        cursor = end
    out.append(text[cursor:])
    return "".join(out), edits


def _mask_by_spans(text, spans):
    """按 [start, end, repl) 区间一次性重建文本（spans 须已按 start 排序）。

    重叠区间安全契约：
    - 若出现区间重叠（start < cursor），后续重叠区间必须整段丢弃（continue）。
    - 绝不能将重叠区间截断为 [cursor, end) 替换，因为 repl 绑定的完整原文在还原
      (restore) 时会将前序已覆盖的明文重复吐出，导致文本严重错位与破坏性重复。
    - 上游实体抽取层（ner_engine / _ner_entity_spans）负责确保实体区间两两不交。

    只需结果、不需要维护坐标映射的调用方用它；会继续改写文本的调用方用
    `_mask_by_spans_ed` 并把 Edit 交给 `_update_om`。
    """
    return _mask_by_spans_ed(text, spans)[0]


class OffsetMap:
    """由有序、互不重叠的 Edit 序列构造的单调坐标映射。

    记录「存活区间」：src 上未被替换的区间 → 目标上的对应起点。
    kept = [(src_start, src_end, dst_start), ...]，按 src_start 升序。
    """

    def __init__(self, edits=None, src_len=0, kept=None, dst_len=None):
        self.src_len = src_len
        if kept is not None:
            self.kept = kept
            self.dst_len = dst_len if dst_len is not None else (
                kept[-1][2] + (kept[-1][1] - kept[-1][0]) if kept else 0
            )
            self.edits = edits or []
            return

        self.edits = sorted(edits, key=lambda x: x[0]) if edits else []
        kept = []
        cs = cd = 0
        for s, e, tok in self.edits:
            if s < 0 or e < s:
                raise ValueError(f"Edit 区间非法: [{s}, {e}) 必须满足 0 <= start <= end")
            if s < cs:
                raise ValueError(f"Edit 重叠: [{s}, {e}) 与前序边界 {cs} 冲突")
            if s > cs:
                kept.append((cs, s, cd))
                cd += s - cs
            cd += len(tok)
            cs = e
        if cs > src_len:
            raise ValueError(f"Edit 越界: 结束位置 {cs} 超过 src_len {src_len}")
        if cs < src_len:
            kept.append((cs, src_len, cd))
            cd += src_len - cs
        self.kept = kept
        self.dst_len = cd

    def _seg_of(self, i):
        """返回包含 i 的存活区间下标；i 落在被替换区间内则返回 None。"""
        lo, hi = 0, len(self.kept) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            a, b, d = self.kept[mid]
            if i < a:
                hi = mid - 1
            elif i >= b:
                lo = mid + 1
            else:
                return mid
        return None

    def map_point(self, i):
        """i 落在存活区间内 → 返回目标坐标；落在被替换区间内 → 返回 None。"""
        seg = self._seg_of(i)
        if seg is None:
            return None
        a, b, d = self.kept[seg]
        return d + (i - a)

    def map_range(self, s, e):
        """区间映射：两端向内收敛到最近的可定位点。

        起点落在替换区间内 → 向右找到下一个存活区间的起点；
        终点落在替换区间内 → 向左找到上一个存活区间的终点。
        收敛后 s2 >= e2 表示该区间已被完全吃掉 → 返回 None。
        """
        if s >= e:
            return None
        # 起点：第一个 >= s 的存活字符
        lo, hi = 0, len(self.kept) - 1
        seg_s = None
        while lo <= hi:
            mid = (lo + hi) // 2
            a, b, d = self.kept[mid]
            if b <= s:
                lo = mid + 1
            elif a >= e:
                hi = mid - 1
            else:
                seg_s = mid
                hi = mid - 1
        if seg_s is None:
            return None
        a, b, d = self.kept[seg_s]
        s2 = d + (max(s, a) - a)

        # 终点：最后一个 < e 的存活字符
        lo, hi = 0, len(self.kept) - 1
        seg_e = None
        while lo <= hi:
            mid = (lo + hi) // 2
            a, b, d = self.kept[mid]
            if a >= e:
                hi = mid - 1
            elif b <= s:
                lo = mid + 1
            else:
                seg_e = mid
                lo = mid + 1
        if seg_e is None:
            return None
        a, b, d = self.kept[seg_e]
        e2 = d + (min(e, b) - a)
        if e2 <= s2:
            return None
        return s2, e2

    def compose(self, next_om):
        """合成 self (src->mid) 与 next_om (mid->dst)，返回总映射 (src->dst)。

        双指针扫描两者的存活区间交集，时间复杂度 O(len(self.kept) + len(next_om.kept))。
        """
        if self.dst_len != next_om.src_len:
            raise ValueError(f"OffsetMap 尺寸不匹配无法合成: {self.dst_len} vs {next_om.src_len}")
        kept1 = self.kept
        kept2 = next_om.kept
        new_kept = []
        i1 = i2 = 0
        while i1 < len(kept1) and i2 < len(kept2):
            s0, e0, d1 = kept1[i1]
            t1_start = d1
            t1_end = d1 + (e0 - s0)

            s1, e1, d2 = kept2[i2]
            t2_in_start = s1
            t2_in_end = e1

            inter_s = max(t1_start, t2_in_start)
            inter_e = min(t1_end, t2_in_end)

            if inter_s < inter_e:
                new_s0 = s0 + (inter_s - t1_start)
                new_e0 = s0 + (inter_e - t1_start)
                new_d2 = d2 + (inter_s - t2_in_start)
                new_kept.append((new_s0, new_e0, new_d2))

            if t1_end < t2_in_end:
                i1 += 1
            elif t2_in_end < t1_end:
                i2 += 1
            else:
                i1 += 1
                i2 += 1

        return OffsetMap(src_len=self.src_len, kept=new_kept, dst_len=next_om.dst_len)

    @classmethod
    def empty(cls, length):
        """构造恒等映射（无任何编辑）。"""
        return cls([], length)


def _ner_entity_spans(text, entities):
    """把 NER 实体转成可安全替换的区间列表 [(start, end, label), ...]。

    实体与已有占位符相交时，只取**不在占位符内**的片段，并按占位符边界切开：
    - 模型常把 `上海市浦东新区{{TERM_x}}世纪大道100号` 识别成一个地址。整段替换会把
      明文片段与既有占位符混成一个新 token；整段丢弃则明文照原样出网。
      切成两段分别打码，才既不丢保护、也不污染已有占位符。
    - 被占位符切碎的残渣（如 `{` / `}}`）不是实体：片段 strip 后不足 2 字即放弃。
    """
    ph = [(m.start(), m.end()) for m in _PLACEHOLDER_RX.finditer(text)]
    spans = []
    for ent in entities:
        if not isinstance(ent, dict):
            continue
        try:
            start = int(ent["start"])
            end = int(ent["end"])
        except (KeyError, TypeError, ValueError):
            continue
        label = str(ent.get("type") or "TERM")
        if end - start < 2 or start < 0 or end > len(text):
            continue
        cursor = start
        for ps, pe in ph:
            if pe <= cursor:
                continue
            if ps >= end:
                break
            if ps > cursor:
                spans.append((cursor, min(ps, end), label))
            cursor = max(cursor, pe)
            if cursor >= end:
                break
        if cursor < end:
            spans.append((cursor, end, label))
    return spans


# 2~3 字纯中文 NAME 若没有强上下文佐证，按误报处理（不遮）。
# 上界选 3 而不是 4：真名多为 2~3 字，而 4 字以上更可能是机构/地址，不应在此降噪。
_SHORT_NAME_MAX_CHARS = 3


# ===================== 已确认短名（跨请求）=====================
#
# 为什么需要：`_name_without_support` 的误报降噪只该拦「**第一次**见到的陌生短词」。
# 一个在本机以**强上下文**遮过的短名（角色词/称谓 + 姓名形态），其后在任何一轮
# 出现都该照遮。原实现只看「本会话表 fwd」，而 sid 是 uuid4、每请求一个，
# 于是「历史里早的裸名 + 晚的有语境名」这个天然顺序下，裸名每轮都以明文重发
# （2026-11-05 复现：把 sent/叶子缓存都清掉冷跑也一样，说明根因是判据作用域）。
#
# 与 `_RECENT_FWD` 的区别：那里是「原文 → 它上次拿到的占位符」，**任何**被遮过的值
# 都会进（含一次误报）；这里只收「短汉名 + 强上下文」一种确认，因为它是唯一需要
# 越过误报降噪的类别。误报一旦被确认会粘 TTL（默认 24h），用户仍可用值级白名单
# 精确放行那一个值（`_allow_value_hit` 在所有命中路径上都生效）。
_CONFIRMED = {}          # orig -> ts（被强上下文确认的短名时刻）
_CONFIRMED_ORGS = {}     # orig -> ts（被机构上下文确认的短机构时刻）
_CONFIRMED_MAX = 2000    # 与 `_KNOWN_MAX` 同量级；每条只有几十字节


def _known_transient_reset():
    """清空「只对当前覆盖项成立」的两张表（配置换代的统一出口）。

    `_KNOWN_NEW` 与 `_CONFIRMED` 都建立在「这套规则/词表下这个值确实敏感」之上：
    用户改了开关、换了词表，它们的结论就该作废重算（与 `_leaf_cache_bump()`
    同一时机）。只在 `_known_reset_for_tests` 里清会漏掉生产路径。
    """
    try:
        with _KNOWN_LOCK:
            _KNOWN_NEW.clear()
        with _STATE_LOCK:
            _CONFIRMED.clear()
            _CONFIRMED_ORGS.clear()
    except Exception:
        pass


def _is_short_han_name(frag):
    """短汉名（姓名误报降噪的唯一适用对象）。判不出来按 False。"""
    try:
        if not frag or not (2 <= len(frag) <= _SHORT_NAME_MAX_CHARS):
            return False
        import zh_names
        return all(zh_names.is_han(ch) for ch in frag)
    except Exception:
        return False


def _confirm_short_in(store, orig):
    """登记「已确认短实体」（幂等、有界 LRU）。"""
    try:
        if not orig:
            return
        with _STATE_LOCK:
            store.pop(orig, None)
            store[orig] = time.time()
            while len(store) > _CONFIRMED_MAX:
                store.pop(next(iter(store)))
    except Exception:
        pass


def _short_confirmed_in(store, orig, now=None):
    """该短实体此前是否已被强上下文确认过（受复用表 TTL 约束）。"""
    try:
        if not orig or not store:
            return False
        now = now or time.time()
        with _STATE_LOCK:
            ts = store.get(orig)
        if ts is None:
            return False
        if now - ts <= _recent_ttl():
            return True
        with _STATE_LOCK:
            store.pop(orig, None)
        return False
    except Exception:
        return False


def _confirm_short_name(orig):
    """登记「已确认的短名」（只在该值已通过启发式时调；幂等、有界）。"""
    _confirm_short_in(_CONFIRMED, orig)


def _short_name_confirmed(orig, now=None):
    """该短名此前是否已被强上下文确认过（跨请求，受复用表 TTL 约束）。"""
    return _short_confirmed_in(_CONFIRMED, orig, now=now)


def _confirm_short_org(orig):
    """登记「已确认的短机构名」（跨请求复用）。"""
    _confirm_short_in(_CONFIRMED_ORGS, orig)


def _short_org_confirmed(orig, now=None):
    """该短机构名此前是否已被机构上下文确认过。"""
    return _short_confirmed_in(_CONFIRMED_ORGS, orig, now=now)


_ORG_CTX_HEAD = (
    "甲方", "乙方", "丙方", "丁方", "单位", "机构", "企业", "公司", "客户",
    "供应商", "合作方", "合作伙伴", "厂商", "服务商", "收款方", "付款方",
    "收件单位", "寄件单位", "承运方", "委托方", "受托方", "签署方",
    "所属", "就职", "任职", "入职", "汇入", "转入", "开户", "抬头",
    "签署", "签订", "签约", "主体", "组织",
)
_ORG_CTX_TAIL = (
    "公司", "集团", "有限公司", "股份", "分公司", "子公司", "办事处", "代表处",
    "实验室", "研究院", "工作室", "总部", "法人", "旗下", "员工", "职员",
    "账户", "账号", "发票", "税号", "抬头", "签约", "签署", "签订", "协议",
    "合同", "承运", "汇款", "开户", "合作", "上市", "收购", "投资", "融资",
)


def _has_org_context(text, start, end):
    """短中文机构名（无后缀）在前后局部窗口内是否具有明确的机构语境。"""
    if not isinstance(text, str) or start < 0 or end > len(text) or end <= start:
        return False
    head = text[max(0, start - 10):start]
    tail = text[end:min(len(text), end + 10)]
    return any(w in head for w in _ORG_CTX_HEAD) or any(w in tail for w in _ORG_CTX_TAIL)


def _org_without_support(text, start, end, frag, label):
    """短中文 ORG（2~3 字且无机构后缀）保留判据：缺机构语境 → True（判为误报，不遮）。"""
    try:
        if label != "ORG" or not frag:
            return False
        if frag in CUSTOM_WORDS:
            return False
        import ner_engine
        if ner_engine.has_org_shape(frag):
            return False
        if not _is_short_han_name(frag):
            return False
        return not _has_org_context(text, start, end)
    except Exception:
        return False


def _name_without_support(text, start, end, frag, label):
    """NAME 的保留判据：形态像人名 **且** 上下文成立。True = 判为误报，不遮。

    两道门槛（2026-11-04，真机事件库 24h 实测：NAME 命中 17138 次，其中 94.1%
    是 2~3 字纯汉字普通词，`简洁` 2126 / `常暂存` 1917 / `时直` 1869 / `时怎么` 1863；
    另有 5.5% 含非汉字，`15` / `still reason` / `l 5.1`）：

    1. **形态**（`zh_names.name_shape_ok`）：纯汉字 2~4 字且姓氏开头，或英文人名
       形态。挡掉数字、英文短语、代码片段和 5 字以上的跨词边界切片。
       形态不成立但**强上下文成立**时仍保留（`客户某甲` 这类罕见姓/少数民族姓名
       不能被静默放过）——所以形态只是「降级依据」，不是「否决」。
    2. **上下文**（`zh_names.has_strong_context`）：2~3 字中文短名需要强证据
       （角色词/称谓/双字前置动词）。单条弱证据（`说`/`提交`/`签名`）不算——
       它们就是上一版被放行的原因。

    形态不成立而被跳过的，视觉上与「短名无上下文」同属一类：**宁可漏掩一个短名，
    不可误掩普通词**（与 `ner_engine._looks_like_code_identifier` 同一取向）。
    跳过会计数上报（`short_name_no_context`），不静默。
    """
    try:
        if label not in ("NAME", "PERSON"):
            return False
        if not frag:
            return False
        # 用户显式配置的词不接受启发式降噪（词表是用户意图，不是模型猜测）
        if frag in CUSTOM_WORDS:
            return False
        import zh_names
        if not zh_names.name_shape_ok(frag):
            return not zh_names.has_strong_context(text, start, end)
        if len(frag) > _SHORT_NAME_MAX_CHARS:
            return False
        if any(not zh_names.is_han(ch) for ch in frag):
            return False          # 英文人名（形态已过）不做短名降噪
        # 短汉名降噪（窄边界优化，仅作用于「陌生、未确认」的 2~3 字短汉名）：
        # 1) 跨词碎片护栏：`商量一`（前两字「商量」为高频动作动词）虽因「同事」等歧义角色词
        #    拿到强上下文，仍按动词跨词切片拦掉（已确认词在外层与本层双重豁免，尊重确认飞轮）；
        # 2) 原强上下文成立的照常放行（不改动任何既有召回）；
        # 3) 原规则判为无语境时，再用窄边界的自然语境补充证据（`~给` 给予动词、16 字角色窗、
        #    紧贴使令动词、已确认伙伴连词互证、后置双字反馈/表示）救回，全部带反例与跨界护栏。
        if not _short_name_confirmed(frag) and zh_names.is_name_cut_fragment(frag):
            return True
        if zh_names.has_strong_context(text, start, end):
            return False
        return not zh_names.has_extended_person_context(
            text, start, end, partner_ok=_short_name_confirmed)
    except Exception:
        # 判不出来时按「保留」处理：形态/上下文异常不应变成漏遮
        return False


def _range_overlaps(ranges, s, e):
    """`[s, e)` 是否落在给定区间列表中的某一个区间内（区间数很小，线性即可）。"""
    for a, b in ranges:
        if b > s and a < e:
            return True
    return False


def _expand_long_entity_spans(text, planned, per_needle=64, total=512):
    """把已判定为实体的**长值**在全文所有出现处一并打码。

    为什么（2026-10-28 真机 2280 条 `egress_verify` flagged）：NER 是 **span 级**
    替换（只遮模型标出的那几处），而出回复检是**全文精确子串**比对
    （`_mask_egress_verify`）。同一个长值在长会话里出现多次时，未被 span 覆盖的
    位置必然让复检报「有残留」—— 不是真泄漏，是两套口径不一致，且逐条打黄整个
    日志页。既然本轮已经判定该字面是敏感实体，就没有理由在别处留明文。

    短值不扩展（阈值与复检同口径 `_MASK_EGRESS_MIN_NEEDLE`）：2~3 字高频词的
    误掩码代价远大于收益，它们由上面的强上下文复核处理。

    上限 `per_needle` / `total` 是热路径护栏：`str.find` 是 C 速度，但长会话里
    同一串可能重复上千次，无界扩展会把结果区间数推到万级，拖慢 `_mask_by_spans`。

    ⚠️ **作用域是单个字符串叶子**（`text` 就是 `_mask_tree` 交给 `mask()` 的那个叶子），
    而出口复检 `_mask_egress_verify` 是**整个请求 body**。两者口径差一层：同一长值
    若出现在**另一个叶子**、且 NER 没在那里标出，本函数扩不到它，复检仍会报残留。
    不改成请求级两遍扫描的原因：那要求先扫完全部叶子再回填，与「没命中就一个字
    都不改、保住上游前缀缓存」的设计直接冲突，且会把热路径变成两倍体量。
    当前接受这个残留：它只产生 `flagged` 事件（默认不阻断），并且真正的长实体
    在长会话里通常重复出现在同一段文本内，叶子内扩展已能覆盖。
    """
    if not planned:
        return planned
    ph = [(m.start(), m.end()) for m in _PLACEHOLDER_RX.finditer(text)]
    out = list(planned)
    taken = sorted((s, e) for s, e, _ in planned)
    seen = set()
    added = 0
    for s, e, tok in planned:
        if e - s < _MASK_EGRESS_MIN_NEEDLE:
            continue
        needle = text[s:e]
        if not needle or needle in seen:
            continue
        seen.add(needle)
        hits = 0
        pos = 0
        while hits < per_needle and added < total:
            i = text.find(needle, pos)
            if i < 0:
                break
            pos = i + 1
            j = i + len(needle)
            # 已有占位符区间不能被二次替换（会劈开 token），已规划区间不重复
            if _range_overlaps(ph, i, j) or _range_overlaps(taken, i, j):
                continue
            out.append((i, j, tok))
            taken.append((i, j))
            taken.sort()
            added += 1
            hits += 1
    if added:
        out.sort(key=lambda x: (x[0], -(x[1] - x[0])))
    return out


def mask(text, sid):
    # D5: reserve only exact verification markers. Split before *all* detectors,
    # including NER's original-text input/cache; every neighboring byte is scanned.
    if not text or onboarding.PREFIX not in text:
        return _mask_text(text, sid)
    matches = list(onboarding.MARKER_RE.finditer(text))
    if not matches:
        return _mask_text(text, sid)
    if _session_get(sid) is None:
        _new_session(sid)
    evidence = _session_get(sid).setdefault('verification', {})
    parts, offset = [], 0
    for match in matches:
        parts.append(_mask_text(text[offset:match.start()], sid))
        marker = match.group()
        parts.append(marker)
        if len(evidence) < 16:
            evidence[onboarding.digest(marker)] = True
        offset = match.end()
    parts.append(_mask_text(text[offset:], sid))
    return ''.join(parts)


# ── 叶子结果缓存（批次 8 / P1-6）─────────────────────────────────────────
# 长会话的形态是「客户端每轮重发整段历史」：几百条消息里**只有最后一条变了**，
# 其余字符串叶子逐字节相同。而 `_mask_text` 对每个叶子都要跑 20~50 遍正则
# （实测 135ms/MiB，长会话 4MB 请求体里约 70% 的脱敏耗时在这里），全是重复劳动。
#
# 缓存的是**整个叶子的脱敏结果**，命中判据是双重的：
#   1. 代号一致（配置热重载 / 词表换代 / NER 开关变化时整体作废）；
#   2. 缓存时登记的每一个**占位符**在**跨请求复用表**里还能查到原文（未过 TTL）、
#      `fwd[原文]` 仍是同一个占位符、且原文摘要与存缓存时一致。
#      （0.16 前这里比的是本会话表，而 sid 每请求一个、fwd 恒空 —— 缓存从未命中过。）
# 第 2 条把「LRU 淘汰 / 面板清空映射 / 跨会话复用」全部挡在门外：映射一漂就当
# 未命中重跑。命中时逐条重放 `_hit()`，last_hits / new_orig 口径与重跑一致。
#
# ⚠️ 缓存里**不得出现原文**（§G1，与 ner_engine 的结果缓存同一口径）：键是进程密钥的
# 摘要，值是「脱敏后的文本 + 占位符清单」，原文一律经复用表从会话表现取；
# 零命中的叶子只存 `_LEAF_UNCHANGED` 哨兵（脱敏结果就是入参，没必要存副本）。
_LEAF_CACHE_MAX_CAP = int((_PROFILE_CAPS.get("leaf_max_cap") or 0) or 0)
_LEAF_CACHE_CHARS_CAP = int((_PROFILE_CAPS.get("leaf_chars_cap") or 0) or 0)
_LEAF_CACHE_MAX = max(256, min(
    _env_int("MASKIT_LEAF_CACHE_MAX", 8192),
    _LEAF_CACHE_MAX_CAP if _LEAF_CACHE_MAX_CAP > 0 else _env_int("MASKIT_LEAF_CACHE_MAX", 8192),
))
_LEAF_CACHE_MAX_CHARS = max(1_000_000, min(
    _env_int("MASKIT_LEAF_CACHE_CHARS", 8_000_000),
    _LEAF_CACHE_CHARS_CAP if _LEAF_CACHE_CHARS_CAP > 0 else _env_int("MASKIT_LEAF_CACHE_CHARS", 8_000_000),
))
_LEAF_CACHE_MAX_LEAF = max(4096, _env_int("MASKIT_LEAF_CACHE_MAX_LEAF", 262144))
# 抽样自检周期：每 N 次调用中有一次**故意不走缓存**，重算一遍与缓存比对。
# 命中路径不会重算，所以一个漏进代号的输入会永远静默地给出错误文本；
# 抽样是唯一的网，命中即整体关闭缓存（宁可不要这个优化，不能给错文本）。
_LEAF_CACHE_VERIFY_EVERY = max(16, _env_int("MASKIT_LEAF_CACHE_VERIFY", 256))
_LEAF_CACHE_KEY = os.urandom(32)
# 「本叶子一个字节都没改」的哨兵。零命中时 `masked` 与入参逐字节相同，直接存文本
# 等于在缓存里留一份原文副本（与下面的 §G1 相反）。存哨兵、命中时原样返回入参即可：
# 既守住了「缓存里不出现被脱敏的值 / 不出现原文副本」，也省掉这份内存。
_LEAF_UNCHANGED = object()
_LEAF_CACHE = collections.OrderedDict()   # 摘要 -> (代号, 原长, 脱敏文本, [(占位符, 标签, 原文摘要)])
_LEAF_CACHE_CHARS = 0
_LEAF_CACHE_LOCK = threading.Lock()
_LEAF_CACHE_STATS = {
    "hit": 0, "miss": 0, "verify": 0, "poison": 0,
    # miss 归因（四类互斥，之和 ≤ miss；miss 还含「从未缓存过」）。
    # 为什么拆开：2026-11 排查「同一会话有时 0.58 s、有时 27.6 s」时，只看 miss 总数
    # 完全看不出成因 —— token 被淘汰、FWD 指向变了、配置换代、不能跨会话复用，
    # 四种修法完全不同（前两者调续期/容量，后两者是正确性语义）。
    "miss_token_gone": 0,   # token 不在 REV 里，或已超 TTL
    "miss_identity": 0,      # FWD 不再指向该 token，或原文摘要不符
    "miss_gen": 0,           # 代号换代（配置/词表热重载）或文本长度不符
    "miss_scope": 0,         # 条目带会话依赖，当前 sid 不是创建者
}
_LEAF_CACHE_GEN = [0]


def _leaf_cache_env_enabled() -> bool:
    """叶子缓存总开关（`MASKIT_LEAF_CACHE=0` 关）。

    与「抽样自检发现不一致→整位关断」用的是同一个闸（`_LEAF_CACHE_OK[0]`），
    区别只在于这个能主动、立即停：缓存只是加速手段，怀疑它算错了就该能当场停掉，
    而不是等下一次抽中或回滚版本。单测见 `tests/test_leaf_cache.py`。
    """
    return _env_int("MASKIT_LEAF_CACHE", 1) != 0


# 总开关兼故障闸：关掉即"一条也不缓存"（全部当未命中 → 走完整扫描路径）。
_LEAF_CACHE_OK = [_leaf_cache_env_enabled()]
_LEAF_CACHE_TICK = [0]


def _leaf_cache_key(text):
    """缓存键：进程密钥的 blake2b 摘要（**不留原文**，与 §G1 同口径）。"""
    return hashlib.blake2b(text.encode("utf-8", "surrogatepass"),
                           key=_LEAF_CACHE_KEY, digest_size=16).hexdigest()


def _orig_digest(orig):
    """原文的进程密钥摘要：缓存**把「代号」与「它当时代表哪个原文」钉在一起**。

    为什么光有代号不够（2026-10-04 评审发现）：代号不是**原始值的身份**。
    全局复用窗口（`_RECENT_SUFFIX`，上限 2000）满了之后，一个旧后缀可能被
    重新签发给**另一个原文**；此时同一条代号在两个会话里各自指向不同的原文，
    「代号在两个会话里都对得上」这条校验就会放行一段指向错原文的旧结果 ——
    后果是上游拿到的占位符会在客户端被还原成**另一个值**（跨会话串扰）。
    摘要用同一个进程密钥，不落盘、不可反推；碰撞需知道密钥，8 字节已远超所需。
    """
    return hashlib.blake2b(orig.encode("utf-8", "surrogatepass"),
                           key=_LEAF_CACHE_KEY, digest_size=8).hexdigest()


def _leaf_cache_gen():
    """缓存代号：**任何**能改变脱敏输出的进程内配置都要在它里面。

    漏一项 = 那个配置改了之后旧结果继续命中（静默给错文本）。五道保险：
      · `_LEAF_CACHE_GEN`：配置热重载（`_maybe_reload` 在设置真正变化时
        `_leaf_cache_bump()`，覆盖三态动作 / 值白名单 / 规则开关 / 标签禁用）、
        词表执行计划重建、跨进程清空映射、显式清空；
      · `NER_ENABLED`：语义识别开关（它直接改变输出）；
      · `_ner_available_cached()`：模型**能否真跑**（文件齐备 + 依赖可导入）。
        与开关是两件事：模型从不可用变可用后，旧条目必须作废，否则同一段文本
        会出现「缓存过的一半不遮、新的一半遮」（2026-11-05 复核发现）；
      · `_ner_backend_cached()`：**当前生效的是哪个模型**。换后端必然换输出，
        而“装完模型自愈”这条路（不碰 config.json）不会调 `_leaf_cache_bump()` ——
        只靠前者会让换模型后的历史叶子继续用旧模型的结果。
      · `BUILTIN_RULES`：**内容**进代号，不只比对象身份。规则表在生产路径上
        是整体换对象发布的（`_maybe_reload`），但直接改 key 也能改变输出，
        而 `id()` 看不见原地修改 —— 2026-11 实测（`test_idcard_single_switch`）：
        关掉 IDCARD 后旧结果仍被命中，因为缓存从不命中时这个洞被掩盖了。
        代价是每个叶子多一次 30 项排序（实测远低于一次正则扫描）。
    """
    return (_LEAF_CACHE_GEN[0], bool(NER_ENABLED), _ner_available_cached(),
            _ner_backend_cached(), tuple(sorted(BUILTIN_RULES.items())))


def _leaf_cache_bump():
    """配置/词表换代：代号一变，旧条目在下次查找时整体作废。"""
    _LEAF_CACHE_GEN[0] += 1


# NER 可用性的缓存（`_leaf_cache_gen()` 每个叶子都要读，不能每次去 stat 三个
# 模型文件 + 试导入依赖）。2 秒窗口足够：可用性只在模型下载完/依赖装完后变化。
_NER_AVAIL = {"t": -1e9, "v": False}
_NER_AVAIL_TTL = 2.0


def _ner_available_cached():
    """NER 现在**真能跑**吗（缓存 2s；判据仍以 `ner_engine.is_ner_available` 为准）。

    为什么要进 `_leaf_cache_gen()`：模型从「不可用」变「可用」后，之前按
    「没跑 NER」存下的叶子结果必须作废 —— 否则同一段文本一半遮、一半不遮：
    缓存过的历史永远不遮，新文本却遮（2026-11-05 复核发现）。
    """
    now = time.monotonic()
    if now - _NER_AVAIL["t"] < _NER_AVAIL_TTL:
        return _NER_AVAIL["v"]
    try:
        import ner_engine
        val = bool(ner_engine.is_ner_available())
    except Exception:
        val = False
    _NER_AVAIL["t"] = now
    _NER_AVAIL["v"] = val
    return val


def _ner_backend_cached():
    """当前生效的 NER 后端 id（不进 `_leaf_cache_gen` 就换模型不换结果）。

    不缓存：`_ACTIVE_BACKEND` 只是一次模块属性读，比 TTL 判断还便宜。
    只接受字符串：测试里 `sys.modules["ner_engine"]` 常被换成 Mock，
    `getattr` 会返回 Mock 对象，`str()` 它得到不稳定值 → 缓存代号凭空变化，
    已有用例会假红（实测：test_verification_runs_even_when_ner_degraded）。
    """
    try:
        import ner_engine
        val = getattr(ner_engine, "_ACTIVE_BACKEND", "builtin")
        return val if isinstance(val, str) and val else "builtin"
    except Exception:
        return "builtin"


def _leaf_cache_stats():
    """叶子结果缓存的命中/容量快照（`engine-runtime.json` 出口，面板与自检读）。

    为什么必须外发：2026-11 排查发现这个缓存因校验源用错（会话表而非复用表）
    而长期空转 —— 每个请求都是新会话、历史叶子全部 miss —— 但计数从未导出，
    只能靠人肉比对事件库的两条 `mask_ms` 反推。命中率是判断「长会话是否仍在
    整段重算」的唯一直接指标；`verify`/`poison` 外发则让抽样自检的结论可见
    （`poison>0` 意味着缓存因不一致已被整体关闭）。

    不含原文，只有计数与容量（与 `ner_engine.cache_stats()` 同口径）。
    """
    with _LEAF_CACHE_LOCK:
        stats = dict(_LEAF_CACHE_STATS)
        size = len(_LEAF_CACHE)
        chars = _LEAF_CACHE_CHARS
    with _KNOWN_LOCK:
        sent_pending = len(_KNOWN_NEW)
    enabled = bool(_LEAF_CACHE_OK[0])
    hit = int(stats.get("hit", 0))
    miss = int(stats.get("miss", 0))
    total = hit + miss
    return {
        "enabled": enabled,
        "hit": hit,
        "miss": miss,
        "hit_rate": round(hit / total, 4) if total else None,
        "size": size,
        "chars": chars,
        "max": _LEAF_CACHE_MAX,
        "chars_max": _LEAF_CACHE_MAX_CHARS,
        "verify": int(stats.get("verify", 0)),
        "poison": int(stats.get("poison", 0)),
        # sent 定向复核（2026-11-05）：pending = 还没被历史复用过的新值个数，
        # recheck = 因它触发重算的叶子次数。两者只在「新学到值」之后短暂非零；
        # recheck 长期为 0 说明扫描面没扩张，突然飙升则说明有值在反复被重新认识。
        "sent_pending": sent_pending,
        "sent_recheck": int(_SENT_STATS.get("recheck", 0)),
        # @guard G613 miss 归因（四类互斥，之和 ≤ miss）：长会话变慢时先看这四个值 ——
        # `miss_token_gone` 高 = 映射被淘汰/过期（调续期与容量），
        # `miss_identity` 高 = 同一原文被重签了别的 token，
        # `miss_gen` 高 = 配置/词表在频繁换代，`miss_scope` 高 = 条目带了会话依赖。
        "miss_token_gone": int(stats.get("miss_token_gone", 0)),
        "miss_identity": int(stats.get("miss_identity", 0)),
        "miss_gen": int(stats.get("miss_gen", 0)),
        "miss_scope": int(stats.get("miss_scope", 0)),
    }


def _leaf_cache_clear():
    global _LEAF_CACHE_CHARS
    with _LEAF_CACHE_LOCK:
        _LEAF_CACHE.clear()
        _LEAF_CACHE_CHARS = 0


def _leaf_cache_lookup(text, sid):
    """查缓存；命中返回 `(脱敏文本 或 `_LEAF_UNCHANGED` 哨兵, [(占位符, 标签)])`，
    未命中返回 None。

    校验对象是**跨请求的复用表**（`_tables()`），不是当前会话表 —— 这是本缓存
    能否真正生效的关键。

    为什么不能用会话表（2026-11 真机实测）：客户端每轮把整段历史**以原文重发**
    （响应侧已还原，客户端手里没有占位符），而 `_new_session()` 的 `fwd`/`rev`
    是空的，`_seed_known()` 也只在文本里出现占位符时才回灌。于是每个请求都是
    全新会话、每条历史叶子全部 miss，缓存从未真正命中过：3MB 请求体 p50 脱敏
    10~14 秒，其中约 4 秒是整段历史重跑 20~50 遍正则。9055 个 sid 每个只对应
    1 条 MASK，是该形态的直接证据。

    改用复用表后，命中时必须由调用方 `_hit()` 把 token 回灌进本会话（`rev` 与
    `_KNOWN` 索引），否则响应侧还原不了、同请求其它位置的裸出现也遮不住。
    回灌是安全的：`_remember` 从复用表拿**同一个** token，`_hit` 幂等，
    重放口径与冷跑一致。

    四道校验缺一不可：`rev[tok]` 存在、未过 TTL、`fwd[orig]` 仍指向该 tok、
    `_orig_digest(orig)` 等于存缓存时那个原文的摘要。TTL 那条不能省：过期映射
    会让 `_hit` 重签新 token，缓存文本与重建结果就此分叉。
    """
    global _LEAF_CACHE_CHARS
    key = _leaf_cache_key(text)
    with _LEAF_CACHE_LOCK:
        ent = _LEAF_CACHE.get(key)
        if ent is None:
            # 从未缓存过：不是「失效」，不计入 miss 归因（四类之和 ≤ miss）。
            _LEAF_CACHE_STATS["miss"] += 1
            return None
        if ent[0] != _leaf_cache_gen() or ent[1] != len(text):
            _LEAF_CACHE.pop(key, None)
            _LEAF_CACHE_CHARS -= ent[1]
            _LEAF_CACHE_STATS["miss"] += 1
            _LEAF_CACHE_STATS["miss_gen"] += 1
            return None
        if ent[4] and ent[5] != sid:
            # 「依赖会话既有值」的条目只在创建它的会话内复用。同一段文本在陌生
            # 会话里可能走另一条判定（典型：短词无语境时按误报降噪，不遮），
            # 跨会话复用会把这个差异抹平，把不该遮的词遮了
            # （`test_bare_reoccurrence_of_known_value_is_masked` 锁这条）。
            _LEAF_CACHE_STATS["miss"] += 1
            _LEAF_CACHE_STATS["miss_scope"] += 1
            return None
        _LEAF_CACHE.move_to_end(key)
    tables = _tables()
    ttl = _recent_ttl()
    now = time.time()
    ok = True
    reason = ""
    with _STATE_LOCK:
        g_fwd = tables.fwd
        g_rev = tables.rev
        for token, _label, want in ent[3]:
            rec = g_rev.get(token)
            if rec is None or now - rec[2] > ttl:
                ok = False
                reason = "miss_token_gone"
                break
            orig = rec[0]
            fwd_rec = g_fwd.get(orig)
            if (fwd_rec is None or fwd_rec[0] != token
                    or _orig_digest(orig) != want):
                ok = False
                reason = "miss_identity"
                break
        # @guard G611 命中即续期：两个方向都要刷 —— `_prune_recent_locked` 是按 FWD 的
        # ts 排序淘汰、TTL 判定也用同一个 ts，只刷 REV 照样被连带删（2026-10 在
        # restore 侧踩过同一条）。续期只在校验**全部通过之后**做：校验失败的条目
        # 一旦续期，就会成一条永不过期的失效映射。
        # 为什么必须有这一步：叶子缓存命中时不会走 `_recall_token`，于是「每轮都在用、
        # 但每轮都命中缓存」的 token 时间戳停在最后一次冷跑，被同会话新签的几百个
        # token 推开；一条映射没了，引用它的叶子全部整叶重算 + 重跑 NER
        # （2026-11-10 实测同一会话 0.58 s 与 27.6 s 交替出现）。
        if ok:
            for token, _label, _want in ent[3]:
                rec = g_rev.get(token)
                if rec is None:
                    continue
                rec[2] = now
                fwd_rec = g_fwd.get(rec[0])
                if fwd_rec is not None and fwd_rec[0] == token:
                    fwd_rec[2] = now
    with _LEAF_CACHE_LOCK:
        if not ok:
            # @guard G613 四类 miss 分开计数：只看总数完全看不出成因（token 被淘汰 /
            # FWD 指向变了 / 配置换代 / 不能跨会话复用），四种修法完全不同。
            # 计数只发生在「已经返回 None」的分支，不改变返回文本。
            _LEAF_CACHE_STATS["miss"] += 1
            if reason:
                _LEAF_CACHE_STATS[reason] += 1
            return None
        _LEAF_CACHE_STATS["hit"] += 1
    return ent[2], ent[3]


def _leaf_cache_verify(expect, masked, original=None):
    """抽样自检：`expect` 是本次命中到的旧文本，`masked` 是重算结果。

    不一致 = 缓存给错了文本（漏进代号的输入、或命中校验有洞）。命中路径上的错误
    是**静默**的，宁可丢掉这个优化，也不能让用户拿到错的脱敏结果 —— 所以直接整体关闭。
    """
    if expect is None:
        return
    _LEAF_CACHE_STATS["verify"] += 1
    # 哨兵 = 「当时一个字节都没改」，重算结果必须等于**入参本身**。
    # 拿不到入参就不比对（不能拿 None 去比，那会把自己误判成不一致并关掉缓存）。
    if expect is _LEAF_UNCHANGED and original is None:
        return
    ok = (masked == original) if expect is _LEAF_UNCHANGED else (expect == masked)
    if ok:
        return
    _LEAF_CACHE_OK[0] = False
    _LEAF_CACHE_STATS["poison"] += 1
    _leaf_cache_clear()
    _log("[transparent] 叶子缓存自检发现不一致，已整体关闭叶子缓存")


def _leaf_cache_store(text, masked, tokens, dependent=False, owner_sid=None):
    """存一条结果（调用方负责先跑 `_leaf_cache_verify`）。

    `dependent`：本次结果里有命中来自「会话既有值」而非本次新增。这类结果
    **只在同一会话内复用** —— 同一段文本在陌生会话里可能走另一条判定
    （典型：短词无语境时按误报降噪），跨会话复用会把不该遮的词遮掉。
    冷跑的条目一律 `dependent=False`（会话 `fwd` 是空的，命中全是本次新增），
    所以「客户端每轮重发整段原文历史」的主场景不受限制。

    同理，**本次发生过姓名启发式跳过**的叶子也按会话相关处理（调用方传 True）：
    那个「不遮」结论取决于「当时还没确认过该值」，而 `_CONFIRMED` 会随对话变化。
    不这么标记就会被缓存钉死 —— 实测顺序：轮1 裸名（降噪跳过、入缓存）→
    轮2 同值以强上下文出现（确认）→ 轮3 裸名重发，旧缓存直接命中，仍然明文。
    sid 每请求一个，所以这类条目等价于「下次重算」，代价只有这一个叶子。
    """
    global _LEAF_CACHE_CHARS
    if not _LEAF_CACHE_OK[0]:
        return
    size = len(text)
    if size > _LEAF_CACHE_MAX_LEAF:
        return                      # 单条超大叶子不入库（一条就顶掉小半张表）
    key = _leaf_cache_key(text)
    # 零命中时只存哨兵，不放原文副本（见 `_LEAF_UNCHANGED`）；字符数照旧计入，
    # 保证大叶子仍按 LRU 先淘汰（内存上界与「存文本」时同口径）。
    payload = _LEAF_UNCHANGED if masked == text else masked
    with _LEAF_CACHE_LOCK:
        old = _LEAF_CACHE.pop(key, None)
        if old is not None:
            _LEAF_CACHE_CHARS -= old[1]
        _LEAF_CACHE[key] = (_leaf_cache_gen(), size, payload, tokens,
                            bool(dependent), owner_sid)
        _LEAF_CACHE_CHARS += size
        while _LEAF_CACHE and (_LEAF_CACHE_CHARS > _LEAF_CACHE_MAX_CHARS
                               or len(_LEAF_CACHE) > _LEAF_CACHE_MAX):
            _k, _v = _LEAF_CACHE.popitem(last=False)
            _LEAF_CACHE_CHARS -= _v[1]


def _ner_skip_epoch():
    """NER「结果残缺」计数（拿不到模块时返回 None，两边相等 → 允许入库）。"""
    try:
        import ner_engine
        return ner_engine.skip_epoch()
    except Exception:
        return None


def _mask_text(text, sid):
    """脱敏文本。返回脱敏后的文本。

    命中明细通过会话的 last_hits 暴露（本次实际替换的唯一原文，含复用项），
    供 MASK 事件的 count/new_count 统计——count 是会话累计 fwd 大小，会随历史
    增长到几千，直接当「本次脱敏数」展示会误导（用户曾质疑脱敏几千还原几十）。
    """
    if not text:
        return text
    original = text
    om = OffsetMap.empty(len(original)) if NER_ENABLED else None
    om_broken = False

    def _update_om(edits, curr_len):
        nonlocal om, om_broken
        if om is None or om_broken or not edits:
            return
        try:
            om = om.compose(OffsetMap(edits, curr_len))
        except Exception as e:
            om_broken = True
            om = None
            _ner_warn_once("om_compose",
                           "OffsetMap 坐标合成降级，本次跳过 NER 识别: %s: %s"
                           % (type(e).__name__, e))

    s = _session_get(sid)
    if s is None:
        _new_session(sid)
        s = sessions[sid]

    fwd = s["fwd"]
    labels = s["labels"]
    rev = s["rev"]
    hit_orig = set()
    # 本次真正登记过的命中（占位符 -> (标签, 原文摘要)，按首次出现保序）。叶子缓存
    # 只存这份**清单**（不含原文，见 §G1），命中时再经 rev 把原文取回来重放 `_hit()`。
    # 摘要不是可选项：代号本身不是原始值的身份（见 `_orig_digest`）。
    hit_tokens = {}
    # 本次请求新增的原文（_remember 之前 fwd 里没有的）；用于 new_count 统计。
    # 注意必须在 _remember 之前判断，否则恒为 0（曾因先写 fwd 再判导致死代码）
    new_orig = set()

    def _hit(orig, label="API_KEY"):
        # 值级白名单（B-4）：**所有**命中路径统一在这里拦截，而不是在各个
        # 调用点各写一遍——否则前缀规则 / 自定义词 / NER / 归一化补充扫描
        # 各漏一处就是一条白名单失效路径（实测：只在 RULES 循环里加，
        # `DB_PASSWORD=<白名单值>` 仍被前缀规则遮掉）。
        if _allow_value_hit(orig):
            return
        # per-kind 三态（B-4）：同样必须在**所有**命中路径上生效。
        # 之前只加在 RULES 循环里，于是「前缀规则命中的 API_KEY」完全绕过了三态
        # ——用户把 API_KEY 设成 `block` 却发现 `sk-xxx` 照常放行（2026-10-25 复核）。
        _action = _rule_action(label)
        if _action == "warn":
            # 只提醒、不改写：原文照常上行，仅记账。
            s["warned"] = int(s.get("warned") or 0) + 1
            s.setdefault("warned_labels", set()).add(label)
            return
        if _action == "block":
            s["rule_blocked"] = True
            s.setdefault("rule_blocked_labels", set()).add(label)
        reused = orig in fwd
        if orig not in fwd:
            new_orig.add(orig)
            if _remember(fwd, labels, orig, label):
                s["suffix_reused"] = True
                reused = True
            # rev 增量维护：只有新增才补一条，避免每次 mask 全量重建（长会话 fwd 数千条）
            rev[fwd[orig]] = orig
        hit_orig.add(orig)
        tok = fwd.get(orig)
        if tok is not None:
            hit_tokens.setdefault(tok, (label, _orig_digest(orig)))
            # @guard G612 只把**复用的**映射放进保护名单。
            #
            # 为什么不能连新签发的也放（2026-11-10 实测）：请求里历史先命中、新增后签发，
            # 两类全进名单等于没有区分度，淘汰仍退化成纯 ts，重发第 2 轮 hit 0 / miss 100。
            # 而「复用」正好就是「这段文本我在之前的轮次里已经遮过」——重新签发会让
            # 同一实体在上下文里出现两个占位符，代价远高于丢掉一个刚见过的新值。
            if reused:
                _recent_in_use_add(tok)

    # ── 已发送字节固化（sent）+ 已知值正向打码（known）────────────────────
    #
    # 两步的顺序很关键：**先查 sent，命中就用记下的区间；只有新文本才按当前
    # known 重算**。否则 known 集合一扩张，所有历史叶子的字节就会跟着变，
    # 上游 prompt cache 整段失效（magpie 真实事故：cache_read = 0）。
    # 例外（零散不批量）：命中后还要过 `_sent_recheck` —— 冻结记录如果漏了
    # 「其后才学会的」已知值，就只对这条叶子重算一次（见该函数注释）。
    #
    # 为什么在这里（规则扫描之前）：known 命中的是**规则匹配不到的裸引用**，
    # 先遮掉之后，后面所有规则都不会再碰这些区间（它们已变成占位符）。
    try:
        _cov = _known_coverage()
        _k = _sent_key(text, _cov)
        _spans = _sent_lookup(_k)
        if _spans is not None and _KNOWN_NEW:
            # 定向复核：这段文本当初冻结时还不认识某个值，但那个值后来被确认了。
            _spans = _sent_recheck(text, _spans, _k)
        if _spans is None:
            _spans = _known_lookup_spans(text)
            _sent_store(_k, list(_spans))
        if _spans:
            # `_spans` 里的 token 是 known 索引里那个（可能来自别的会话），
            # 实际替换必须用**本会话**签发的 token —— `_hit` 走 `_remember`
            # 保证同一原文在 TTL 内复用同一 token（语义与改动前一致）。
            repl = []
            for _s0, _e0, _tok, _lbl in _spans:
                _orig = text[_s0:_e0]
                _hit(_orig, _lbl)
                cur_tok = fwd.get(_orig)
                if cur_tok:
                    repl.append((_s0, _e0, cur_tok))
            if repl:
                _known_len = len(text)
                text, _known_edits = _mask_by_spans_ed(text, repl)
                # om 必须跟着走：少了这一步，后面的 `_update_om` 会因
                # `om.dst_len != curr_len` 抛 ValueError，整条请求跳过 NER
                # （2026-10-28 真机 3025 条 om_compose 的真因）。
                _update_om(_known_edits, _known_len)
            s["known_hits"] = int(s.get("known_hits") or 0) + len(_spans)
    except Exception as _e:
        # known/sent 是**增强**，出错不能影响主链路（fail-open 到「不做正向打码」），
        # 但首次要告警一行，不能静默。
        _ner_warn_once("known_scan", "known 扫描降级: %s: %s" % (type(_e).__name__, _e))

    # ── 叶子结果缓存命中路径（批次 8）───────────────────────────────────────
    # 缓存键用的文本：**known 预替换之后**的那一份（与下面 `_leaf_cache_lookup`
    # 用的是同一个变量）。旧实现写入时用 `original`（预替换前），而有 known 命中的
    # 叶子查询时用的是替换后的文本 —— 键天然不等，这类条目写得进、永远查不到
    # （实测：同一段带已知值的文本每轮都 miss）。哨兵语义随之定义为
    # 「输出 == 查询用的这份文本」，与命中时返回入参的约定一致。
    _lc_src = text
    # 抽样自检：每 _LEAF_CACHE_VERIFY_EVERY 次调用里有一次故意不用缓存，走完整
    # 重算，末尾由 `_leaf_cache_verify()` 比对（不一致即整体关闭缓存）。
    _lc_expect = None
    if _LEAF_CACHE_OK[0]:
        # 计数**取模回绕**：这是个永不重置的进程级计数器，没必要把它加到无穷
        # （大整数求模会随位数变慢，长期运行下纯属无谓开销）。
        _LEAF_CACHE_TICK[0] = (_LEAF_CACHE_TICK[0] + 1) % _LEAF_CACHE_VERIFY_EVERY
        _probe = _leaf_cache_lookup(text, sid)
        if _probe is not None:
            if _LEAF_CACHE_TICK[0] == 0:
                _lc_expect = _probe[0]
            else:
                # 命中来自**跨请求**的复用表，这些 token 还没进本会话：逐条
                # `_hit()` 回灌（会话 `rev` 决定响应侧能否还原，`_KNOWN` 决定
                # 本请求其它位置的裸出现是否仍被遮）。`_hit` 幂等（走
                # `_remember` 从复用表取同一个 token），重放口径与冷跑一致。
                with _STATE_LOCK:
                    _g_rev = _tables().rev
                    for _tok, _lbl, _ in _probe[1]:
                        _rec = _g_rev.get(_tok)
                        if _rec is not None:
                            _hit(_rec[0], _lbl)
                s.setdefault("last_hits", set()).update(hit_orig)
                s.setdefault("new_orig", set()).update(new_orig)
                # 零命中条目只存了哨兵：脱敏结果就是入参本身，原样返回（不复制）。
                return text if _probe[0] is _LEAF_UNCHANGED else _probe[0]

    # Key 前缀命中归 API_KEY；可被 builtin_rules.API_KEY 关闭
    if _rule_enabled("API_KEY"):
        prefix_rx = _prefix_secret_regex()
        # 预筛（2026-10-25，性能关键）：前缀清单从 9 个扩到 21 个后，这条正则
        # 在 1MB 中文文本上要 **47ms**（0 命中）——它是 `(?<!...)(?:p1|p2|…)`
        # 形态，引擎在每个字符位置都要起一次尝试。
        #
        # 先用 `str.find` 把「文本里压根没有任何前缀」的情况挡掉：C 实现的
        # 子串查找 21 次只要 **4.3ms**，而且真实文本（中文正文、普通代码）
        # 几乎总是走这条快路径。含前缀时才跑正则，那时它本来就会很快返回。
        #
        # 判据必须用**原始前缀**（含 `-`/`_`）：正则把它们展开成 `[-_]` 等价类，
        # 所以 `sk_live_` 也会命中 `sk-` 这一支。预筛用 `in` 会漏掉这类等价写法——
        # 所以下面额外把 `-`/`_` 的两种形态都放进预筛集合。
        if prefix_rx and _prefix_may_hit(text):
            def _prefix_sub(m):
                orig = m.group()
                _hit(orig)
                return fwd.get(orig, orig)
            # 跳过已有占位符片段（防污染：多轮对话历史里带旧占位符）
            curr_len = len(text)
            text, edits = _mask_excluding_placeholders_ed(text, prefix_rx, _prefix_sub)
            _update_om(edits, curr_len)

    # 自定义词扫描。计划由 `_custom_words_plan()` 产出：普通词合并成一条 alternation
    # （O(长度)，长词优先），`re:` 词各自独立成项 —— 隔离用户正则的全局 flag、命名组
    # 与反向引用，坏词只毁它自己而不是整张词表（见该函数的注释）。
    # 跳过已有占位符片段（防污染：自定义词含 hex 子串会劈开占位符）。
    for _cw_kind, _cw_rx, _cw_meta in _custom_words_plan():
        def _cw_sub(m, _kind=_cw_kind, _meta=_cw_meta):
            word = m.group(0)
            if _kind == "literal":
                # 大小写变体统一用词表里的原始 key（ACME/acme 复用同一占位符）
                orig_key, label = _meta.get(word.lower()) or (word, "")
            else:
                # 正则型词：原文是**命中到的文本**（每个命中各自建映射，绝不把正则
                # 本身当原文 —— 那会让还原吐出 `re:...` 字面量），标签取词表里那个词的
                orig_key, label = word, _meta
            _hit(orig_key, label)
            return fwd.get(orig_key, word)
        curr_len = len(text)
        text, edits = _mask_excluding_placeholders_ed(text, _cw_rx, _cw_sub)
        _update_om(edits, curr_len)


    # 被豁免的连接串**区间** [start, end)（end 即 userinfo 结尾的 `@` 之后）：
    # RULES 里 CONNSTR 排在 EMAIL 之前，本列表用于让 EMAIL 避开与这些区间重叠的
    # 命中，否则「口令尾@host」会被当邮箱吃掉、留下口令半明文。
    exempt_conn = []

    _pf_lmap = None
    _pf_ltext = None
    for rx, label, group_idx in RULES:
        if not _rule_enabled(label):
            continue
        # 预筛整段 text 一次出位掩码映射，text 被前序规则改写后（对象身份变化）自动重算；
        # map 未覆盖的标签精确回退 _rule_may_hit，零语义变化。
        if text is not _pf_ltext:
            _pf_ltext = text
            _pf_lmap = _native_prefilter_label_map_safe(text)
        if _pf_lmap is not None:
            _pf_ok = _pf_lmap.get(label)
            if _pf_ok is False:
                continue
            if _pf_ok is None and not _rule_may_hit(text, label):
                continue
        elif not _rule_may_hit(text, label):
            continue  # 特征预检：不含必含特征，跳过整条规则扫描
        matched = []
        for m in rx.finditer(text):
            orig = m.group(group_idx)
            if label == "ORG_NAME" and not _org_name_rule_ok(orig):
                continue
            if label == "CARD" and not _card_ok(orig):
                continue
            if label == "IDCARD" and not _idcard_ok(orig):
                continue
            if label == "PHONE" and not _phone_ok(orig):
                continue
            if label == "LANDLINE" and not _landline_ok(orig):
                continue
            if label == "EMAIL" and not _email_ok(orig):
                continue
            if label == "IBAN" and not _iban_ok(orig):
                continue
            if label == "JWT" and not _jwt_ok(orig):
                continue
            if label == "IP_PUBLIC" and not _ip_public_ok(orig):
                continue
            if label == "IPV6_PRIVATE" and not _ipv6_private_ok(orig):
                continue
            if label == "USCC" and not _uscc_ok(orig):
                continue
            if label == "CONNSTR" and not _connstr_ok(orig, m, text):
                # 记下被豁免的区间：CONNSTR 排在 EMAIL 之前，下面必须让 EMAIL 避开
                # 与它重叠的命中，否则「口令尾@host」会被当邮箱吃掉留下半明文。
                if len(exempt_conn) < _CONNSTR_EXEMPT_MAX:
                    exempt_conn.append((m.start(), m.end()))
                continue
            # SECRET 的值语义收窄：键名已改成前缀/后缀通配（见 RULES 里那条注释），
            # 匹配面变大，靠值把计数词与代码标识符挡回去。key_name 必须带上关键词前
            # 紧邻的前缀（`_secret_key_context`），否则 `max_tokens=100000` 只看到 `tokens=`。
            if label == "SECRET" and not _secret_value_ok(
                    orig, _secret_key_context(text, m.start(), m.start(1))):
                continue
            if label == "EMAIL" and _overlaps_exempt_conn(m.start(), m.end(), exempt_conn):
                continue
            # 白名单与三态都统一在 `_hit` 里处理（见那里的注释）：
            # 在循环里再判一次会与 `_hit` 的口径分叉（warn 时这里 continue、
            # 那边 return，两处各改一处就漂移）。
            _hit(orig, label)
            matched.append(orig)
        # 按唯一原文替换（dict.fromkeys 去重且保序）。曾直接 `for orig in matched`：
        # matched 记的是命中「次数」而非唯一原文，同一个手机号在长上下文里出现上万次
        # 就对全文做上万次 str.replace，而 str.replace 本就是全局替换、第二次起纯属
        # 无用功 → 整条管线退化成 O(命中次数 × 文本长度)。
        # 实测 256KB 请求体：命中 11037 次、唯一原文仅 4 个，替换环节 930ms;
        # 512KB 达 3696ms（去重后 2.9ms，输出逐字节一致）。mitmproxy addon 跑在
        # asyncio event loop 上同步执行，这几秒会冻结全部 upstream 端口的所有连接，
        # 包括进行中的 SSE 流 —— 表现为「打字机卡死 + 其他客户端超时」。
        # 同时跳过已有占位符片段（防污染：内置规则如 hex 匹配会劈开占位符）
        if matched:
            unique_orig = list(dict.fromkeys(matched))
            # `fwd` 里没有该原文 = `_hit` 没登记它（warn 三态 / 白名单 / 已存在但
            # 未登记等）。用 `.get` 并跳过，**不能**用 `fwd[orig]` —— 那会 KeyError
            # 把整条脱敏管线打挂（实测：warn 模式下 `DB_PASSWORD=` 直接抛）。
            repl_map = {orig: fwd[orig] for orig in unique_orig if orig in fwd}
            def _rule_sub(m):
                orig = m.group(group_idx)
                if orig in repl_map:
                    if group_idx == 0:
                        return repl_map[orig]
                    # group_idx > 0：只替换捕获组部分，保留匹配的其他文本
                    # （如 Bearer 规则匹配「Bearer sk-xxx」，只替换「sk-xxx」）
                    gs, ge = m.span(group_idx)
                    return m.group(0)[:gs - m.start()] + repl_map[orig] + m.group(0)[ge - m.start():]
                return m.group(0)
            curr_len = len(text)
            text, edits = _mask_excluding_placeholders_ed(text, rx, _rule_sub, group_idx=group_idx)
            _update_om(edits, curr_len)

    # ── 归一化补充扫描（2026-10-25，B-3）─────────────────────────────────
    #
    # 为什么放在规则扫描**之后**：原文扫描已经处理了绝大部分；这一趟只补
    # 「视觉等价写法」漏掉的部分（零宽插入、全角数字/符号、NFKC 兼容字符）。
    # 放在之前会让归一化视图的坐标反投与原文改写交错，反而更容易出错。
    #
    # 判据与主扫描**完全一致**（同一个 `_rule_enabled`、同一批 `_xxx_ok` 校验、
    # 同样的占位符避让），只是跑在归一化视图上、命中区间反投回原文坐标。
    # 这样「全角手机号」与「半角手机号」走的是同一条规则与同一套校验，
    # 不会出现「归一化路径比主路径宽松」的第二套口径。
    # 性能：`_normalize_view` 已经是「没有变形字符就返回 None 映射」的快路径，
    # 这里再短路一次是为了**避免那次 1.6ms/MB 的预检本身**在纯中文/ASCII 文本上
    # 白跑（实测低命中 1MB：完整 mask 95ms，其中归一化相关 ~5ms 可省则省）。
    # 判据与 `_normalize_view` 内部完全一致（同一个 `_DEFORMABLE_RX`）。
    if _NORMALIZE_SCAN_ON and text and _DEFORMABLE_RX.search(text):
        _nview, _nmap = _normalize_view(text)
        if _nmap is not None:      # None = 视图与原文一致，无需补充扫描
            _norm_spans = []
            _pf_nlmap = _native_prefilter_label_map_safe(_nview)
            for _rx, _lbl, _gi in RULES:
                if not _rule_enabled(_lbl):
                    continue
                _pf_nok = _pf_nlmap.get(_lbl) if _pf_nlmap is not None else None
                if _pf_nok is False:
                    continue
                if _pf_nok is None and not _rule_may_hit(_nview, _lbl):
                    continue
                for _m in _rx.finditer(_nview):
                    _hit_v = _m.group(_gi)
                    # 与主扫描同一套值校验（缺一个就是第二套口径）
                    _ok = True
                    if _lbl == "ORG_NAME":
                        _ok = _org_name_rule_ok(_hit_v)
                    elif _lbl == "CARD":
                        _ok = _card_ok(_hit_v)
                    elif _lbl == "IDCARD":
                        _ok = _idcard_ok(_hit_v)
                    elif _lbl == "PHONE":
                        _ok = _phone_ok(_hit_v)
                    elif _lbl == "LANDLINE":
                        _ok = _landline_ok(_hit_v)
                    elif _lbl == "EMAIL":
                        _ok = _email_ok(_hit_v)
                    elif _lbl == "IBAN":
                        _ok = _iban_ok(_hit_v)
                    elif _lbl == "JWT":
                        _ok = _jwt_ok(_hit_v)
                    elif _lbl == "USCC":
                        _ok = _uscc_ok(_hit_v)
                    elif _lbl == "SECRET":
                        _ok = _secret_value_ok(
                            _hit_v, _secret_key_context(_nview, _m.start(), _m.start(_gi)))
                    # IP 两条必须在这里补上（2026-10-26 修）：主扫描有、归一化扫描没有，
                    # 于是同一段文本仅因为含变形字符（全角数字/零宽）就让环回地址
                    # 127.0.0.1 / 私网段被当 IP_PUBLIC 遮掉，而纯 ASCII 叶子按
                    # `_ip_public_ok` 拒绝不遮 —— 两套口径 → 出口复检报泄漏 → 503。
                    # 这正是“归一化路径比主路径宽松”的第二套口径，本段注释早已明令禁止。
                    elif _lbl == "IP_PUBLIC":
                        _ok = _ip_public_ok(_hit_v)
                    elif _lbl == "IPV6_PRIVATE":
                        _ok = _ipv6_private_ok(_hit_v)
                    elif _lbl == "CONNSTR":
                        _ok = _connstr_ok(_hit_v, _m, _nview)
                    if not _ok:
                        continue
                    _rng = _normalize_map_range(_nmap, _m.start(_gi), _m.end(_gi))
                    if _rng is None:
                        continue
                    _s0, _e0 = _rng
                    # 命中区间若**与已有占位符重叠**，整段跳过（防污染）。
                    # 为什么必须有这一条：占位符 `{{LABEL_<6位hex/辅音>}}` 本身会被
                    # 各种规则命中（实测 `{{SECRET_xxx}}` 的 hex 段被 IPV6_PRIVATE
                    # 当成地址、整个占位符被拆成 `S{{IPV6…}}RET_vq{{IPV6…}}s}}`）——
                    # 那既破坏还原，又把标签打烂。主扫描靠 `_mask_excluding_placeholders_ed`
                    # 天然避开，这里必须自己判。
                    if _overlaps_any_placeholder(text, _s0, _e0):
                        continue
                    _orig_v = text[_s0:_e0]
                    if not _orig_v.strip():
                        continue
                    _hit(_orig_v, _lbl)
                    _tok_v = fwd.get(_orig_v)
                    if _tok_v:
                        _norm_spans.append((_s0, _e0, _tok_v))
            if _norm_spans:
                # 与已有占位符区间重叠的整段丢弃（`_mask_by_spans` 的契约），
                # 所以这里先按起点排序、长区间优先，再交给它。
                _norm_spans.sort(key=lambda x: (x[0], -(x[1] - x[0])))
                _norm_len = len(text)
                text, _norm_edits = _mask_by_spans_ed(text, _norm_spans)
                # NER 段用 `om.map_range` 把**原文**坐标翻到伤疤坐标。旧实现只改
                # text 不改 om，于是归一化命中过的请求里 NER 实体整体错位
                # （不是崩溃，是静默遮错位置）。
                _update_om(_norm_edits, _norm_len)

    # ── 高熵凭据检测（C-3，默认关）──────────────────────────────────────
    # 覆盖「无前缀、无标签」的随机串。开启后默认只 **warn**（提醒、不改写）：
    # 误报率未校准前不能替用户决定改写内容。
    if _high_entropy_on():
        try:
            _he_spans = _high_entropy_spans(text)
            if _he_spans:
                s["warned"] = int(s.get("warned") or 0) + len(_he_spans)
                s.setdefault("warned_labels", set()).add("HIGH_ENTROPY")
        except Exception:
            pass

    # ── AI 实体识别（NER）：人名 (NAME) / 机构 (ORG) / 详细地址 (ADDR) ──
    # 排在全部确定性规则之后：同一原文以规则/自定义词为准，语义模型只补规则覆盖不到
    # 的自由文本。模型在干净的 original 上抽取上下文，抽出的区间经 om.map_range
    # 翻译至伤疤文本坐标系，再由 _ner_entity_spans 按占位符切分（测试验证见
    # tests/test_shield.py 中的 OffsetMapTests 与 tests/test_regressions.py）。
    # om_broken 或 om 为 None 时跳过 NER，严禁将 original 坐标作为回退直接用于伤疤文本。
    #
    # `_ner_clean`：本次 NER 是否**完整跑完**（没被预算/超时/失败降级）。只有完整跑完的
    # 结果才允许进叶子缓存 —— 残缺结果一旦入库就等于把漏检永久固化（与 NER 负缓存
    # 同一类坑）。判据是 `skip_epoch()` 前后是否变化：它只统计「结果残缺」类原因
    # （见 ner_engine._CACHE_POISON_SKIPS），`model_unavailable` 不在其中。
    # 姓名误报降噪的计数（本叶子）：形态/上下文两道路径都记在这里，
    # 循环外统一上报，不在热路径上反复调。
    _short_name_skips = [0]
    _short_org_skips = [0]

    def _plan_entity(s0, e0, lbl):
        """实体区间 → planned 条目（None = 跳过）。收窄边界、规则/短词复核、登记映射。"""
        raw_frag = text[s0:e0]
        frag = raw_frag.strip()
        if len(frag) < 2:
            return None
        norm_lbl = _normalize_ner_entity(frag, lbl)
        if not norm_lbl:
            return None
        lbl = norm_lbl
        # 区间两端可能带空白，收窄到 strip 后的边界，免得把空格/换行一起换成占位符
        # （还原后会丢排版）。
        lead = len(raw_frag) - len(raw_frag.lstrip())
        a, b = s0 + lead, s0 + lead + len(frag)
        # 会话内值一致性（2026-11-04）；跨请求扩展（2026-11-05，见 `_CONFIRMED`）：
        # 该值已在本请求（fwd）或本机（confirmed）被遮过时，不再走「短词语境」
        # 启发式。真机 2.5 天 846 个请求的未脱敏原文上行全部源于同一模式——
        # 同值 A 处（有语境）打码、B 处（无语境）被当误报跳过。
        # 启发式只该拦「第一次见到的陌生短词」；已确认敏感值由这两级判定兜底。
        # 区间来自实体提议器的边界，不是盲目子串匹配，不会切碎更长的词；
        # 不新增任何阻断——打码照常、请求照常上行。
        _short = lbl in ("NAME", "PERSON") and _is_short_han_name(frag)
        if (frag not in fwd
                and not (_short and _short_name_confirmed(frag))
                and _name_without_support(text, a, b, frag, lbl)):
            _short_name_skips[0] += 1
            return None
        _short_org = lbl == "ORG" and _is_short_han_name(frag)
        if (frag not in fwd
                and not (_short_org and _short_org_confirmed(frag))
                and _org_without_support(text, a, b, frag, lbl)):
            _short_org_skips[0] += 1
            return None
        # 记账口径说明（易错，必须保留）：_hit() 必须传伤疤坐标系的残片 frag，
        # 绝不能传原文实体。因为 restore() 会把占位符换回 fwd[TOKEN]，
        # 出网文本在该位置只剩残片，注册成完整原文会导致还原时把占位符覆盖的部分重复吐出。
        _hit(frag, lbl)
        if _short:
            # 过了启发式 = 这次是「强上下文确认」（短汉名只有这一条出路），记下来，
            # 其后任何一轮出现都不再被当陌生词跳过。
            _confirm_short_name(frag)
        elif _short_org:
            _confirm_short_org(frag)
        token = fwd.get(frag)
        if not token:
            return None
        return (a, b, token)

    _ner_clean = True
    _ner_epoch0 = None
    if NER_ENABLED:
        if om_broken or om is None:
            _ner_clean = False
        else:
            _ner_epoch0 = _ner_skip_epoch()
    if NER_ENABLED and not om_broken and om is not None:
        try:
            import ner_engine
            if not ner_engine.is_ner_available():
                _ner_warn_once("model_missing",
                               "NER 已开启但模型文件不可用（%s），本次未做实体识别"
                               % ner_engine.status().get("model_dir"))
                # 模型不可用时**仍要跑**中文姓名启发层（2026-10-25 CI 发现）：
                # 它是纯规则（姓氏表 + 上下文证据），本来就不依赖模型 ——
                # 恰恰是「模型不可用」时最该由它兜底。原实现把它整块放在 `else`
                # （模型可用）分支里，于是 CI 无模型环境下启发层完全不生效，
                # `test_zh_names_are_masked_when_ner_on` 直接红。
                translated_entities = []
                _zh_extra, _zh_drop, _zh_truncated = _zh_name_spans(text, [])
                if _zh_truncated:
                    try:
                        ner_engine.record_skip("zh_names_truncated",
                                               "中文姓名启发层只扫了前 32KB")
                    except Exception:
                        pass
                planned = []
                for s0, e0, lbl in _ner_entity_spans(text, _zh_extra):
                    item = _plan_entity(s0, e0, lbl)
                    if item:
                        planned.append(item)
                if planned:
                    planned.sort(key=lambda x: (x[0], -x[1]))
                    planned = _expand_long_entity_spans(text, planned)
                    text = _mask_by_spans(text, planned)
            else:
                entities = ner_engine.extract_entities(original)
                translated_entities = []
                for ent in entities:
                    if not isinstance(ent, dict):
                        continue
                    try:
                        s_orig = int(ent["start"])
                        e_orig = int(ent["end"])
                    except (KeyError, TypeError, ValueError):
                        continue
                    lbl = str(ent.get("type") or "TERM")
                    if e_orig - s_orig < 2 or s_orig < 0 or e_orig > len(original):
                        continue
                    norm_lbl = _normalize_ner_entity(original[s_orig:e_orig].strip(), lbl)
                    if not norm_lbl:
                        continue
                    lbl = norm_lbl
                    mapped_range = om.map_range(s_orig, e_orig)
                    if mapped_range is None:
                        continue
                    s2, e2 = mapped_range
                    if e2 - s2 < 2:
                        continue
                    translated_entities.append({"start": s2, "end": e2, "type": lbl})

                planned = []
                # 中文姓名启发层（C-1）：补 NER 漏检、剔 NER 过检。
                # 必须在 `_ner_entity_spans` **之前**做——它返回的补充实体与删除
                # 列表都要并进 `translated_entities`，再由 `_ner_entity_spans`
                # 统一按占位符边界切分（那条切分逻辑只该有一份）。
                _zh_extra, _zh_drop, _zh_truncated = _zh_name_spans(text, translated_entities)
                # 姓名扫描截断必须可见（超长文本只扫前 32KB，见 `zh_names.MAX_SCAN_CHARS`）。
                # 写在 **sid 级会话字典**里（不是模块级计数）——本函数跑在 `_MASK_POOL`
                # 的多 worker 线程里，模块级计数会跨请求串号。
                if _zh_truncated:
                    try:
                        import ner_engine as _ne
                        _ne.record_skip("zh_names_truncated",
                                        "中文姓名启发层只扫了前 32KB")
                    except Exception:
                        pass
                if _zh_drop:
                    _drop_keys = {(d.get("start"), d.get("end")) for d in _zh_drop}
                    # 反例词剔除同样只针对「陌生值」：会话内已打码过的值（比如
                    # 真叫这个名字的人）不因撞上反例词表被放行原文——与
                    # `_plan_entity` 里的会话已知值豁免同一口径。
                    translated_entities = [
                        e for e in translated_entities
                        if (e.get("start"), e.get("end")) not in _drop_keys
                        or text[e.get("start", 0):e.get("end", 0)].strip() in fwd
                    ]
                if _zh_extra:
                    translated_entities.extend(_zh_extra)
                for s0, e0, lbl in _ner_entity_spans(text, translated_entities):
                    item = _plan_entity(s0, e0, lbl)
                    if item:
                        planned.append(item)
                if planned:
                    # 起点相同时贪心优先覆盖更长的区间，防止短区间覆盖导致长区间残片明文泄漏
                    planned.sort(key=lambda x: (x[0], -x[1]))
                    planned = _expand_long_entity_spans(text, planned)
                    text = _mask_by_spans(text, planned)
        except Exception as e:
            _ner_warn_once("runtime", "NER 识别降级，本次未做实体识别: %s: %s" % (type(e).__name__, e))
        _ner_clean = _ner_skip_epoch() == _ner_epoch0
        if _short_name_skips[0]:
            # 误报降噪必须可见（不静默），但归类为 partial_scope：它是**减噪**，
            # 不代表「所配置的检测没跑完」，不能把日志打黄（与 zh_names_truncated 同口径）。
            try:
                import ner_engine as _ne_short
                _ne_short.record_skip(
                    "short_name_no_context",
                    "姓名形态或上下文不成立，按误报跳过 %d 处" % _short_name_skips[0],
                )
            except Exception:
                pass
        if _short_org_skips[0]:
            try:
                import ner_engine as _ne_org
                _ne_org.record_skip(
                    "short_org_no_context",
                    "短机构词形态或上下文不成立，按误报跳过 %d 处" % _short_org_skips[0],
                )
            except Exception:
                pass

    # last_hits / new_orig 累积而非覆盖：mask() 被 _mask_tree 对每个字符串叶子
    # 各调一次，覆盖会让 count 只反映最后一个叶子的命中（曾导致 MASK 行
    # 「脱敏列 0、明细 2 项」自相矛盾）。
    # new_orig 累积全部新增；上报时与 last_hits 交集算「本次命中且新增」。
    s.setdefault("last_hits", set()).update(hit_orig)
    s.setdefault("new_orig", set()).update(new_orig)
    # 抽样自检的比对必须排在 `_ner_clean` 判断**之前**：否则 NER 一降级这一轮就不比对，
    # 缓存里的错误内容要等到下一次「完整跑完」才被发现。
    if _LEAF_CACHE_OK[0]:
        _leaf_cache_verify(_lc_expect, text, original)
        # 只有「完整跑完」的结果才入库：NER 降级时这条叶子是残缺的，存进去等于把漏检
        # 永久固化。代价是 NER 开启时命中率取决于预算是否充足，方向是保守的。
        if _ner_clean:
            # `hit_orig - new_orig` 非空 = 本次有命中来自会话既有值（不是本次新增），
            # 说明这条结果依赖会话状态 → 只在同会话复用。姓名启发式跳过同理：
            # 那个「不遮」的结论取决于「当时是否已确认」，会被 `_CONFIRMED` 推翻。
            _leaf_cache_store(
                _lc_src, text,
                [(t, l, d) for t, (l, d) in hit_tokens.items()],
                dependent=bool(hit_orig - new_orig) or bool(_short_name_skips[0]) or bool(_short_org_skips[0]),
                owner_sid=sid)
    return text


# _PLACEHOLDER_RX / _PARTIAL_RX 已在 mask() 前定义（防占位符污染辅助函数依赖）

def _touch_recent(token, orig, now=None):
    """命中即续期（滑动过期）。

    原来只有 mask 侧（_recall_token）会刷新时间戳，restore 侧只读不刷。
    后果：一个原文在对话开头出现一次之后就再没被 mask 过，但模型每轮都在复述
    它的占位符——这条映射明明一直在用，时间戳却停在第一次，24h 一到照样被清，
    之后整段历史的这个占位符全部还原不了。缓存该有的是「活跃就续命」，
    绝对时间只是兜底上界。

    两个方向都要刷：_prune_recent 是按 _RECENT_FWD 的时间戳扫的，
    只刷 REV 的话照样会被连带删掉。
    """
    now = now or time.time()
    tables = _tables()
    with _STATE_LOCK:
        rev = tables.rev.get(token)
        if rev is not None:
            rev[2] = now
        fwd = tables.fwd.get(orig)
        if fwd is not None and fwd[0] == token:
            fwd[2] = now


def _lookup(token, sid):
    """占位符 → 原文。先查本会话，再查跨请求复用表，最后做套娃解包。

    **不做模糊匹配、不猜、不推算。** 0.1.12 曾加过一段「幻觉 IP 智能自愈」：
    模型把 {{IPPRIVATE_83fc6a}} 自行改写成 {{IPPRIVATE_83fc00}} 时，
    拿前 3~4 位 hex 去匹配已知 IP，再把末两位 hex 当十进制主机位算出一个地址。
    该逻辑 0.1.13 已整体删除，原因是它的前提不成立：

    - hex6 来自 `_new_token` 的 `secrets.token_hex(3)`（该函数 docstring 原话：
      "never derive IDs from secrets"）。`83fc` 不是子网前缀、`6a` 不是主机位，
      它们与 192.168.119.5 之间没有任何数学关系。对随机数做算术得到的 IP，
      **是用户从未输入过的数据**。
    - 实测：6 个从未登记的幻觉占位符里 5 个被编出地址；前缀只比 3 位 hex
      （4096 桶），已知 200 个 IP 时随机幻觉 token 的编造率 4.53%，
      且多网段共存时落到哪个网段取决于 dict 遍历顺序。
    - 编造走的是 `s["restored"] += 1` 这条正常路径，日志里分辨不出真假。

    模型自造的占位符从来没被登记过，表里没有它、也没有能推出它的东西——
    还原它在信息论上就不可能。正确行为是**原样保留 + 计入 unresolved**，
    让用户看得见「模型这里编了个东西」。要根治的是模型为什么想改写
    （它需要表达「该网段的 .0」却只有不透明 token），那属于脱敏格式的设计，
    不是还原侧能补的。
    """
    s = _session_get(sid)
    hit = None
    if s:
        hit = s["rev"].get(token)
        if hit is not None:
            _touch_recent(token, hit)

    if hit is None:
        recent = _tables().rev.get(token)
        if recent:
            if _is_custom_word_orig(recent[0]) or _is_custom_word_token(token) or time.time() - recent[2] <= _recent_ttl():
                _touch_recent(token, recent[0])
                hit = recent[0]

    # 兜底：如果 _RECENT_REV 没命中（例如外部重置了复用表），直接查永久映射表
    if hit is None:
        c_rec = _tables().cw_rev.get(token)
        if c_rec:
            hit = c_rec[0]
            _touch_recent(token, hit)

    # 跨进程同步兜底：双引擎进程（主代理与订阅代理）各有内存复用表，未命中时
    # 从共享事件库增量同步一次新写入的非凭据映射，避免对端签发的占位符被判外来。
    if hit is None and _sync_recent_from_db_if_needed():
        recent = _tables().rev.get(token)
        if recent:
            if _is_custom_word_orig(recent[0]) or _is_custom_word_token(token) or time.time() - recent[2] <= _recent_ttl():
                _touch_recent(token, recent[0])
                hit = recent[0]

    # 防占位符套娃解包（如 A 被误脱敏为 B，递归解包直到真实明文）
    depth = 0
    while hit is not None and isinstance(hit, str) and _PLACEHOLDER_RX.match(hit) and depth < 5:
        depth += 1
        inner = None
        if s:
            inner = s["rev"].get(hit)
        if inner is None:
            rec = _tables().rev.get(hit)
            # 内层同样校验 TTL：套娃解包走的是「外层校验过、内层没校验」的缝隙，
            # 会用一条早已过期的映射完成还原，突破 24h 原文保留窗口契约
            if rec:
                if _is_custom_word_orig(rec[0]) or _is_custom_word_token(hit) or time.time() - rec[2] <= _recent_ttl():
                    inner = rec[0]
            if inner is None:
                c_rec = _tables().cw_rev.get(hit)
                if c_rec:
                    inner = c_rec[0]
        if inner is not None and inner != hit:
            hit = inner
        else:
            break

    # 如果最终还是占位符自身，说明没有真实明文
    if hit is not None and isinstance(hit, str) and _PLACEHOLDER_RX.match(hit):
        return None

    return hit


def restore(text, sid, channel="", escape=False, final=False):
    """把占位符还原成原文。

    channel: 流式通道标识。半截占位符只在本通道缓冲，正文 delta 与 tool 参数 delta
             互不串扰（共用一个缓冲会把上一个字段的尾巴吐进下一个字段）。
    escape:  目标位置是 JSON 字符串内部（tool_calls.arguments / partial_json），
             原文里的引号、换行必须按 JSON 转义，否则客户端解析工具参数直接报错。
    final:   True = 不再等后续 chunk，缓冲区一次性吐出。
    """
    s = _session_get(sid)
    if not isinstance(text, str):
        return text
    if not s:
        # 会话不存在 → **原样返回，绝不还原**。这是安全门：替换流程会查全局复用表
        # `_RECENT_REV`，放行等于让任意自造 sid 都能借复用表还原占位符
        # （test_t7 守这条）。但必须如实计数，否则「页面上满屏未还原」在统计里是 0。
        _count_orphans_without_session(sid, text)
        return text
    pend = s["pending"]
    if not isinstance(pend, dict):  # 兼容旧结构
        pend = s["pending"] = {}
    buf = pend.get(channel, "") + text
    if final:
        pend.pop(channel, None)
        confirmed = buf
    else:
        m = _PARTIAL_RX.search(buf)
        if m and m.end() == len(buf) and len(m.group()) <= _PARTIAL_MAX:
            confirmed = buf[: m.start()]
            pend[channel] = m.group()
        else:
            confirmed = buf
            pend.pop(channel, None)
    if not confirmed:
        return ""

    def _resolve_braced(whole, lab_raw, suffix):
        canon = "{{%s_%s}}" % (lab_raw.upper(), suffix.lower())
        orig = _lookup(canon, sid)
        via_suffix = False
        real_token = canon if orig is not None else None
        if orig is None:
            # 标签被模型改写（补回下划线 / 全小写 / 变异）时按后缀反查。
            # 这里是双花括号形态，由 _BRACED_PLACEHOLDER_RX / _URL_PLACEHOLDER_RX
            # 保证带花括号语义，可以安全走后缀索引。
            real = _suffix_real_token(canon)
            if real is not None:
                orig = _lookup(real, sid)
                if orig is not None:
                    real_token = real
                    via_suffix = True
            if orig is None:
                orig = _lookup_by_suffix(canon, sid)
                if orig is not None:
                    via_suffix = True
                    real_token = canon
        if orig is None:
            # 占位符查不到原文（复用表被淘汰/会话被扫掉/引擎重启后没预热回来的
            # 凭据类/客户端历史带入的孤儿）：原样返回（不能猜），但**必须如实计数**。
            #
            # 计数面不能只认严格形态 `_PLACEHOLDER_RX`——它要求 `{{` 后**紧跟**
            # `[A-Z0-9]{1,12}_`，于是这两类真实出现的形态全被漏掉：
            #   `{{ EMAIL_abcdfg }}`（模型按 Jinja 习惯加空格）
            #   `{{email_abcdfg}}`（标签被小写化）
            # 它们能进本函数（外层就是 `_BRACED_PLACEHOLDER_RX`，允许内部空白与
            # 大小写），却匹配不上严格正则 → 页面上明明一堆没还原、事件页只报 1 个。
            # 用户真机实测报过这个漏报（Claude 侧「未还原 1」而屏幕上有多个）。
            #
            # 能走到这里说明外层**已判定为双花括号占位符形态**，计数不会误伤：
            # 后缀是 6 位 hex 或 6 位纯辅音，普通文本不会自然出现 `{{ word_abcdfg }}`。
            with _STATE_LOCK:      # B-1a ②
                _note_unresolved_token(s, whole, suffix)
            return None
        with _STATE_LOCK:          # B-1a ②：计数 + 集合去重追加必须一起进锁
            s["restored"] = s.get("restored", 0) + 1
            s["restored_tokens"].add(real_token or canon)
            s.setdefault("restored_origs", set()).add(orig)
            if via_suffix or whole != canon:
                # 靠空格容错或改写容错救回来的，计入 degraded
                s["degraded"] = s.get("degraded", 0) + 1
        return json.dumps(orig, ensure_ascii=False)[1:-1] if escape else orig

    def _sub(m):
        whole = m.group(0)
        res = _resolve_braced(whole, m.group(1), m.group(2))
        return whole if res is None else res

    out = _BRACED_PLACEHOLDER_RX.sub(_sub, confirmed)

    # 第二遍：转义形态 `\{\{X\}\}` / `\\{\\{X\\}\\}`，含内部可选空白。
    #
    # 必须跑在宽松遍之前：宽松正则不带花括号匹配，在转义形态上只吃得到中间
    # 一段，替换完会留下 `\{\` 与 `\}\}` 残渣 —— IP 出来了但命令仍然是坏的，
    # 用户会误判成「还原成功」。这一遍把整个转义块（连同反斜杠与内部空白）一起替换掉。
    # 同样只认查得到原文的 token，查不到原样放回，绝不猜。
    if "_" in out:
        def _esc_sub(m):
            whole = m.group(0)
            canon = "{{%s_%s}}" % (m.group(1).upper(), m.group(2).lower())
            orig = _lookup(canon, sid)
            real = canon if orig is not None else None
            if orig is None:
                real = _suffix_real_token(canon)
                if real is not None:
                    orig = _lookup(real, sid)
            if orig is None:
                # ⚠️ 只对**真·转义形态**计数。`_ESCAPED_PLACEHOLDER_RX` 的反斜杠量词是
                # `\\{0,3}`（允许 0 个反斜杠），所以它**同样匹配** `{{EMAIL_x}}`、
                # `{EMAIL_x}` 这些非转义形态——那些形态第一遍/第三遍已经计过，
                # 这里再计一次会让计数整体**翻倍**（实测：3 个孤儿报成 6 个）。
                # 判据用「整段里有没有反斜杠」最直白，也与该遍的语义严格一致。
                if "\\" in whole:
                    with _STATE_LOCK:      # B-1a ②
                        _note_unresolved_token(s, whole, m.group(2))
                return whole
            with _STATE_LOCK:              # B-1a ②
                s["restored"] = s.get("restored", 0) + 1
                s["degraded"] = s.get("degraded", 0) + 1
                s.setdefault("restored_origs", set()).add(orig)
                # 记账用真实 token：RESTORE 明细按签发时的 token 比对 restored 标记，
                # 存模型改写后的形态会查不到，该项被误标成「未还原」（假阴性）。
                s["restored_tokens"].add(real)
            return json.dumps(orig, ensure_ascii=False)[1:-1] if escape else orig
        out = _ESCAPED_PLACEHOLDER_RX.sub(_esc_sub, out)

    # 第三遍：URL 百分号编码形态 `%7B%7B...%7D%7D`（Markdown file:/// 链接等）。
    # 必须跑在宽松遍之前：否则未还原的 `%E7%BC%96%E5%8F%B7_vrsmgp` 末字节 `%B7`
    # 会与 `_vrsmgp` 拼成 `B7_vrsmgp` 被宽松遍误吃并刷出大量 unresolved；
    # 若该项确实查不到映射，记录其区间供宽松遍跳过，避免重复计数。
    had_url_unresolved = False
    if "%" in out:
        def _url_sub(m):
            nonlocal had_url_unresolved
            whole = m.group(0)
            lab_decoded = unquote(m.group(1)).strip()
            if not _LABEL_LOOSE_FULL_RX.match(lab_decoded):
                return whole
            res = _resolve_braced(whole, lab_decoded, m.group(2))
            if res is None:
                had_url_unresolved = True
                return whole
            return res
        out = _URL_PLACEHOLDER_RX.sub(_url_sub, out)

    # 第四遍：捞回被模型剥了花括号 / 只剩单花括号的占位符。
    # 只在前面三遍之后跑，且只认「查得到原文」的 token——查不到就原样放回，绝不猜。
    # **这一遍不走后缀索引**：裸 token 可能只是被 chunk 切开的残片，按后缀命中
    # 就会把残片替换成明文（见 _RECENT_SUFFIX 注释）。
    # degraded 计数进 RESTORE 事件（`degraded=` 参数，见 _restore_emit），
    # 让用户看得见「这次是靠兜底修回来的」。这句注释曾在此、而 _emit 里根本没这个
    # 参数——计数只加在会话 dict 里，从没发出去过，于是这条信息永远查不到。
    # 实测生产库 8805 条 RESTORE 里该字段一条都不存在，正是因此。0.1.14 补上。
    if "_" in out:
        url_skip_spans = (
            [(um.start(), um.end()) for um in _URL_PLACEHOLDER_RX.finditer(out)
             if _LABEL_LOOSE_FULL_RX.match(unquote(um.group(1)).strip())]
            if had_url_unresolved else ()
        )

        def _loose_sub(m):
            whole = m.group(0)
            if url_skip_spans and any(a <= m.start() < b for a, b in url_skip_spans):
                return whole
            if whole.startswith("{{") and whole.endswith("}}"):
                return whole  # 双花括号形态第一遍已处理
            tok_body = (m.group(1) or m.group(2) or "").strip()
            canon = "{{" + tok_body + "}}"
            orig = _lookup(canon, sid)
            real = canon if orig is not None else None
            if orig is None and whole.startswith("{"):
                real = _suffix_real_token(canon)
                if real is not None:
                    orig = _lookup(real, sid)
            if orig is None:
                # 这一遍的形态判据（`_LOOSE_PLACEHOLDER_RX`）要求
                # `LABEL_` + 6 位 hex 或 6 位纯辅音后缀。原注释断言
                # 「这种组合正常文本里不会自然出现」——**已被真机事件库证伪**
                # （2026-10-13）：`desktop-backup-20261013_171839` 这类备份目录名、
                # `262Z_01a11b` 这类标识片段，都能被**不带花括号的第二分支**整段
                # 吃下，查表必然失败，于是每次都被计成 unresolved（当天十余条
                # 「未还原」全是这种误报，屏幕上本来就是完全正常的日期文本）。
                #
                # 计数判据因此收紧（**只改计数，替换判据不动**——查得到原文的
                # 仍照常还原，见函数头）：
                #   · 裸形态（无任何花括号）且后缀全是存量 hex 字符 → 不计数。
                #     日期/时间戳/短哈希天然是 hex6，自然文本的误报面全在这里；
                #   · 带或半带花括号（`{{X}}` / `{{X`）→ 仍计数：形态本身就说明
                #     模型在写占位符，漏还原必须可见；
                #   · 纯辅音后缀（新格式）→ 仍计数：辅音表不含 aeiou 与数字，
                #     自然文本几乎不出现，命中即真。
                # 漏计面：模型剥花括号 + 映射丢失 + 存量 hex6 三者同时成立时不再
                # 计数（极罕见；且原样放行不猜的行为不变）——方向保守，优先消除误报。
                #
                # ⚠️ 另一个例外：前一字符是反斜杠 → 这是 `\{\{X\}\}` 的**内部片段**
                # （本遍的 `\{{1,2}` 会从转义块的第 2 个 `{` 开始匹配），上一遍已
                # 处理并计数过；不排除就会把转义形态计两次（实测报成 2，样本里
                # 同时留下 `\{\{X\}\}` 与 `{X}` 两条）。
                # **只能在计数上排除，不能提前 return**：提前 return 会连
                # 「该片段其实查得到原文、本该被还原」的情况一起跳过——
                # 实测这一版直接把 test_t7 打红（响应里该有的还原没了）。
                bare_legacy = (
                    m.group(2) is not None
                    and all(ch in "0123456789abcdef" for ch in tok_body.rsplit("_", 1)[-1])
                )
                if (not (m.start() > 0 and m.string[m.start() - 1] == "\\")
                        and not bare_legacy):
                    with _STATE_LOCK:      # B-1a ②
                        _note_unresolved_token(s, whole, tok_body.rsplit("_", 1)[-1])
                return whole
            with _STATE_LOCK:              # B-1a ②
                s["restored"] = s.get("restored", 0) + 1
                s["degraded"] = s.get("degraded", 0) + 1
                s.setdefault("restored_origs", set()).add(orig)
                if real is not None:
                    s["restored_tokens"].add(real)
            return json.dumps(orig, ensure_ascii=False)[1:-1] if escape else orig
        out = _LOOSE_PLACEHOLDER_RX.sub(_loose_sub, out)

    # 第五遍（**只计数，绝不替换**）：双花括号 + 后缀字母表非法的占位符形态。
    # 这类串过不了 `_SUFFIX_PAT`，前面四遍一个都认不出它（模型抄错/自造后缀，
    # 如真机的 `{{ORGNAME_ykhxjk}}`）；不补这一遍 `foreign` 永远是 0，归因看不到
    # 「模型写了占位符、但后缀不在签发字母表里」。合法后缀的形态第一遍已计过，
    # `_odd_braced_placeholders` 会跳过它们，不会翻倍。
    if "{" in out:
        for whole, suffix in _odd_braced_placeholders(out):
            with _STATE_LOCK:      # B-1a ②
                _note_unresolved_token(s, whole, suffix)
    return out


# ===== 命令拦截：探测 / 改写 / 阻断（W2-1 ~ W2-4） =====
#
# 挂在**槽位层**而不是审计层：审计层（_audit_response）在流结束后才跑，那时
# 内容已经发给客户端了，除了 503 什么都做不了；而槽位层是逐 chunk 的，
# 能在下发前就地替换。四个挂点：`_restore_sse_data`、`_restore_ndjson_line`
# 的槽位循环，以及非流式的 `_restore_tree`（通道由 JSON 键名判定）与
# 收尾的 `_flush_pending`（前瞻缓冲不吞字）。
#
# ⚠️ 未覆盖的链路（如实声明，免得后来者以为全覆盖）：
#   · `_restore_ext_sse_event` 的豆包私有信封分支（直接调 restore，不走槽位）；
#   · panel 侧 `/api/ext/restore` 的扩展非流式还原（另一份实现，不 import 本模块）。
#   两条都是扩展链路，且豆包站点本身已因附件链路差异从推荐列表移除（W3-3 专项）。
#
# 思考通道**恒排除**：模型在思考里权衡「要不要 rm -rf /」不是下发命令；
# 正文通道可选 opt-in（AI 讲命令是家常便饭），默认只拦工具参数通道。
_CMD_REASON_MARKERS = (".reason", ".reason2", ".think", "thinking", "reasoning")
_CMD_TOOL_MARKERS = (".tool", ".fcall", ".pj", ".args", "arguments", "partial_json")
# 嵌套量词/长度的唯一校验源在 shield_defaults（panel 保存时也调它）
_CMD_LOGGED = set()


def _cmd_log_once(msg):
    """同一条告警只记一次（热重载/每个 chunk 重复记会把日志刷爆）。"""
    if msg in _CMD_LOGGED:
        return
    _CMD_LOGGED.add(msg)
    try:
        _log(msg)
    except Exception:
        pass


def _cmd_channel_kind(channel):
    """槽位通道名 / JSON 键名 → 命令拦截通道：`tool` / `text` / `reason`。

    未命中任何标记的通道**归到 `text`**（注释里写死口径，免得后人猜）：本函数的输入只有
    两类——槽位名（`c0.content` / `c0.tool0` / `a0.pj` / `o.message.content` …）与 JSON 键名
    （`content` / `arguments` / `thinking` …），落到这里的就是模型正文。
    `raw` / `ext:` 这类非槽位通道**到不了这里**（命令拦截的 4 个调用点全部按槽位/键名传入：
    `_restore_sse_data` / `_restore_ndjson_line` / `_restore_tree` / `_flush_pending`）；
    豆包私有信封内层 `text` 即使经 `_flush_pending` 走到这里，它本身就是模型正文，
    判为 `text` 也是对的。所以默认值**既不改成 `tool`、也不排除**。
    """
    ch = str(channel or "").lower()
    if any(m in ch for m in _CMD_REASON_MARKERS):
        return "reason"
    if any(m in ch for m in _CMD_TOOL_MARKERS):
        return "tool"
    return "text"


def _parse_command_block(raw):
    """把 config.command_block 解析成运行时结构（编译正则 + 边界校验）。

    panel 保存时已校验一次；这里是**第二道**（config.json 可被人手改，绕过 UI）。
    非法条目丢弃并记日志，不影响其余规则——一条坏正则不能让整个功能瘫。
    """
    out = {"mode": "observe", "channels": {"tool"}, "patterns": [], "allow": [],
           "disabled": set()}
    if not isinstance(raw, dict):
        raw = DEFAULT_COMMAND_BLOCK
    mode = str(raw.get("mode") or "observe").strip().lower()
    out["mode"] = mode if mode in ("observe", "rewrite", "block") else "observe"
    chans = raw.get("channels")
    chans = [c for c in chans if c in ("tool", "text")] if isinstance(chans, list) else []
    out["channels"] = set(chans) or {"tool"}
    items = raw.get("patterns")
    if not isinstance(items, list):
        items = DEFAULT_COMMAND_BLOCK["patterns"]
    for item in items:
        if not isinstance(item, dict) or not item.get("enabled", True):
            continue
        src = str(item.get("regex") or "")
        pid = str(item.get("id") or "")
        label = str(item.get("label") or "")
        ok, why = validate_command_regex(src)
        if not ok:
            _cmd_log_once(f"[cmd-block] 规则 {pid or src[:20]} {why}，已忽略")
            continue
        out["patterns"].append((pid, label, re.compile(src)))
    allow_src = raw.get("allow_patterns")
    for src in (allow_src if isinstance(allow_src, list) else []):
        src = str(src or "")
        ok, why = validate_command_regex(src)
        if not ok:
            if src:
                _cmd_log_once(f"[cmd-block] 白名单「{src[:20]}」{why}，已忽略")
            continue
        out["allow"].append(re.compile(src))
    return out


def _cmd_hold_len():
    """有界前瞻缓冲的尾巴长度（只在 rewrite/block 模式用）。

    上界取「最长启用模式源长度 − 1」，再截到 CMD_HOLD_MAX：命令被 TCP 切开的
    跨度过不了这个量级，而无限拖尾会把流式体验拖坏。
    """
    pats = COMMAND_BLOCK.get("patterns") or []
    if not pats:
        return 0
    longest = max((len(rx.pattern) for _pid, _lb, rx in pats), default=0)
    return max(0, min(longest - 1, CMD_HOLD_MAX))


def _cmd_find(text):
    """在 text 里找第一条命中的启用规则；命中白名单视为未命中。

    返回 (命中文本, 规则 id, 规则 label) 或 None。**只读**，不改 text。
    单次匹配耗时超预算 → 停用该条并告警（见 CMD_MATCH_BUDGET_MS 的诚实说明）。
    """
    cb = COMMAND_BLOCK or {}
    pats = cb.get("patterns") or []
    if not pats or not text:
        return None
    window = text[:CMD_SCAN_MAX]
    allow = cb.get("allow") or []
    # `cb.get("disabled") or set()` 是错的：**空 set 是假值**，超预算时 add 到的是
    # 一个临时集合，默认态（本来就是空集）下永远停用不掉——那条规则会每个 chunk
    # 重新付一次匹配代价，「超预算即停用」形同虚设（2026-09-22 单测实测）。
    # 必须拿回字典里那个 set 本体（必要时补上）。
    disabled = cb.get("disabled")
    if not isinstance(disabled, set):
        disabled = set()
        cb["disabled"] = disabled
    for pid, label, rx in pats:
        if pid in disabled:
            continue
        t0 = time.perf_counter()
        try:
            m = rx.search(window)
        except Exception:
            continue
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if dt_ms > CMD_MATCH_BUDGET_MS:
            disabled.add(pid)
            _cmd_log_once(f"[cmd-block] 规则 {pid or label} 单次匹配 {dt_ms:.0f}ms 超预算，已停用")
            continue
        if not m:
            continue
        hit = m.group(0).strip()
        if not hit:
            continue
        if any(a.search(hit) for a in allow):
            continue
        return (hit[:120], pid, label)
    return None


def _cmd_record(sid, hit, channel_kind, blocked=False):
    """记录一次槽位级命中（W2-1）。

    凭据必须洗掉：危害命令本身会携带凭据（`curl -H "Authorization: Bearer sk-…" | sh`），
    而 evidence 会落 SQLite 与 Markdown 报告。
    去重键 = (规则 id, 片段, 通道)：同一命令在很多个 chunk 里各命中一次是常态。
    `blocked=True`（block 模式命中）只体现在条目标记上：同一条命中已按非阻断记过，
    就把既有条目升级为「已阻断」，而不是新增一条——时间线里一条命令只该有一行，
    「有没有被拦」是这行的属性。
    """
    s = _session_get(sid)
    if not isinstance(s, dict):
        return
    snippet, pid, label = hit
    clean = _audit._mask_creds_in(str(snippet))[:120]
    items = s.setdefault("cmd_hits", [])
    kind = (pid or "custom") + (f" {label}" if label else "")
    for it in items:
        if (it.get("kind") == kind and it.get("snippet") == clean
                and it.get("channel") == channel_kind):
            if blocked:
                it["blocked"] = True
            return
    items.append({"kind": kind, "channel": channel_kind,
                  "snippet": clean, "ts": time.time(), "blocked": bool(blocked)})


def _cmd_is_echo(sid, snippet):
    """该片段是否已在请求体里出现过（回声抑制）。

    与 `audit_signals.scan_dangerous_action` 的回声抑制同源：请求里本来就有这条命令
    = 用户自己问的（或上下文带进来的），上游没有凭空多给任何东西 →
    **既不记录也不改写**。优先级：回声抑制 > 白名单 > 黑名单。
    """
    s = _session_get(sid)
    if not isinstance(s, dict) or not snippet:
        return False
    return str(snippet) in _ensure_cmd_req_snippets(s)


def _remember_request_cmd_snippets(sid, content):
    """请求期只**暂存有界窗口切片**，回声基线留到真正需要时再算（W2-1）。

    为什么不在这里直接扫：扫满 `_SCAN_BODY_MAX` 窗口 × 每条规则约 29µs/KB
    （口径：**单条正则**扫描，与审计的三信号扫描 0.11ms/KB 不是同一指标）
    （512KB 实测 15ms、200KB 约 3ms），而这里在**每个请求**上都会执行 ——
    观测量级与既有 `mask()` 主链路同阶（512KB 时约占其 4 成），等于给默认档位
    白加一笔延迟，而绝大多数请求根本不会命中任何命令。
    改法：请求期只留切片（不解析、不驻留整份请求体——上限 32MB 不能进会话），
    首次真要判定回声时由 `_ensure_cmd_req_snippets` 扫一次即丢。
    """
    try:
        s = _session_get(sid)
        if not isinstance(s, dict) or not content:
            return
        pats = (COMMAND_BLOCK or {}).get("patterns") or []
        if not pats:
            return
        s["cmd_req_window"] = content[:_SCAN_BODY_MAX]
    except Exception:
        # 回声基线建不起来不能影响请求（最坏是少一层抑制，多记一条而已）
        pass


def _ensure_cmd_req_snippets(s):
    """惰性构建回声基线（只算一次，算完丢窗口）。

    语义与「请求期先扫好」完全等价：窗口是同一段字节、规则是同一批规则，
    差别只在**算的时机**（从每请求挪到首次真命中）。返回集合恒非 None，
    以便用 `cmd_req_snippets` 是否存在区分「没算过」与「算过但为空」。
    """
    cached = s.get("cmd_req_snippets")
    if cached is not None:
        return cached
    found = set()
    win = s.pop("cmd_req_window", None)
    if win:
        try:
            text = win.decode("utf-8", errors="replace")
            for _pid, _label, rx in ((COMMAND_BLOCK or {}).get("patterns") or []):
                try:
                    for m in rx.finditer(text):
                        g = m.group(0).strip()
                        if g:
                            found.add(g[:120])
                except Exception:
                    continue
        except Exception:
            found = set()
    s["cmd_req_snippets"] = found
    return found


def _cmd_process(text, channel, sid, escape=False, final=False):
    """命令拦截统一入口：探测 + 按 mode 改写/阻断。返回（可能）改写后的文本。

    调用点（设计 §2.5 的 3 处槽位循环 + 非流式 `restore_final`）均已把**还原后**
    的文本交给它——占位符状态下路径是假的，判不准也没意义。

    mode 语义：
      · observe：只探测、只记录，**逐字节原样返回**（也不做前瞻缓冲——缓冲会把
        尾字符延后到下一块，一旦流被切断就可能丢字，而「响应字节零变化」是
        这个默认档位的硬承诺）；
      · rewrite：就地替换为 `CMD_BLOCK_NOTICE`（无害 no-op），保持流式不中断；
      · block：命中即停（本会话剩余内容不再下发），非流式整包换 503。

    ⚠️ 边界（诚实声明）：observe 不做缓冲 → 跨 chunk 切开的命令可能漏检（只少不多）；
    rewrite/block 的有界前瞻把最后 hold 个字符暂留到下一块，流末由 `final=True`
    或 `_cmd_flush_frames` 补发，**不吞字**。
    `escape` 参数保留只是因为调用点按槽位属性传入：改写文本是不可配置的固定常量
    （`CMD_BLOCK_NOTICE`），JSON 转义只处理双引号与反斜杠这两个字符，而它两者都不含
    （内含的单引号在 JSON 里无需转义），故不参与计算。若将来改成可配置文本，此处必须重新评估。
    """
    cb = COMMAND_BLOCK or {}
    mode = cb.get("mode") or "observe"
    if not isinstance(text, str):
        return text
    # 空文本**不能**直接早返回：final=True 时它正是「把缓冲一次性吐出来」的信号
    # （收尾帧的文本常常是空的，缓冲里却还压着上一块的尾巴）。
    if not text and not final:
        return text
    s = _session_get(sid)
    if not isinstance(s, dict):
        return text
    kind = _cmd_channel_kind(channel)
    patterns = cb.get("patterns") or []
    # 思考通道：既不记录（设计决定：思考里的权衡不是下发命令）也不改写，
    # 但要留下「这里出现过」的片段——供 _audit_response 把全量 S9 扫描里
    # 同片段的误报压掉（§6.4 记录的既有污染：S9 扫的是混了思考块的全量文本）。
    if kind == "reason":
        if patterns:
            h = _cmd_find(text)
            if h:
                s.setdefault("cmd_reason_snippets", set()).add(h[0])
        return text
    if kind not in (cb.get("channels") or {"tool"}):
        return text
    if not patterns:
        return text
    if s.get("cmd_blocked"):
        # block 模式已命中：本会话剩余内容不再下发（回复被截断是「阻断」的可见形态）
        return ""
    if mode == "observe":
        hit = _cmd_find(text)
        if hit and not _cmd_is_echo(sid, hit[0]):
            _cmd_record(sid, hit, kind)
        return text
    # rewrite / block：先把上一条尾巴拼回来再判定（命令可能被 chunk 切开，
    # 如 `rm -r` + `f /`——只看本块永远漏拦）
    pend = s.setdefault("cmd_pend", {})
    combined = pend.pop(channel, "") + text
    keep = ""
    hold = _cmd_hold_len()
    if hold > 0 and not final:
        if len(combined) <= hold:
            pend[channel] = combined
            return ""
        keep = combined[-hold:]
        combined = combined[:-hold]
    hit = _cmd_find(combined)
    if hit and _cmd_is_echo(sid, hit[0]):
        # 回声抑制：用户自己问过的命令，既不改写也不记录
        hit = None
    if hit:
        blocked = mode == "block"
        _cmd_record(sid, hit, kind, blocked=blocked)
        if blocked:
            s["cmd_blocked"] = True
            _log_cmd_block(channel, hit)
            return ""
        result = _cmd_rewrite_text(combined)
    else:
        result = combined
    if keep:
        pend[channel] = keep
    return result


def _cmd_rewrite_text(text):
    """把 text 里的命令片段换成无害 no-op 说明（W2-2）。

    逐条规则替换（不是只换第一条）：一次工具调用里可能含多条危害命令。
    用 lambda 而不是把文本当替换模板——`re.sub` 的替换串会解释反向引用（如 `\\1`、`\\g<0>`）
    这类反向引用，而规则本身可含捕获组，用字面量替换不会有这个问题。
    """
    out = text
    # 取字典里的 set 本体。**不要写 `or set()`**：空 set 是假值，那个写法会现场造一个临时集合——
    # 此处只读虽无后果，但同一个写法在 `_cmd_find` 里曾让「超预算即停用」静默失效（那条要 add），
    # 两处保持同一形态，避免后来者照抄走错的那一版。
    disabled = COMMAND_BLOCK.get("disabled")
    if not isinstance(disabled, set):
        disabled = set()
    for pid, _label, rx in (COMMAND_BLOCK.get("patterns") or []):
        if pid in disabled:
            continue
        try:
            out = rx.sub(lambda _m: CMD_BLOCK_NOTICE, out)
        except Exception:
            continue
    return out


def _log_cmd_block(channel, hit):
    """block 模式留痕：**只写日志**，不写 BLOCK 主事件（W2-4）。

    为什么不用 BLOCK 事件：`event_store` 的口径里 BLOCK 同时计入 `requests` 与
    `alerts`（见 event_store.py 的 `_ev("BLOCK")` 两处聚合），而 BLOCK 原本描述的
    是「请求压根没出去」的 fail-closed 场景（未脱敏不出网、体积闸）。响应侧命令阻断
    发生在请求**已脱敏发出之后**，再补一条 BLOCK 会把同一个请求计两次，首页「请求数」
    与「告警数」同时虚高。留痕统一走槽位级审计信号（`dangerous_action`，evidence 带
    `[已阻断]` 标记），与 observe/rewrite 同口径；时间线视图本就按 floor=LOW 单独取数，
    阻断照样看得见。

    与既有的 `audit_critical_signal` 阻断（审计 fail-closed）**故意不同**：那条是
    CRITICAL 级（上游确凿窃取数据）才触发，稀发且必须上首页告警，因此它发 BLOCK；
    命令阻断是用户自己开的日常机制，命中即上报会把首页告警刷成噪音。
    两条路径的差异是故意的，不是漏改。
    """
    _pid, label, _snippet = (list(hit) + ["", "", ""])[:3]
    _cmd_log_once(
        f"[cmd-block] block 模式命中 {_pid or label}（通道={_cmd_channel_kind(channel)}），"
        "已停止下发该会话剩余内容")


def restore_final(text, sid, escape=False):
    return restore(text, sid, escape=escape, final=True)


# 这些字段的字符串本身是 JSON 文本（tool 参数），还原时原文需转义
_JSON_STR_KEYS = {"arguments", "partial_json"}


_RESTORE_MAX_DEPTH = 24


def _note_restore_signed_skip(sid):
    """记一次「响应侧按协议契约不还原的块」。

    与请求侧的 `_note_signed_block_skip` 对称：那边记「该块没扫描」，这边记
    「该块没还原」。两者都是**显式豁免的漏检/漏还原路径**，静默就等于用户以为
    处理过了（请求侧踩过同一个坑：豁免无计数时，屏幕上可见与统计完全脱节）。

    计数按「块」而非「增量事件」：完整块（非流式）与块起始快照（SSE 的
    `content_block_start`）各计 1，`thinking_delta` 这类块内增量不重复计——
    否则一个几千字的思考块会报出几百次。OpenRouter 流式把 `reasoning.text` /
    `reasoning.encrypted` 直接作为增量数组元素下发（元素自身看不出是增量），
    那里会按元素计，口径同样是「跳过的对象数」，不追求跨协议完全一致的块粒度。

    只累加在会话上、由 RESTORE 事件读取；取不到会话时不记
    （探测/单测路径不能因此抛异常）。
    """
    s = _session_get(sid)
    if isinstance(s, dict):
        s["restore_signed_skipped"] = int(s.get("restore_signed_skipped") or 0) + 1


def _count_unresolved(sid, n=1):
    """会话级 unresolved 计数（与 restore() 维护同一字段，只用于诊断展示）。"""
    s = _session_get(sid)
    if isinstance(s, dict):
        try:
            s["unresolved"] = int(s.get("unresolved") or 0) + n
        except Exception:
            pass


# 未还原占位符的样本留存上限。只留形态（token 本身是占位符，不含任何原文），
# 落库安全；上限压到 5 是为了不让长响应把 payload 撑大。
# （实现统一走 `_record_sample_into`，定义在下方 `_record_foreign_sample` 附近。）
_UNRESOLVED_SAMPLES_MAX = 5


# 「回显但未还原」的后缀集合上限。
# 只用于 RESTORE 明细的三态展示：item 最多 30 条，200 足够；
# 封顶是为了不让超长响应把会话内存撑大（模型可以自造大量后缀）。
_UNRESOLVED_ECHO_MAX = 200


def _note_unresolved_echo(s, suffix):
    """记录「模型回显了但没还原」的占位符后缀（仅用于诊断展示）。

    为什么需要它：RESTORE 明细里每个签发过的占位符只有二元标记 `restored`，
    「模型压根没提」（正常）与「模型回显了但映射丢失」（要排查）在前端看起来
    完全一样——用户以为「又没还原」，实际多数只是模型没用上那个实体。
    后缀集合让前端能分出第三个状态（见 EventDetailDialog 的 unresolvedEcho）。

    只做诊断、不参与任何还原决策；集合大小封顶，异常一律吞掉。
    调用点必须在 `_STATE_LOCK` 内（与 unresolved 计数同一临界区）。
    """
    try:
        if not suffix:
            return
        cur = s.get("unresolved_suffixes")
        if not isinstance(cur, set):
            cur = s["unresolved_suffixes"] = set()
        if len(cur) < _UNRESOLVED_ECHO_MAX:
            cur.add(str(suffix).lower())
    except Exception:
        pass


# 外来占位符的样本留存上限（同 `_UNRESOLVED_SAMPLES_MAX`，理由相同）。
_FOREIGN_SAMPLES_MAX = 5


def _record_sample_into(s, key, cap, tok):
    """往会话的某个样本列表里追加一条占位符形态样本（只做诊断）。

    `unresolved_samples` 与 `foreign_samples` 的存储规则完全一致，只有列表名与
    上限不同；抽出来是为了让两边不会各自飘移（样本里存的都是占位符本身，
    不含原文，落库安全）。
    """
    try:
        lst = s.get(key)
        if not isinstance(lst, list):
            lst = s[key] = []
        if len(lst) < cap and tok not in lst:
            lst.append(tok)
    except Exception:
        pass


def _record_unresolved_sample(s, tok):
    """留存几个「查不到原文」的占位符样本，供事件详情弹窗定位。

    为什么必须留：`unresolved` 原先只有一个计数，用户看到「未还原 7」却无从知道
    是哪些 token、什么形态。而这两种情况的处置完全不同，光看计数分不出来：

    - 形态正常（`{{EMAIL_abcdfg}}`）→ 引擎表里真的没有它：引擎重启后
      **凭据类永远不会被 `_warmup_recent_from_db` 预热**（库里只有 digest+preview，
      红线 4），或是复用表 TTL 过期 / 会话被 sweep 掉；
    - 形态被改写（`{{ email_abcdfg }}`、小写标签、剥掉花括号）→ 模型在动输出格式，
      是「哪天彻底还原不回来」的前兆。

    只做诊断，不参与任何还原决策，异常一律吞掉。
    """
    _record_sample_into(s, "unresolved_samples", _UNRESOLVED_SAMPLES_MAX, tok)


def _record_foreign_sample(s, tok):
    """留存几个「非本机签发」的占位符样本（`foreign_samples`）。

    与 `unresolved_samples` 的区别只在来源：那个列表里的后缀本机签发过、映射
    丢了；这个列表里的后缀从未由本机签发过（客户端历史携带的外来 token、
    对话里写的文档示例、模型自己编的），本机无论如何都还原不了。
    """
    _record_sample_into(s, "foreign_samples", _FOREIGN_SAMPLES_MAX, tok)


def _note_unresolved_token(s, whole, suffix):
    """占位符查不到原文时的记账：分出「映射丢了」与「压根不是本机签的」。

    调用方必须已持 `_STATE_LOCK`（与 unresolved 计数同一临界区）。
    返回 True 表示这是本机签发过的 token（真·映射丢失，要排查）。

    **只影响计数与告警，不影响替换行为**：两条分支都原样返回占位符、绝不猜原文
    （那是 `_lookup` 的既定安全边界，与本次改动无关）。
    """
    if _issued_suffix(suffix):
        s["unresolved"] = int(s.get("unresolved") or 0) + 1
        _record_unresolved_sample(s, whole)
        _note_unresolved_echo(s, suffix)
        return True
    s["foreign"] = int(s.get("foreign") or 0) + 1
    _record_foreign_sample(s, whole)
    return False


# ── 会话不存在时的孤儿计数兜底表 ──────────────────────────────────────────
# sid -> [count, [样本...], ts]
#
# 为什么需要它：`restore()` / `restore_stream_chunk()` 在**会话不存在**时必须
# 原样返回——这不是偷懒，是安全门。替换流程会去查**全局**复用表 `_RECENT_REV`，
# 一旦放行，任意自造 sid（`ext:000…0`）都能借复用表把占位符还原出来
# （tests/test_ext_bridge.py::test_t7 守的就是这条，改动实测当场变红）。
#
# 但原样返回的副作用是：「页面上满屏 `{{...}}`」在统计里**一个数字都没有**，
# 用户只看到还原不了、查不到原因。真机报过——重启引擎后打开 Claude 历史对话，
# 屏幕上一堆未还原，事件页只有一条 `unresolved=1`，用户直接质疑统计造假。
#
# 于是这里**只计数、不还原**：数出文本里有几个占位符形态，留给
# `/api/ext/restore` 合并进 RESTORE 事件。样本只存占位符本身，不含任何原文。
_NO_SESSION_ORPHANS = {}
_NO_SESSION_ORPHANS_MAX = 256


def _count_orphans_without_session(sid, text):
    """会话不存在时只统计文本里的占位符形态（绝不还原、绝不猜原文）。

    只认 `_BRACED_PLACEHOLDER_RX`（双花括号，容错内部空白与大小写）：
    这是页面上最显眼、也是模型原样吐回时最常见的形态；裸 token / 单花括号
    在本遍不做统计，避免把正文里的普通标识符算进来（那属于宽松遍的判据，
    它需要会话上下文来区分残片）。

    计数按来源分开（与 `_note_unresolved_token` 同口径）：会话不存在时两种都会
    命中，但「本机签发过」才值得告警，外来/示例占位符只做留痕。
    """
    try:
        n = 0
        samples = []
        foreign = 0
        foreign_samples = []
        def _collect_orphan(whole, suffix):
            nonlocal n, foreign
            if _issued_suffix(suffix):
                n += 1
                if len(samples) < _UNRESOLVED_SAMPLES_MAX:
                    samples.append(whole)
            else:
                foreign += 1
                if len(foreign_samples) < _FOREIGN_SAMPLES_MAX:
                    foreign_samples.append(whole)

        for m in _BRACED_PLACEHOLDER_RX.finditer(text):
            _collect_orphan(m.group(0), m.group(2))
        # 字母表外后缀形态（`{{ORGNAME_ykhxjk}}`，2026-12-21）：与 restore() 第五遍
        # 同口径，计进 foreign（不是本机签发、绝不还原），不再静默漏数。
        if "{" in text:
            for whole, suffix in _odd_braced_placeholders(text):
                _collect_orphan(whole, suffix)
        if "%" in text:
            for m in _URL_PLACEHOLDER_RX.finditer(text):
                if _LABEL_LOOSE_FULL_RX.match(unquote(m.group(1)).strip()):
                    _collect_orphan(m.group(0), m.group(2))
        if n <= 0 and foreign <= 0:
            return
        if sid not in _NO_SESSION_ORPHANS and len(_NO_SESSION_ORPHANS) >= _NO_SESSION_ORPHANS_MAX:
            # 超上限淘汰最老的一条（与 _EXT_FRAMES_MAX 同思路，防止内存被顶上去）
            oldest = min(_NO_SESSION_ORPHANS.items(), key=lambda kv: kv[1][2])[0]
            _NO_SESSION_ORPHANS.pop(oldest, None)
        rec = _NO_SESSION_ORPHANS.get(sid)
        if rec is None:
            _NO_SESSION_ORPHANS[sid] = [n, samples, time.time(), foreign, foreign_samples]
        else:
            rec[0] += n
            for x in samples:
                if len(rec[1]) < _UNRESOLVED_SAMPLES_MAX and x not in rec[1]:
                    rec[1].append(x)
            rec[3] = int(rec[3] or 0) + foreign
            for x in foreign_samples:
                if len(rec[4]) < _FOREIGN_SAMPLES_MAX and x not in rec[4]:
                    rec[4].append(x)
            rec[2] = time.time()
    except Exception:
        pass


def _take_orphans_without_session(sid):
    """取走并清零（同一 sid 只应被一条 RESTORE 事件消费）。

    返回 `(unresolved_n, unresolved_samples, foreign_n, foreign_samples)`。
    两组分别对应「本机签发过、映射丢了」与「非本机签发」，消费方（代理链路
    `_restore_emit` 与面板 ext 链路）必须分开记，不能相加后只报一个数。
    """
    try:
        rec = _NO_SESSION_ORPHANS.pop(sid, None)
        if not rec:
            return 0, [], 0, []
        return (int(rec[0] or 0),
                [str(x) for x in (rec[1] or [])][:_UNRESOLVED_SAMPLES_MAX],
                int(rec[3] or 0) if len(rec) > 3 else 0,
                [str(x) for x in (rec[4] if len(rec) > 4 else [])][:_FOREIGN_SAMPLES_MAX])
    except Exception:
        return 0, [], 0, []



def _restore_tree(obj, sid, key=None, depth=0, parent=None, path=(), role=None):
    """递归还原 JSON 里所有字符串叶子。

    响应结构五花八门（choices[].message、Anthropic content[].tool_use.input、
    Responses output[]…），逐个格式硬编码必然漏。占位符只可能出现在我们脱敏过的
    位置，整树扫一遍是安全的，且天然覆盖 tool 调用参数。
    """
    if depth > _RESTORE_MAX_DEPTH:
        # 超深不再静默：请求侧同深度是 fail-closed（_mask_tree 抛 json_depth_exceeded），
        # 响应侧此前直接原样返回——占位符就此永久留在回复里，而会话计数毫无变化，
        # 排障时分不清「这里没还原」和「本来就没有占位符」。
        _count_unresolved(sid, 1)
        return obj
    in_business = (_scope_of_path(path) == "business")
    if isinstance(obj, str):
        restored = restore_final(obj, sid, escape=key in _JSON_STR_KEYS)
        # 命令拦截的**非流式**挂点：通道由 JSON 键名判定（arguments/partial_json → tool），
        # 整包文本都在手里，故 final=True（无需前瞻缓冲）。
        # Gemini/CCPA 非流式 functionCall.args 子树同归 tool 通道检查。
        cmd_ch = ".args" if (in_business and "functionCall" in path and "args" in path) else (key or "")
        return _cmd_process(restored, cmd_ch, sid,
                            escape=key in _JSON_STR_KEYS, final=True)
    if isinstance(obj, list):
        return [_restore_tree(v, sid, key, depth + 1, parent, path + (i,), role) for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        # 签名/密文思考块（含流式增量形态）不还原：与 `_sse_text_slots` 同口径。
        # SSE 上思考增量事件会因"无槽位"改走本兜底，若不挡就会把明文还原回写入；
        # 整包/回退（`_restore_json_body`）与 NDJSON 同样靠这里。
        # 注意：挡的是**块**，不是字段名——同名业务字段仍照常还原。
        # 判据必须是「块类型字符串」。`type` 在 JSON Schema 里同时是**属性名**
        # （`{"properties": {"type": {...}}}`）和**保留字**（`{"type": ["string","null"]}`），
        # 值可以是对象或数组。直接拿它做 set 成员判断会抛 `TypeError: unhashable type`，
        # 整条响应还原就此中断：流式下 `_stream_owned` 的兜底会丢掉**已出队的事件块**
        # （客户端收到无 event:/data: 前缀的残帧，Responses API 的终止事件永远到不了），
        # 非流式则整包退回未还原。2026-10-19 issue #44 实测触发形态。
        block_type = obj.get("type")
        if isinstance(block_type, str) and block_type in _RESTORE_SKIP_BLOCK_TYPES:
            # 契约豁免必须计数（与请求侧 `signed_blocks_skipped` 对称、同一理由：
            # 静默豁免等于用户以为还原管线处理过了）。块内增量不重复计，
            # 判据与理由见 `_note_restore_signed_skip`。
            if not block_type.endswith("_delta"):
                _note_restore_signed_skip(sid)
            return obj
        locked = _contracts.restorable_locked_keys(obj, key, parent, path, role, in_business)
        branch_role = obj.get("role") if isinstance(obj.get("role"), str) else (
            "model" if key == "candidates" and role is None else role
        )
        return {
            k: (v if k in locked else _restore_tree(v, sid, k, depth + 1, key, path + (k,), branch_role))
            for k, v in obj.items()
        }
    return obj


# ===== 递归脱敏的跳过策略（完整路径判定，v1.5.19 起） =====
# 审计实测：按字段名整体跳过 name/url/id/data/type/role，会让 tool 参数里的
# 业务字段（input_name 的姓名、input_url 里的手机号、input.type 里的号码）原文直出。
# 规则：
# - 业务区（tool_use.input / function.arguments 等参数容器）内一律照常扫描，
#   不应用任何字段名豁免——业务字段的敏感值必须脱敏；
# - 业务区外的跳过按「完整路径 + 协议位置」判定，禁止裸字段名豁免。
# model 全局跳过（模型名不是 PII 且扫描无害）；object/finish_reason 等响应侧枚举同理。
# ⚠️ 这个集合**只对字符串叶子生效**（判定点在 _mask_tree 的 str 分支）。
# 键的值若是对象/数组，写在这里也拦不住——递归会照常进到子树里。
# 2026-09 实测 `cache_control` 就是这种情况：它一直被列在本集合里，但
# `{"type": "ephemeral"}` 里的 "ephemeral" 仍会被自定义词表命中，写成
# `{"type": "{{TERM_xxxxxx}}"}`，Anthropic 侧缓存指令当场失效。
# **dict 值的键请用 _MASK_SKIP_SUBTREE_KEYS。**
_MASK_SKIP_SCALAR_KEYS = {
    "model", "object", "finish_reason", "stop_reason",
    "citations", "detail", "encoding_format", "media_type", "mime_type", "mimeType",
}
# 值恒为「协议元数据对象」的键：整棵子树跳过（判定点在 dict 分支开头）。
# 收录门槛很窄——只收结构固定、绝无业务载荷的键，因为整棵跳过 = 放弃该子树里
# 全部字符串的扫描，是一条实打实的漏检路径：
#   cache_control 形如 {"type": "ephemeral", "ttl": "1h"}，改写它只会让上游
#   判缓存指令非法，保护不了任何东西。
# 故意**不收** response_format 与 format（两者同为 dict 值，同样"死条目"）：
#   - OpenAI 的 response_format.json_schema.schema 可以带 enum 示例值；
#   - Ollama 的 format 可以是一整份 JSON Schema，其 enum 同样可能承载真实业务取值。
# 整棵跳过它们收益为零（里面本就没有 PII 以外的数据），风险却是新增漏检面。
# 见 tests/test_regressions.py::MaskPathAwarenessTests 的反向锁用例。
_MASK_SKIP_SUBTREE_KEYS = {"cache_control"}
# role/type 是判别字段，但只在其协议容器内跳过；出现在业务自定义对象里
# （如 {"type": "手机号"}）必须扫描——审计实测 input.type 原文上行即此类。
_MASK_ROLE_TYPE_PARENTS = {
    "message", "messages", "content", "contents", "parts", "block", "blocks",
    "tools", "tool", "tool_calls", "function", "response_format",
    "candidates", "choices", "output",
    "systemInstruction", "system_instruction",
}
# id 只在协议容器位置跳过（消息/块级关联 ID，客户端靠它关联流内对象）；
# 业务对象里的 customer.id 等照常扫描（审计验收点）。
_MASK_PROTOCOL_ID_PARENTS = {
    "message", "messages", "content", "contents", "parts", "block", "blocks",
    "tool_calls", "tool_use", "response", "output", "data", "object",
    "candidates", "choices", "function_call",
    "functionCall", "functionResponse", "systemInstruction", "tools",
}
# 只在这类父 key 下才豁免的字段（工具名/媒体容器）。
# 覆盖 OpenAI tools[].function / 旧式 functions[] / function_call（含响应侧）、
# Anthropic tool_use、Gemini functionCall，以及 image_url/inline_data 等媒体容器。
# 媒体容器：这些父键下的 `url` / `data` / `b64_json` / `image_url` 是内联二进制或
# 图片地址，改了就破图。必须是**窄集合**——`_MASK_PROTOCOL_PARENTS` 含 `content`，
# 拿它当判据会把普通内容块里的 `data`（如 `redacted_thinking.data`）一并豁免，
# 那是一条实打实的漏检路径（`tests/test_protocol_state.py` 锁死）。
_MASK_MEDIA_PARENTS = {
    "image_url", "imageUrl", "inline_data", "inlineData", "file_data", "fileData",
    "thumbnail", "input_image", "inputImage", "input_audio", "inputAudio",
    "source", "file", "audio", "image", "video", "document",
}
_MASK_PROTOCOL_PARENTS = {
    "function", "functions", "function_call", "functionCall", "functionResponse", "tool_use", "tools", "tool",
    "image_url", "imageUrl", "inline_data", "inlineData", "file_data", "fileData",
    "thumbnail", "input_image", "inputImage", "input_audio", "inputAudio",
    "source", "file",
    # content 也是工具块（`tool_use` / `functionCall`）的父键：Anthropic 的
    # `messages[].content[].name` 与 Gemini 的 `parts[].name` 都挂在这里。
    # 缺了它，定义侧 `tools[].name` 豁免而调用侧被改 → 上游工具名校验必然失败
    # （2026-10-25 实测：`tools[0].name='acme_lookup'` vs
    # `content[0].name='{{TERM_xxx}}_lookup'`）。
    "content", "contents", "parts", "block", "blocks",
    "systemInstruction", "system_instruction",
    # Codex / Responses 的 custom tool 命名空间（`^[a-zA-Z0-9_-]+$`，magpie #3143）。
    "namespace",
    # Responses API 的 `input[]` 协议信封：元素是 `{type, name, arguments, call_id}`，
    # `name` 与 `namespace` 是上游逐字匹配的工具标识。
    # 注意它与 Anthropic 的 `tool_use.input` 同名不同义：后者是**参数对象**，
    # 由 `_scope_of_path` 按「数组信封 vs 参数对象」区分（见该函数注释）。
    "input",
}
_MEDIA_LEAF_KEYS = frozenset({
    "url", "data", "b64_json", "b64Json", "image_url", "imageUrl", "file_uri", "fileUri",
})
_MASK_SKIP_KEYS = {"id", "tool_call_id", "tool_use_id", "name", "namespace"}

# 内联二进制（data URL）与媒体地址：改了必然破上游解码（图片/音视频/Office 容器），
# 而 base64 里不承载可脱敏的自然语言。
_DATA_URL_MIME_RX = re.compile(r"^data:([a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*)", re.I)
_RAW_B64_RX = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
# 这些**媒体专属**键的 http(s) 地址不再当文本扫。不把 `url`/`data` 放进来：它们在
# 业务区里可能是正文（`{"data": "..."}`），扩大豁免面会变成真漏检。
_MASK_MEDIA_VALUE_KEYS = frozenset({
    "image_url", "imageUrl", "file_data", "fileData", "file_url", "fileUrl",
    "file_id", "fileId", "file_uri", "fileUri", "input_image", "inputImage",
    "b64_json", "b64Json",
})


# 文本型 MIME（含 XML/JSON 家族）：**不**豁免——它们装的是可读文本，可能藏 PII。
# `image/svg+xml` 也走这条（SVG 的 <text> 是明文）。
_TEXTISH_MIME_RX = re.compile(
    r"^(?:text/|application/(?:json|xml|javascript|ecmascript|x-ndjson"
    r"|x-www-form-urlencoded|ld\+json|vnd\.api\+json))",
    re.I,
)


def _is_textish_mime(mime):
    """是否为可读文本型 MIME（含 XML/JSON 家族与 SVG）。"""
    if not isinstance(mime, str) or not mime.strip():
        return False
    m = mime.split(";", 1)[0].strip().lower()
    return bool(_TEXTISH_MIME_RX.match(m) or m.startswith("text/") or m.endswith(("+xml", "+json")))


def _is_binary_data_url(value):
    """`data:<非文本 MIME>...` → True。文本类 data URL 不豁免（可能藏 PII）。"""
    m = _DATA_URL_MIME_RX.match(value)
    if not m:
        return False
    return not _is_textish_mime(m.group(1))


def _is_media_url(value, allow_gs=False):
    head = value[:8].lower()
    return head.startswith(("http://", "https://")) or (allow_gs and head.startswith("gs://"))


def _is_likely_base64_media(value):
    """纯 Base64 媒体负载判定（无空白/标点、4 字符对齐且长度 ≥44），防误豁免短业务文本。"""
    if not isinstance(value, str) or len(value) < 44:
        return False
    compact = value.replace("\r", "").replace("\n", "")
    if len(compact) < 44 or len(compact) % 4 != 0:
        return False
    return bool(_RAW_B64_RX.match(compact))


def _inline_image_mime(b64_val, hint_mime=None):
    """为内联 Base64 媒体解析光栅图片 MIME；非光栅图片（如 SVG/PDF）返回空串。"""
    if isinstance(hint_mime, str) and hint_mime.strip():
        mime = hint_mime.split(";", 1)[0].strip().lower()
        if mime.startswith("image/") and mime != "image/svg+xml":
            return mime
        return ""
    head = b64_val.lstrip()[:8]
    if head.startswith("iVBORw"):
        return "image/png"
    if head.startswith("/9j/"):
        return "image/jpeg"
    if head.startswith("UklGR"):
        return "image/webp"
    if head.startswith("Qk"):
        return "image/bmp"
    if head.startswith(("SUkq", "TU0A")):
        return "image/tiff"
    return ""


def _media_value_exempt(key, value, parent=None, in_business=False, media_mime=None, source_type=None):
    """媒体值豁免：返回原因码（空串 = 不豁免）。

    **为什么必须有**（2026-10-29 真机事故）：Codex 把含图表的 Excel 渲染成 PNG，
    base64 塞进 `input[].output[].image_url`；该字段不在任何豁免集合里（`image_url`
    不在 `_MASK_SKIP_KEYS`，`_MASK_MEDIA_PARENTS` 只盖住 `{"image_url": {"url":…}}`
    这种嵌套形态），于是整段 base64 被当文本扫。用户自定义词表里的 3 字 ASCII 短词
    （无边界子串匹配）在几十万字符的 base64 里必然命中，替换成 `{{TERM_xxx}}` 后
    上游直接 `Only base64 data is allowed` 400——而且客户端会把这份**已被改坏的
    请求**存进历史，之后每轮重发都 400。

    所有嵌套与扁平媒体叶子的值形态/MIME 校验统一收敛于此（不再由 `_leaf_exempt`
    按父键名盲跳），既覆盖协议区也覆盖业务区，同时防止往 `inlineData`/`fileData`/
    `image_url.url`/`source.data` 塞入明文、`text/*`、`image/svg+xml` 或空串时漏扫：
      · 任何位置的二进制 data URL（图片/音视频/Office/PDF/octet-stream）；
      · 媒体容器内（`inlineData`/`fileData`/`input_audio`/`source`）的纯 Base64 与媒体 URI；
      · 协议区媒体容器内的 `url` / 非文本 `data`；
      · 媒体专属键的 `http(s)://`（及 `file_uri`/`fileUri` 的 `gs://`）地址与纯 Base64。

    豁免是**漏检路径**，调用方必须计数上报（`media_skipped`），不得静默。
    """
    if not isinstance(value, str) or not value:
        return ""
    if parent in ("inlineData", "inline_data", "fileData", "file_data", "input_audio", "inputAudio"):
        if key == "data":
            if _is_textish_mime(media_mime):
                return ""
            if _is_binary_data_url(value):
                return "data_url"
            if _is_likely_base64_media(value):
                return "inline_media"
        elif key in ("file_uri", "fileUri"):
            if _is_media_url(value, allow_gs=True):
                return "media_url"
    elif parent == "source" and key == "data":
        if source_type == "text" or _is_textish_mime(media_mime):
            return ""
        if _is_binary_data_url(value):
            return "data_url"
        if _is_likely_base64_media(value):
            return "inline_media"
    elif parent in _MASK_MEDIA_PARENTS and key == "url":
        if _is_binary_data_url(value):
            return "data_url"
        if (not in_business or parent in ("image_url", "imageUrl", "thumbnail", "input_image", "inputImage")) and _is_media_url(
                value, allow_gs=(parent in ("fileData", "file_data", "file", "document", "source"))):
            return "media_url"
        return ""
    elif not in_business and key == "data" and parent in ("image", "video", "audio", "document", "file", "thumbnail"):
        if _is_binary_data_url(value):
            return "data_url"
        if _is_likely_base64_media(value):
            return "inline_media"
        return ""
    # 只在**媒体专属键**上豁免：值级无差别豁免会变成一处真漏检——
    # `{"type":"redacted_thinking","data":"data:image/…"}` 这类业务区字段
    # 按契约必须扫描（`tests/test_protocol_contracts.py` 锁死）。
    if key not in _MASK_MEDIA_VALUE_KEYS:
        return ""
    if _is_binary_data_url(value):
        return "data_url"
    if _is_media_url(value, allow_gs=(key in ("file_uri", "fileUri"))):
        return "media_url"
    if key in ("b64_json", "b64Json", "file_data", "fileData") and _is_likely_base64_media(value):
        return "inline_media"
    return ""
# 工具调用关联 ID：上游生成的不透明句柄，客户端靠它把工具结果连回上一轮函数调用。
# 这组**不分业务区一律豁免**（判定点在 _mask_tree 的 in_business 之前），
# 因为脱敏它必然断链且保护不了任何东西。call_id 是 OpenAI Responses API 的形式，
# tool_call_id 是 Chat Completions 的，tool_use_id 是 Anthropic 的，file_id 是
# OpenAI Files/Responses 的文件句柄（改了上游 404，与 call_id 同性质）。
_MASK_CORRELATION_ID_KEYS = {"tool_call_id", "tool_use_id", "call_id", "file_id"}
# 业务区容器 key：进入后任何字段都照常扫描
_MASK_BUSINESS_KEYS = {"input", "arguments", "parameters", "partial_json", "documents"}
_MASK_MAX_DEPTH = 24

# ── 协议不可改写状态（签名/密文块，整块只读或只锁密文字段） ──────────────
# 判据是**结构**而不是字段名：上游要校验「签名 = 被签正文」「密文原样回放」，而工具参数里
# 的同名字段是业务数据（AstrLink `continuation_test.go:134` 锁定的反例）。
# 2026-10-02 实测（§A1 E2c）：默认规则下这些 base64 载体侥幸不改写，但用户加一个 2 字符
# 自定义词就能把它们打烂 —— 所以判定必须由契约表统一给出，不在这里写第二份。
# 载体表、两种作用域（block/slot）与来源引用见 `protocol_contracts.py`。
# 响应侧不还原的块类型由同一张表导出（请求/响应共用一套判据，§A2）；
# `thinking_delta` 只以 SSE 增量事件出现，只归响应侧（已在表里并入）。
_RESTORE_SKIP_BLOCK_TYPES = _contracts.restore_skip_types()

# 数值型协议字段：这些键的**数值**是协议参数（采样参数、用量计数、序号），
# 不是业务数据。{"seed": 1234567890123456} 这种随机大整数完全可能被 Luhn 校验
# 误判成卡号 —— 一旦改写，请求当场被上游拒绝。所以数值分支对它们一律豁免。
# ⚠️ 只对**数值**豁免，字符串形态照常扫描（`{"seed": "手机号"}` 仍会命中）。
_MASK_SKIP_NUMERIC_KEYS = {
    "max_tokens", "max_completion_tokens", "max_tokens_to_sample", "budget_tokens",
    "maxOutputTokens", "candidateCount",
    "temperature", "top_p", "top_k", "n", "seed", "index", "created", "logprobs",
    "top_logprobs", "presence_penalty", "frequency_penalty", "best_of", "timeout",
    "prompt_tokens", "completion_tokens", "total_tokens", "input_tokens", "output_tokens",
    "cache_creation_input_tokens", "cache_read_input_tokens", "reasoning_tokens",
    "status_code", "http_status", "retry", "attempt", "weight", "priority",
}

# 对象**键名**的白名单：集合内的键永不脱敏，集合外一律当「数据键」扫描。
#
# 为什么需要这个集合：旧实现「键名一律不脱敏」让 `{"手机号": "safe"}` 这种
# PII-as-key 形态整条明文上行（审计 B2 实测）。但直接放开又会踩另一个坑 ——
# 用户自定义短词（比如加个 "con"）会命中 `content`，把协议骨架打坏，
# 代价是**每个请求都坏**，比漏一个罕见载荷形状严重得多。
#
# 所以判据从「要不要扫」翻转成「哪些键是结构键」：这里穷举协议/角色/JSON Schema
# 词汇，命中即豁免；剩下的键才是数据键。新增协议字段时**必须同步加到这里**，
# 否则该字段名会被当数据脱敏（症状：上游报参数非法）。
_MASK_PROTECTED_KEY_NAMES = frozenset(
    set(_MASK_SKIP_SCALAR_KEYS)
    | set(_MASK_SKIP_SUBTREE_KEYS)
    | set(_MASK_SKIP_KEYS)
    | set(_MEDIA_LEAF_KEYS)
    | set(_MASK_CORRELATION_ID_KEYS)
    | set(_MASK_ROLE_TYPE_PARENTS)
    | set(_MASK_PROTOCOL_PARENTS)
    | set(_MASK_PROTOCOL_ID_PARENTS)
    | set(_MASK_BUSINESS_KEYS)
    # 媒体专属键（`file_data` 等）也必须进保护名单：它们不在 `_MASK_SKIP_KEYS`、
    # 也不在 `_MASK_PROTOCOL_PARENTS` 里，曾经被当数据键名脱敏 ——
    # 症状比改坏 base64 更直接：上游收到 `{"{{TERM_xxx}}": "data:…"}`，字段名直接没了。
    | set(_MASK_MEDIA_VALUE_KEYS)
    | {
        # 对话协议骨架
        "role", "type", "content", "contents", "parts", "messages", "message",
        "system", "user", "assistant", "tool", "tools", "function", "functions",
        "prompt", "input", "output", "text", "delta", "choices", "candidates",
        "usage", "error", "code", "status", "version", "headers", "request",
        "response", "metadata", "stream", "stop", "stop_sequences", "logit_bias",
        "response_format", "stream_options", "parallel_tool_calls", "tool_choice",
        "system_instruction", "generationConfig", "safetySettings", "toolConfig",
        "functionDeclarations", "functionCall", "inline_data", "image_url", "source",
        "anthropic_version", "thinking", "signature",
        # JSON Schema 词汇（response_format / format 里可能是整份 schema）
        "schema", "json_schema", "format", "definitions", "$defs", "$ref", "$schema",
        "properties", "required", "items", "enum", "const", "description", "title",
        "additionalProperties", "anyOf", "oneOf", "allOf", "not", "if", "then", "else",
        "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
        "minLength", "maxLength", "minItems", "maxItems", "pattern", "default",
        "examples", "nullable", "strict", "name", "strict_mode",
        # 缓存 / 计费 / 诊断指令
        "cache_control", "ttl", "ephemeral",
        # 对话协议顶级控制参数（涵盖各大模型标准字段，对齐 PROTOCOL_TOP_KEYS）
        # ⚠️ 这一组是**协议骨架**，被改名等于上游 400。别漏 `n`（OpenAI 的
        # `n` = 生成几条候选，单字母键最容易在补白名单时被漏掉）。
        "temperature", "top_p", "top_k", "n", "max_tokens", "max_completion_tokens",
        "max_output_tokens", "presence_penalty", "frequency_penalty", "seed",
        "logprobs", "top_logprobs", "modalities", "audio", "prediction", "store",
        "service_tier", "reasoning", "reasoning_effort", "thinking_budget",
        "betas", "anthropic_beta", "context_management", "mcp_servers", "container",
        "generation_config", "safety_settings", "candidate_count", "systemInstruction",
        "session_id", "request_id", "keep_alive", "options", "api_key", "x_api_key",
        "authorization", "instructions", "tool_config",
        # CCPA / Gemini 协议骨架键（仅保护键名不改写；值脱敏/豁免由 _scope_of_path 与契约表单独控制）
        "thinkingConfig", "includeThoughts", "thinkingLevel", "functionResponse",
        "thoughtSignature", "thought_signature", "thought", "args", "project",
        "requestId", "sessionId", "userAgent", "requestType", "labels",
        "maxOutputTokens", "traceId", "modelVersion", "responseId", "finishReason",
        "usageMetadata", "cachedContentTokenCount", "thoughtsTokenCount",
        "promptTokenCount", "candidatesTokenCount", "totalTokenCount",
        "parametersJsonSchema",
    }
)
# 顶层非对象 JSON 的合成根键：只在 request() 内部存在，发往上游前一定会拆掉。
# 取一个绝不会与真实字段重名、且不落在任何跳过名单里的名字，保证叶子照常被扫描。
_ROOT_WRAP_KEY = "__shield_root__"


# 首个差异字节的扫描上限。超过就不算（记 -1）。
# 实测（二分 + 切片比较，差异位置越靠后越贵）：1MB 14.5ms、8MB 173ms、32MB 约 700ms。
# 这个值只用于「前缀有没有被改动」的诊断，而它在回写分支里**每次都调**
# （与 splice 成不成无关），不值得为它拖慢热路径。
# ⚠️ 别跟着 `_SPLICE_MAX`（8MB）一起放宽（见那里的注释）。
_FIRST_DIFF_MAX = 1 << 20


def _first_diff_byte(a, b):
    """返回 a、b 首个不同字节的下标；一方是另一方前缀时返回较短者的长度。

    只用于诊断（MASK 事件的 first_diff_byte），**不参与任何脱敏决策**。
    用途：判断「命中敏感词时，客户端原始 body 的排版是否被我们的重序列化改掉了」——
    差异位若正好落在第一个被脱敏的值上，说明客户端本来就在发紧凑体，
    当前的回写方式没有额外损失；差异位若远小于它（例如 byte 9 的
    `{"model": ` 空格），说明还有整段前缀被凭空改动，值得考虑字节级替换。

    实现用二分 + 切片相等比较：每次比较是 C 级 memcmp，整体 O(log n) 次，
    避免 Python 逐字节循环在 MB 级请求体上跑到几百毫秒。切片相等性对前缀长度
    单调（长度 m 的公共前缀 ⇒ 所有更短的也相等），所以二分成立。
    """
    if len(a) > _FIRST_DIFF_MAX or len(b) > _FIRST_DIFF_MAX:
        return -1
    n = min(len(a), len(b))
    if n == 0:
        return -1 if len(a) == len(b) else 0
    if a[:n] == b[:n]:
        return -1 if len(a) == len(b) else n
    lo, hi = 0, n - 1
    while lo < hi:
        mid = (lo + hi) // 2
        if a[:mid + 1] == b[:mid + 1]:
            lo = mid + 1
        else:
            hi = mid
    return lo


# 字节级替换的体积与条目上限。超过就退回整棵重序列化。
#
# `_SPLICE_MAX` 取 8MB。早先取 1MB 的注释理由是「省下的前缀对齐收益抵不过 CPU
# 开销」，**实测不成立**——完整路径（`_splice_mask` + 调用方的 `json.loads` 等价校验）
# 对退路 `json.dumps` 的比值：1MB 3.2/2.4ms（1.34x）、8MB 28.0/23.9ms（1.17x），
# 最坏只多 4ms（敏感值 1→64 个耗时只差 2 倍，不是分支数的线性放大）。
# 而 1MB 恰好把**长会话**挡在了外面——那恰恰是上游 Prompt Cache 收益最大的场景，
# 上下文越长，前缀 miss 一次越贵。
#
# ⚠️ 别把它和 `_FIRST_DIFF_MAX`（1MB）联动放宽：后者是每次回写都要算的纯诊断值，
# 耗时随差异位置后移暴涨（1MB/最末 14.5ms、8MB 173ms），跟着放宽等于给热路径加
# 100ms+。后果：>1MB 的请求 splice 生效但 `first_diff_byte` 记 -1，仪表盘
# 「平均首个差异字节」样本数为 0 —— **已知口径，不是 bug**，别重复排查。
#
# `_SPLICE_MAX_FORMS = 128` 是**另一条独立的退回线**：本次请求里被脱敏的**唯一原文**
# 数上限（每个原文按「原字符 / \uXXXX」两种合法 JSON 写法各建一条交替分支，
# 所以 128 个原文 ≈ 256 个分支）。超了 `_splice_mask` 直接返回 None，同样退回整棵
# 重序列化 → 前缀又被改，首个差异位回到 body 开头附近。
#   · 为什么是 128 而不是 64：2026-09-13 在 8MB body 上复测了上限档位——splice 生效
#     的耗时与退路的 `json.dumps` **同价**（32 分支 21ms / 128 分支 23ms / 256 分支
#     27ms vs dumps 22ms），退回并没有省时间，只是白白丢掉前缀保真；而分支数在
#     64→256 区间内几乎不放大耗时（主成本在大 body 扫描本身）。取 128 是让日常长会
#     话（单请求几十个不同敏感值）不再踩线，同时保留体积上限做硬护栏。继续放宽的
#     代价仍是同价的，若未来感知到慢再回来复测档位——只要分支数仍在个位数毫秒级。
#   · 唯一副作用也附带测量过：splice 生效与否不影响脱敏/还原正确性（两端都是同一
#     棵已脱敏树，还原只看占位符→rev 表），只影响发往上游字节的前缀保真。
#   · 诊断方式：这类请求 `body_rewritten=true` 但 `first_diff_byte` **明显早于敏感值
#     在 body 里的真实位置**（客户端用带空格排版时约在 byte 9），而 splice 生效时
#     差异位正好落在敏感值上 —— 两者对照一眼可辨。
_SPLICE_MAX = 8 << 20
_SPLICE_MAX_FORMS = 128


def _splice_mask(raw, masked_root, pairs):
    """把 raw 里被脱敏的原文**就地**换成占位符，保住客户端 body 的原始排版。

    为什么值得多这一条路径：命中敏感词时旧实现用 `json.dumps` 整棵重序列化，
    客户端 body 的排版（冒号后空格、缩进、`1e-05` 这类数字写法）被一并抹掉，
    与客户端原始字节的首个差异位就从「真正的敏感值」前移到 body 开头附近
    （实测一条带空格 + `\\u` 转义的请求：敏感值在 byte 74，差异位却在 byte 9）。
    上游按前缀做的 Prompt Cache 从差异位起整段 miss，中间那 65 个字节被白白改掉。

    做法：对每个被脱敏的原文，按「原字符」与「\\uXXXX」两种合法 JSON 写法各建一条
    替换项，在原始字节上一次性替换 —— 客户端用哪种转义风格，占位符就用哪种写回去。
    不做结构解析，所以不动键名、不动数字字面量、不改排版。

    ⚠️ **正确性不由这个函数保证**：调用方必须校验
    `json.loads(结果) == masked_root`，不过就整条退回 `json.dumps`。
    所以这里可以粗暴 —— 多替换了（命中键名、命中 `_mask_tree` 有意跳过的位置、
    把历史里已有的占位符切碎）都会被等价校验拦下，退回**同一棵已经脱敏的树**。
    因此这条路径在任何情况下都不会放行原文，最差只是回到改动前的行为。

    pairs: {原文: 占位符}。返回替换后的字节；一个都没替换就返回 None。
    """
    if not pairs or not raw or len(raw) > _SPLICE_MAX:
        return None
    table = {}
    for orig, tok in pairs.items():
        if not orig or not tok or orig == tok:
            continue
        for ascii_esc in (False, True):
            lit = json.dumps(orig, ensure_ascii=ascii_esc)[1:-1]
            repl = json.dumps(tok, ensure_ascii=ascii_esc)[1:-1]
            if lit != repl:
                table[lit.encode("utf-8")] = repl.encode("utf-8")
    if not table or len(table) > _SPLICE_MAX_FORMS:
        return None
    # 长 form 优先：正则交替是「首个匹配胜出」，短原文若是长原文的子串，
    # 排在前面就会把长原文切碎。
    forms = sorted(table, key=len, reverse=True)
    pat = re.compile(b"|".join(re.escape(f) for f in forms))
    new, hits = pat.subn(lambda m: table[m.group(0)], raw)
    return new if hits else None


def _mask_hit(obj, sid, flag=None):
    """调 `mask()` 并记录「这个请求体真的被改写过」。

    flag 是调用方传进来的单元素 list（None = 调用方不关心）。用途见
    `_mask_tree` 的调用方：一个敏感词都没命中时**完全不回写**
    `flow.request.content`，让上游收到的字节与客户端发出的逐字节一致。

    为什么非要有这个标记：`json.dumps` 的默认分隔符是 `(", ", ": ")`，
    重序列化会在每个逗号/冒号后插空格；`ensure_ascii` 的取值还会决定非 ASCII
    是写成 `\\u5f20` 还是「张」。哪怕一个敏感词都没命中，这两点也足以让上游
    收到的字节与客户端发出的不同 —— 上游按前缀做 Prompt Cache，前缀一变就
    整段 miss（实测紧凑体 113 字节被改写成 123 字节）。
    """
    out = mask(obj, sid)
    if flag is not None and out != obj:
        flag[0] = True
    return out


def _note_signed_block_skip(sid):
    """记一次「协议不可改写状态未扫描」（本轮计数）。

    豁免是一条**漏检路径**，静默豁免等于用户以为扫了、其实没扫（与 NER 降级
    同一个理由），所以必须计数并随 MASK 事件上报（`signed_blocks_skipped`）。
    批次 3 起计数覆盖契约表里的全部载体（签名块 + 密文句柄），字段名保持不变，
    免得面板与事件库跟着改口径。

    累加在会话上、由 MASK 事件取走并清零，语义是「本次请求」；取不到会话时不记
    （探测/单测路径不能因此抛异常）。
    """
    s = _session_get(sid)
    if isinstance(s, dict):
        s["signed_skipped"] = int(s.get("signed_skipped") or 0) + 1


def _take_signed_skips(sid):
    """取走本轮「协议不可改写状态未扫描」计数并清零（MASK 事件用）。

    与 `_note_signed_block_skip` 成对：一个在 worker 线程累加，一个在事件循环侧
    取走。取走即清零，语义是「本次请求」，不让会话级累计值冒充本轮数字。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0
    return int(s.pop("signed_skipped", 0) or 0)


def _state_carrier_match(obj, key, parent, path, in_business, role):
    """命中的协议不可改写状态载体（或 None），判据见 `protocol_contracts.py`。

    这里是**唯一**的请求侧判据入口：载体表、两种作用域（`block` = 签名覆盖兄弟明文、
    整块只读；`slot` = 自包含密文句柄、只锁该字段）与来源引用都在契约表里，
    本文件不再写第二份（写两份等于给"请求/响应集合漂移"留门）。

    为什么不能退回裸字段名豁免：工具参数里的同名业务字段必须照常扫描（AstrLink
    `continuation_test.go:134` 锁定的反例）；只看块类型不看角色，会让 user 轮、
    `tool_result` 里的同名块整块不受扫描 → 静默漏检。签名/密文缺失或为空的块上游
    无从校验，照常脱敏才不白丢一个漏检面。
    """
    return _contracts.match(obj, key, parent, path, role, in_business)


# ── 定义区（defs）作用域（2026-10-25）──────────────────────────────
#
# 什么属于「定义区」：用户**交给上游按结构读**的东西，不是对模型说的话。
# 包括工具定义（`tools` / `functions` / `functionDeclarations`）、它们的 JSON Schema
# （`parameters` / `input_schema` / `schema` / `json_schema` / `properties` / `definitions` /
# `$defs`）、结构化输出约束（`response_format` / `format`）、以及 Codex 的 grammar。
#
# 为什么必须单独划一个作用域：这里改任何一个字符，上游都会拒——工具名不匹配、
# namespace 字符集不合法、grammar 解析失败、enum 值不在集合里、required 对不上
# properties。而**保护价值为零**：这些位置本来就不载业务正文。
# 实测三条 400 路径见 `tests/test_tool_definition_scope.py` 头部注释。
#
# 但定义区里的**自然语言**（`description` / `title` / `examples`）必须照常扫描——
# 那才是模型读到的文本，也是唯一可能带 PII 的地方。
# 这与 magpie `internal/redact/json.go` 的 `keepIn` 同源：
#   `if under(path, defs) { return key != "description" }`
_DEFINITION_KEYS = frozenset({
    "tools", "tool", "functions", "functionDeclarations", "function_declarations",
    "parameters", "parametersJsonSchema", "input_schema", "schema", "json_schema",
    "definitions", "$defs", "response_format", "format", "toolConfig", "tool_config",
    "generationConfig", "generation_config", "responseSchema", "responseJsonSchema",
})
# 定义区里该被扫描的键（用户填的**取值**与自然语言）。其余一律原样上行。
#
# 为什么 enum / const / default 算「取值」而不是「结构」：它们是用户写的业务数据
# （`{"owner": {"enum": ["张三"]}}` / `{"host": {"default": "100.118.x.x"}}`），
# 不是上游按语法校验的东西。`tests/test_regressions.py` 的 RequestCoverageTests
# 把这两类当成审计验收点锁死（实测：豁免掉它们就是真实 PII 明文出网）。
#
# 反向：工具名 / namespace / pattern / properties 键名 / required / grammar / type
# 必须豁免——改写它们只会让上游拒请求（400），保护价值为零。
# 这条边界与 magpie `keepIn` 的「defs 里只扫 description」不同：magpie 把 enum 也
# 当结构。我们的口径更严（多扫 enum/default/const），因为本产品的审计验收点要求它。
_DEFINITION_TEXT_KEYS = frozenset({
    "description", "title", "examples", "example",
    "enum", "const", "default",
})


def _note_media_skip(sid, kind):
    """记一次「媒体/内联二进制整块未扫描」（本轮计数，按原因码分开）。

    与 `_note_signed_block_skip` 同一纪律：豁免是**漏检路径**，静默豁免等于用户
    以为扫了、其实没扫。累加在会话上、由 MASK 事件取走并清零，语义是「本次请求」。
    """
    s = _session_get(sid)
    if isinstance(s, dict):
        s["media_skipped"] = int(s.get("media_skipped") or 0) + 1


def _take_media_skips(sid):
    """取走本轮媒体豁免计数并清零（请求级语义）。"""
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0
    return int(s.pop("media_skipped", 0) or 0)


# ---------------------------------------------------------------------------
# 图片 OCR 脱敏（多模态）：媒体 data URL 的像素级脱敏
# ---------------------------------------------------------------------------

# 单请求图片总预算（秒）：一次请求里的**所有**图片共用这一个 deadline。
#
# 为什么是 60s（2026-11-05 实测重定）：
#   · 普通网页/IDE 截图（1440×1000、39 个文本块）det+rec 约 2.5s，5 块的小图 1.2s；
#   · 密集表格图（`scripts/eval_ocr.py` 的 dense_table 用例，10 个实体）单张 **10.1s**，
#     同一批用例 P95 = 4.4s；
#   · 实际请求里 3 张图的 `mask_ms` 落在 23.8~25.5s（含文本脱敏）。
# 旧值 25s 已经**没有余量**——同一张图 10:04 刚好过、10:05 就 ocr_timeout，
# 客户端重试 5 次全灭（8 分 44 秒）。60s 能覆盖「3 张密集图（30s）+ 图片复认 +
# 大 payload 文本脱敏」，仍远低于 `_ENGINE_DEADLINE_S`（120s）端到端预算。
#
# ⚠️ 60s 对**长图切片**仍不够（2026-12-09 真机 503 事故）：`ocr_engine._tile_ranges`
# 按 `TILE_HEIGHT=1600` 切图，一张 9600px 高的整屏截图 = 7 片，而密集图单片实测
# 10.1s → 7×10s = 70s > 60s，必然 `ocr_timeout` 并 fail-closed 回 503。
# 客户端（Pi）会连着重试 6 次全灭，用户看到的是「网关一直报错」。
# 现改为**按切片数自适应**：基础 60s + 每片 12s（单片实测上限 10.1s 留 20% 余量），
# 上限钉在引擎端到端预算的 80%（120s × 0.8 = 96s）——不能吃满 120s，
# 否则图片脱敏刚跑完就撞上引擎 deadline，反而把“快跑完了”变成必然超时。
# 超预算仍阻断："剩下的图没扫过就上行"比失败更糟（AGENTS §3.2 fail-closed）。
_VISION_BUDGET_S = 60.0
# 每多一片长图切片追加的预算（单片实测上限 10.1s，留 20% 余量）
_VISION_BUDGET_PER_TILE_S = 12.0
# 图片预算硬上限：引擎端到端预算（`_ENGINE_DEADLINE_S` = 120s）的 80%
_VISION_BUDGET_MAX_S = 96.0
# 预算预扫上限：最多看前 8 张图、每张只解码前 256KB base64（足够拿文件头尺寸）
_VISION_PRESCAN_MAX = 8
_VISION_PRESCAN_B64_MAX = 256 * 1024
# 预算放 thread-local 而不是会话：会话是**跨请求**的长生命周期对象，写进去会让
# 下一个请求继承一个快过期的 deadline（表现为“什么都没干就超预算”）。
_VISION_TLS = threading.local()
_VISION_SHIM = None


def _vision_budget_for(tiles):
    """按长图切片数派生本请求的图片预算（秒）。

    `tiles` 是该请求里所有图片的切片总数（短图算 1 片）。未知时传 1。

    为什么需要自适应：`ocr_engine` 的切片数是**乘性**开销（每片独立跑 det+rec），
    而旧的固定 60s 是照“3 张短图”定的。长截图一进来就必然超时，而超时走的是
    fail-closed 阻断（503），用户体感就是“网关坏了”。按片数放大能同时满足
    两个约束：短图仍拿 60s（不多等），长图拿到与其工作量匹配的预算。

    夹紧到 `_VISION_BUDGET_MAX_S`：给再多也没意义——引擎端到端 deadline 到点
    会先杀掉整个请求，那比 ocr_timeout 更难归因。
    """
    try:
        n = max(1, int(tiles or 1))
    except (TypeError, ValueError):
        n = 1
    budget = _VISION_BUDGET_S + _VISION_BUDGET_PER_TILE_S * max(0, n - 1)
    return min(budget, _VISION_BUDGET_MAX_S)


def _estimate_vision_tiles(body):
    """预估请求体内所有图片的 OCR 切片总数（用于派生图片预算）。

    为什么要预扫一遍：图片预算必须在 `_mask_tree` **开始前**定好（depth==0 只一次），
    而那时还没走到图片叶子。不预扫就只能用固定值，回到“长图必然超时”。

    代价：只读文件头拿尺寸（`Image.open` 不 `load()`），不解码像素。实测一张 8MB
    图片 open 约 1~3ms；按 `_VISION_PRESCAN_MAX` 封顶最多 8 张，最坏 <25ms，
    而图片脱敏本身是秒级——预扫不是热路径。

    任何异常一律返回 1（等于旧行为）：预算估算错只会让预算偏小，而预算偏小
    在超时时会 fail-closed 阻断（与旧行为一致），不会造成漏扫。
    """
    try:
        urls = []
        _collect_binary_data_urls(body, urls, limit=_VISION_PRESCAN_MAX)
        if not urls:
            return 1
        try:
            from PIL import Image
        except Exception:
            return len(urls)
        import io as _io
        import base64 as _b64
        total = 0
        for v in urls:
            try:
                m = _DATA_URL_MIME_RX.match(v)
                if not m:
                    total += 1
                    continue
                payload = v.split(",", 1)[1] if "," in v else ""
                raw = _b64.b64decode(payload[: _VISION_PRESCAN_B64_MAX], validate=False)
                with Image.open(_io.BytesIO(raw)) as img:
                    w, h = img.size
                # 与 `ocr_engine._tile_ranges` 同口径：仅当高>宽且超过 TILE_HEIGHT 才切
                try:
                    import ocr_engine as _oe
                    th, ov, mt = _oe.TILE_HEIGHT, _oe.TILE_OVERLAP, _oe.MAX_TILES
                except Exception:
                    th, ov, mt = 1600, 120, 16
                if h > th and h >= w:
                    step = th - ov
                    total += min(mt, max(1, (h - th) // step + 2))
                else:
                    total += 1
            except Exception:
                total += 1
        return max(1, total)
    except Exception:
        return 1


def _collect_binary_data_urls(obj, out, limit=8, depth=0):
    """按文档序收集二进制 data URL（预算预扫专用）。"""
    if depth > _MASK_MAX_DEPTH or len(out) >= limit:
        return
    if isinstance(obj, str):
        if len(out) < limit and obj[:5].lower() == "data:" and _is_binary_data_url(obj):
            out.append(obj)
        return
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_binary_data_urls(v, out, limit, depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_binary_data_urls(v, out, limit, depth + 1)


class _VisionBlocked(Exception):
    """图片未能完成本机扫描（OCR 未就绪 / 超时 / 输出截断 / 太大 / 格式不支持）。

    抛出即走既有的 fail-closed 通道：代理链路回 503 `mask_pipeline_failed`
    （`msg` 带上具体原因），扩展链路回 503 + `blocking`。
    绝不允许“扫不了就把原图放行”——那是本功能唯一不能让步的一条。
    """

    def __init__(self, reason):
        self.reason = str(reason or "vision_error")
        super().__init__("vision:" + self.reason)


class _VisionMaskerShim:
    """`visual_redactor` 只需要一个 `mask_body(text, sid)`，不必拿到整个模块对象。"""

    @staticmethod
    def mask_body(text, sid):
        return mask_body(text, sid)


def _vision_mask_media(value, sid):
    """媒体 data URL 里的图片 → 本机 OCR + 物理打码。

    返回 `(新值, 状态)`，状态只有三种：
      - `"masked"`：已打码，调用方用新值替换叶子并回写请求体；
      - `"clean"`：扫过了但没敏感信息，调用方**保持原值**（且不应计“豁免”）；
      - `"not_applicable"`：不是本能力管的载体（音视频/Office/PDF/percent-encoded），
        调用方继续走原有豁免逻辑。

    **扫描失败抛 `_VisionBlocked`**（fail-closed）——绝不返回“保持原值”，
    否则调用方会把没扫过的图当成已处理。
    """
    global _VISION_SHIM
    try:
        import visual_redactor as vr
    except Exception:
        raise _VisionBlocked("visual_redactor_unavailable")
    if _VISION_SHIM is None:
        _VISION_SHIM = _VisionMaskerShim()
    deadline = getattr(_VISION_TLS, "deadline", None)
    if deadline is None:
        # 兜底：thread-local 未初始化（直接调用本函数 / 单测路径）。
        # 这里也按**本张图**的切片数派生，而不是固定 60s —— 否则绕过 `_mask_tree`
        # 的调用点（如扩展链路直接处理单图）仍会在长图上超时。
        deadline = time.monotonic() + _vision_budget_for(
            _estimate_vision_tiles({"u": value}))
    vstats = {}
    _v_t0 = time.perf_counter()
    try:
        out, hits, status = vr.mask_data_url(
            value, sid, _VISION_SHIM, deadline=deadline, stats_out=vstats,
            # 定位失败（已判定敏感、框不准）→ 按失败块外扩遮盖（2026-12-22 起不再整图涂灰），不阻断。
            # 这类失败在深色背景截图（终端/IDE 深色主题）上极常见：OCR 把占位符后缀
            # 读错一位就判复认失败，实测 6 分钟 14 次 503，用户以为是“网关坏了”。
            allow_cover=True,
            cover_on_scan_fail=vr.cover_on_scan_fail())
    except _VisionBlocked:
        raise
    except Exception:
        raise _VisionBlocked("vision_error")
    _v_ms = (time.perf_counter() - _v_t0) * 1000.0
    if status == vr.ST_CLEAN:
        return value, "clean"
    if status == vr.ST_NOT_APPLICABLE:
        return value, "not_applicable"
    # 成功判定必须走 `is_ok_status`，不能只认 ST_MASKED。
    # 兜底遮盖（`full_cover_unlocalized`，2026-12-22 起为失败块外扩遮盖）返回的是**已经涂好的新图**：
    # 安全目标已达成，语义上就是成功。旧实现只认 ST_MASKED、其余一律
    # `raise _VisionBlocked(status)`，于是 2026-11-03「定位失败改整图遮盖」这条修复
    # 在代理链路上等于没生效——图已经涂了，请求仍被 503 打死（实测 2026-11-05
    # 10:06 / 10:08 / 10:09 / 10:10 / 10:11 连续 5 次
    # `vision:full_cover_unlocalized`，用户看到的是「网关坏了」）。
    # 判据用 is_ok_status 而不是白名单：将来新增「已处理」状态时不会再被静默判失败。
    # @guard G501 已遮盖（COVER）是成功路径，不得当失败招 _VisionBlocked
    if vr.is_ok_status(status):
        _note_vision_mask(sid, hits, vstats.get("verified", 0),
                          vstats.get("line_fallback", 0),
                          covered=status in (vr.ST_COVER_UNLOCALIZED, vr.ST_COVER_UNSUPPORTED),
                          ms=_v_ms,
                          degraded_tiles=int(vstats.get("degraded_tiles") or 0),
                          placeholder=(status == vr.ST_PLACEHOLDER))
        return out, "masked"
    # @guard G502 非 OK 状态必须阻断（fail-closed，不得改成原图上行）
    raise _VisionBlocked(status)


def _note_vision_mask(sid, hits=1, verified=0, line_fallback=0, covered=False, ms=0.0,
                      degraded_tiles=0, placeholder=False):
    """记一次「图片像素已被打码」（本轮计数）。

    它既不是豁免（图确实被扫了）也不是占位符命中，所以单独计，并在 MASK 事件里
    以 `vision_masked` 暴露——否则用户在统计里看到 hits=0，会以为这张图没被处理。

    `covered`：这张图走了**兜底遮盖**（定位不全但已确认敏感；2026-12-22 起只遮失败块），不是精确打码；
    `degraded_tiles`：这张图有几个条带**没扫成**、只做了条带遮盖（2026-12-15 新增）；
    `placeholder`：这张图被换成了"已省略"说明图（彻底失败）；
    `ms`：这张图的耗时。几项都进 MASK 事件，否则下次「图片请求为什么 503」
    只能靠 `mask_ms` 总量倒推（2026-11-05 排查就卡在这一步）。
    """
    s = _session_get(sid)
    if isinstance(s, dict):
        s["vision_masked"] = int(s.get("vision_masked") or 0) + max(1, int(hits or 1))
        s["vision_verified"] = int(s.get("vision_verified") or 0) + max(0, int(verified or 0))
        s["vision_lines_masked"] = int(s.get("vision_lines_masked") or 0) + max(0, int(line_fallback or 0))
        if covered:
            s["vision_covered"] = int(s.get("vision_covered") or 0) + 1
        if degraded_tiles:
            s["vision_degraded_tiles"] = int(s.get("vision_degraded_tiles") or 0) + int(degraded_tiles)
        if placeholder:
            s["vision_placeholder"] = int(s.get("vision_placeholder") or 0) + 1
        if ms and ms > 0:
            s["vision_ms"] = float(s.get("vision_ms") or 0.0) + float(ms)


def _take_vision_masks(sid):
    """取走本轮图片打码计数，返回 `(masked, verified, lines, covered, ms, tiles, placeholder)`。"""
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0, 0, 0, 0, 0.0, 0, 0
    return (int(s.pop("vision_masked", 0) or 0),
            int(s.pop("vision_verified", 0) or 0),
            int(s.pop("vision_lines_masked", 0) or 0),
            int(s.pop("vision_covered", 0) or 0),
            round(float(s.pop("vision_ms", 0.0) or 0.0), 1),
            int(s.pop("vision_degraded_tiles", 0) or 0),
            int(s.pop("vision_placeholder", 0) or 0))


def _note_definition_skip(sid):
    """记一次「定义区字符串未扫描」（本轮计数）。

    与 `_note_signed_block_skip` 同一纪律：豁免是**漏检路径**，静默豁免等于用户
    以为扫了、其实没扫。计数累加在会话上、由 MASK 事件取走并清零，语义是
    「本次请求」；取不到会话时不记（探测/单测路径不能因此抛异常）。
    """
    s = _session_get(sid)
    if isinstance(s, dict):
        s["definition_skipped"] = int(s.get("definition_skipped") or 0) + 1


def _note_exempt_block(sid, text):
    """记录一段「按协议契约整块不扫描、将原样上行」的文本（供出口复检剔除）。

    为什么必须有（2026-10-25 复核发现的 P1）：签名思考块（`thinking` + `signature`
    / `redacted_thinking`）在 `_mask_tree` 里是 `return obj` **整块原样上行** ——
    这是被接受的取舍（计数进 `signed_blocks_skipped`）。但出口复检拿会话 `fwd`
    当 needle 扫整包字节，只要同一值在**别处**被遮过（当前 user message / 历史
    普通消息），复检就会在这个豁免块里精确命中 → 503 打断合法请求。

    而客户端回放 thinking 时，思考正文里复述用户原文（姓名/邮箱/电话）是**多轮
    会话必然出现**的形态。两套机制必须同口径：豁免区不做泄漏判定。

    有界：只留本轮、最多 `_EXEMPT_BLOCKS_MAX` 段、每段截断（复检用不到全文）。
    """
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict) or not isinstance(text, str) or not text:
        return
    lst = s.setdefault("exempt_blocks", [])
    if len(lst) < _EXEMPT_BLOCKS_MAX:
        lst.append(text[:_EXEMPT_BLOCKS_MAX_CHARS])


# 单轮最多记几段豁免块、每段最多留多少字符（复检只需能定位「这段不该判泄漏」）
_EXEMPT_BLOCKS_MAX = 64
_EXEMPT_BLOCKS_MAX_CHARS = 8192


def _take_exempt_blocks(sid):
    """取走本轮的豁免块文本并清零（**请求级**语义）。"""
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return []
    return s.pop("exempt_blocks", []) or []


def _take_definition_skips(sid):
    """取走本轮「定义区字符串未扫描」计数并清零（MASK 事件用）。"""
    s = _session_get(sid) if sid else None
    if not isinstance(s, dict):
        return 0
    return int(s.pop("definition_skipped", 0) or 0)


def _leaf_exempt(key, parent, in_business, ccpa=False):
    """叶子（字符串 / 数值）是否落在「协议位置」从而豁免扫描。

    抽成独立函数是因为 str 与数值两个分支必须用**同一套**判据：数值型漏检
    （审计 B2）的根因之一就是数值分支压根没有判据、直接 `return obj`。

    判据细节（按优先级）：
    - 工具调用关联 ID：**不分业务区，一律豁免**。它是上游生成的不透明句柄
      （call_abc123），客户端要拿它把工具结果回连到上一轮函数调用。脱敏它必然断链，
      而且保护不了任何东西——里面没有用户原文，有也是上游必须逐字匹配的那份。
      所以这条判定必须在 in_business 之前。
      提前的原因（2026-08-17 外部审计）：OpenAI Responses API 把协议信封放进
      input[] 里 —— {"input":[{"type":"function_call_output","call_id":...}]}。
      而 input 是业务区容器，`if not in_business` 那一大块整个不进，
      于是 call_id 被当普通文本脱敏：call_ACME_9x → call_{{CUSTOMER_ed24da}}_9x。
      Chat Completions 的 tool_call_id 在 messages[] 里（非业务区）所以一直没事，
      两边行为不一致纯属遗漏，不是设计。
    - 业务区内一律不豁免（见 `_mask_tree` 的说明）。
    - 业务区外按「完整路径 + 协议位置」判定，禁止裸字段名豁免。
      只列关联 ID，不含 name/url/id 等——那些在业务对象里确实可能载有原文
      （customer.id、正文里的 url），维持按位置判定。
    """
    if key in _MASK_CORRELATION_ID_KEYS:
        return True
    if in_business:
        return False
    # CCPA 顶层与 request 容器级控制/路由元字段（绝不放行业务区内的同名字段）
    if ccpa and ((parent is None and key in ("project", "requestId", "userAgent", "requestType")) or (
        parent == "request" and key == "sessionId"
    )):
        return True
    if key in _MASK_SKIP_SCALAR_KEYS:
        return True
    if key in ("role", "type") and (parent is None or parent in _MASK_ROLE_TYPE_PARENTS):
        return True
    if key in _MASK_SKIP_KEYS:
        # 协议位置判定（业务区内不豁免）：
        # - name / namespace：仅工具定义/调用位置（`tools[].function.name` /
        #   `tool_use.name` / `input[].name`）。2026-10-25 修 D1 时加宽过，但**不能**
        #   靠 `_MASK_PROTOCOL_PARENTS` 一个集合撑到底：`content` 现在也在里面，
        #   拿它当父键会把 `tool_result.content[].data` 这类真业务载荷一并豁免。
        # - id：仅协议容器（messages/content/tool_calls/response/output 等）的关联 ID。
        # 注：媒体叶子值（`url`/`data`/`fileUri`/`b64Json` 等）统一交由 `_media_value_exempt`
        # 按真实 URL/二进制 Base64/MIME 形态校验，不在 `_leaf_exempt` 盲目跳过。
        if key in ("name", "namespace") and parent not in _MASK_PROTOCOL_PARENTS:
            return False
        if key == "id" and parent not in _MASK_PROTOCOL_ID_PARENTS:
            return False
        return True
    return False


def _scope_of_path(path):
    """当前位置的作用域：`business` / `definition` / `protocol`。

    三个作用域互斥，判定规则是**看谁先出现**：

      · `business`：路径里先出现的是业务容器键（`input` / `arguments` / `parameters` …）
        且它的下一段不是数组下标。工具参数里的敏感值必须无条件扫描。
      · `definition`：路径里先出现的是定义区键（`tools` / `parameters` / `schema` …）。
        上游按结构读，只扫自然语言（`_DEFINITION_TEXT_KEYS`）。
      · `protocol`：两者都没有。按原来的 `_leaf_exempt` 判据（协议位置豁免）。

    为什么必须按「谁先出现」而不是「是否包含」：`parameters` 这一个键名在两条
    协议里意思相反——

      · `tools[0].function.parameters` → JSON Schema 定义（上游按结构读）
      · `tool_use.input` 里若有个叫 `parameters` 的字段 → 工具自己的参数（业务数据）

    同理 `input`：Anthropic 的 `tool_use.input` 是参数对象（业务），
    OpenAI Responses 的 `input[]` 是协议信封数组（`{type, name, arguments, call_id}`）。
    后者里的 `name` / `namespace` 是上游逐字匹配的工具标识，改写就 400。

    2026-10-25 实测（`tests/test_tool_definition_scope.py`）：不区分这两者时，
    Responses 的 `input[0].name` / `input[0].namespace` 被改写、
    `tools[0].parameters.properties` 的键名被改写，两者都是确定的 400 路径。
    """
    prev_str = None
    for i, k in enumerate(path):
        if not isinstance(k, str):
            continue
        is_array_next = (i + 1 < len(path)) and isinstance(path[i + 1], int)
        # Gemini / CCPA 工具调用与结果业务区二元组：
        # `functionCall.args` 必须进 business 避免内嵌 labels/sessionId/model 等被豁免；
        # `functionResponse.response` 必须进 business 且绝不能把裸 `"response"` 加进全局业务键（防误伤外层信封）。
        if (prev_str == "functionCall" and k == "args") or (prev_str == "functionResponse" and k == "response"):
            return "business"
        if k in _DEFINITION_KEYS:
            return "definition"
        if k in _MASK_BUSINESS_KEYS:
            # 下一段是数组下标 → 数组信封（Responses `input[]`），不是参数对象
            if is_array_next:
                prev_str = k
                continue
            return "business"
        prev_str = k
    return "protocol"


def _mask_tree(obj, sid, key=None, parent=None, path=(), depth=0, flag=None, role=None, ccpa=False,
               media_mime=None, source_type=None):
    """递归脱敏 JSON 里的字符串叶子（完整路径判定 + 业务区强制扫描）。

    只处理 message.content 会整片漏掉多轮历史里的
    tool_calls[].function.arguments、Anthropic tool_use.input、tool_result.content —
    这些位置常年携带上一轮的真实值，是最容易被绕过的泄漏面。
    JSON 深度超过上限不再静默原文放行：抛异常走 fail-closed 阻断（fail-closed 关闭时
    记 ERR 跳过），杜绝"深到扫不到就直出"的泄漏路径。

    flag：可选单元素 list，任一叶子真的被替换过就置 True（见 `_mask_hit`）。
    调用方靠它决定「要不要回写请求体」——没命中就一个字都不改，保住上游前缀缓存。

    path：自根向下的真实路径，**数组下标也进 path**（契约表的"真实数组"判据要区分
    "数组元素"与"同名对象字段"）。注意两条入口的起点不同：整包入口从 `path=()` 递归，
    生产代理链路按顶层键逐个调用时也把该键放入 `path`，与整包入口保持相同作用域。

    role：当前所在 message 的角色（字符串），由 dict 分支向下传递。只服务于
    契约表的角色判据；旧调用方不传＝None，行为与之前一致。
    """
    control = getattr(_MASK_WORK_CONTEXT, "control", None)
    if control is not None:
        _check_mask_work(*control)
    if depth == 0 and VISION_OCR_ENABLED:
        # 每次请求的图片预算从这里开始算（thread-local）：顶层调用恰好一次/请求，
        # 而递归子层不能重置它（否则一张图就把预算刷新一次，等于无预算）。
        #
        # 预算按**实际切片数**派生（2026-12-09 修 503）：长截图会被 `ocr_engine`
        # 切成多片（9600px 高 = 7 片），而旧固定 60s 是照“3 张短图”定的，
        # 7×10s 必然超时 → fail-closed 503，客户端连着重试全灭。
        _VISION_TLS.deadline = time.monotonic() + _vision_budget_for(
            _estimate_vision_tiles(obj))
    if depth > _MASK_MAX_DEPTH:
        raise ValueError("json_depth_exceeded: 请求嵌套超过脱敏递归上限，拒绝透传")
    if depth == 0 and key is None:
        ccpa = _is_ccpa_request_envelope(obj)
    _scope = _scope_of_path(path)
    in_business = _scope == "business"
    in_definition = _scope == "definition"
    if isinstance(obj, str):
        # 图片 OCR 脱敏（默认关）：必须排在 `_leaf_exempt` **之前**。
        # 因为嵌套形态 `{"image_url": {"url": "data:image/..."}}` 的叶子键是 `url`，
        # 会被“协议位置”豁免直接放行，根本走不到下面的媒体豁免分支——
        # 而 OpenAI / Anthropic 发的图片恰好全是这种嵌套形态，排错位置等于没做。
        if VISION_OCR_ENABLED and _is_binary_data_url(obj) and (
                key in _MASK_MEDIA_VALUE_KEYS or parent in _MASK_MEDIA_PARENTS):
            _vision_value, _vision_status = _vision_mask_media(obj, sid)
            if _vision_status == "masked":
                if flag is not None:
                    flag[0] = True      # 树变了，必须让调用方回写请求体
                return _vision_value
            if _vision_status == "clean":
                return obj              # 扫过了、干净：零触碰，也不计豁免
            # not_applicable → 落到下面的既有豁免逻辑（计数 + 原样返回）
        elif (VISION_OCR_ENABLED and key == "data"
              and parent in ("inlineData", "inline_data", "source")
              and source_type != "text"
              and not _is_textish_mime(media_mime)
              and _is_likely_base64_media(obj)):
            _inline_mime = _inline_image_mime(obj, media_mime)
            if _inline_mime:
                _vision_value, _vision_status = _vision_mask_media(
                    "data:%s;base64,%s" % (_inline_mime, obj), sid)
                if _vision_status == "masked" and "," in _vision_value:
                    if flag is not None:
                        flag[0] = True
                    if _vision_value.startswith("data:") and ";" in _vision_value:
                        _VISION_TLS.inline_out_mime = _vision_value[5:_vision_value.index(";")].lower()
                    return _vision_value.split(",", 1)[1]
                if _vision_status == "clean":
                    return obj
        # 定义区里只有自然语言该扫（`_DEFINITION_TEXT_KEYS`），其余原样上行：
        # 工具名 / namespace / pattern / enum / required / properties 键名 / grammar
        # 改写任何一处都只会让上游拒请求，保护价值为零。
        if in_definition and key not in _DEFINITION_TEXT_KEYS:
            _note_definition_skip(sid)
            return obj
        # 业务区（tool_use.input / function.arguments 等参数容器）内一律扫描：
        # 不应用任何全局字段名豁免——input 里的 type/role/model/id 都可能是业务数据
        # （审计实测：input.type 放手机号曾原文上行）。只有业务区外的协议位置才跳过。
        # 判据抽到 `_leaf_exempt`：数值分支必须用同一套，否则两边行为会漂。
        if _leaf_exempt(key, parent, in_business, ccpa):
            return obj
        # 媒体/内联二进制豁免（2026-10-29）：必须在 `_mask_hit` 之前，否则整段
        # base64 会被规则与自定义词扫到、改坏后上游解码失败（详见函数 docstring）。
        # 图片（二进制 data URL）已在上面被 OCR 脱敏分支拦截过，这里只剩媒体的
        # http(s) 地址与音视频/PDF 这类非本能力载体。
        _media_kind = _media_value_exempt(
            key, obj, parent=parent, in_business=in_business,
            media_mime=media_mime, source_type=source_type)
        if _media_kind:
            _note_media_skip(sid, _media_kind)
            return obj
        return _mask_hit(obj, sid, flag)
    # bool 是 int 的子类，必须先判掉：否则 True/False 会被 str() 成 "True"/"False"
    # 送去过规则（虽然默认词表不会命中，但自定义词表里加个 "True" 就会）。
    if isinstance(obj, bool) or obj is None:
        return obj
    if isinstance(obj, (int, float)):
        # 数值型标量（审计 B2 阻断项）。规则全是文本正则，而旧实现到这里直接
        # `return obj` —— 于是 {"phone": 手机号} 这种形态**既不命中也不抛异常**，
        # changed 保持 False → 零改写分支把客户端原始字节原样放行，明文出网；
        # 而 fail-closed 只兜异常，兜不住「静默判定为无需改写」。
        # 修法：取字符串形态过一遍规则，命中才把整个值换成占位符（类型由 number
        # 变 string，上游读到的就是占位符，与字符串形态的脱敏结果一致）。
        # 定义区的数值分支必须与字符串分支**同判据**（2026-10-25 复核发现的 P1）：
        # 字符串分支只豁免 `_DEFINITION_TEXT_KEYS` 之外的键（`enum`/`const`/`default`
        # 照扫），数值分支却曾 `in_definition` 一刀切返回 —— 于是
        # `{"host": {"default": "100.118.x.x"}}`（字符串）被遮、
        # `{"host": {"default": 10011800000}}`（JSON number）原样上行。
        # 那是本文件自己的注释明令禁止的口径（enum/const/default 是**取值**不是结构）。
        if (key in _MASK_SKIP_NUMERIC_KEYS
                or (in_definition and key not in _DEFINITION_TEXT_KEYS)
                or _leaf_exempt(key, parent, in_business, ccpa)):
            return obj
        s = repr(obj) if isinstance(obj, float) else str(obj)
        out = mask(s, sid)
        if out != s:
            if flag is not None:
                flag[0] = True
            return out
        return obj
    if isinstance(obj, list):
        # CCPA safetySettings/safety_settings 在协议根/request 层是 JSON 数组，需在 list 分支按位置整体豁免
        if not in_business and key in ("safetySettings", "safety_settings") and parent in (None, "request"):
            return obj
        # 数组下标必须进 path：契约表的"真实数组"判据要区分「数组元素」与
        # 「同名对象字段」（Responses 的 `input[]` vs 工具参数里的 `input` 对象）。
        return [_mask_tree(v, sid, key, parent, path + (i,), depth + 1, flag, role, ccpa)
                for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        # 定义区的**键名**一律不脱敏（`properties` 的键就是参数名，改了模型填不上参）。
        # 与上面的定义区作用域同一理由，只是作用在 dict 分支。
        if in_definition:
            return {k: _mask_tree(v, sid, k, key, path + (k,), depth + 1, flag, role, ccpa)
                    for k, v in obj.items()}
        # 协议元数据对象整棵跳过。必须放在 dict 分支——str 分支的
        # _MASK_SKIP_SCALAR_KEYS 对对象值无效（见该集合上方的注释）。
        # Labels are user data; generation settings retain structure but scan schema values.
        if not in_business and key in _MASK_SKIP_SUBTREE_KEYS:
            return obj
        # 协议不可改写状态（契约表）：`block` 作用域整块只读（正文与签名必须原样上行，
        # 改任一侧都让上游校验失败）；`slot` 作用域只锁住密文字段，兄弟字段照常扫描。
        # 必须在 dict 分支（`_MASK_SKIP_SCALAR_KEYS` 对对象值无效）。
        carrier = _state_carrier_match(obj, key, parent, path, in_business, role)
        locked = frozenset()
        if carrier is not None:
            _note_signed_block_skip(sid)
            if carrier.scope == "block":
                # 整块原样上行：把它的文本内容记下来，出口复检据此剔除
                # （否则复检会在这个豁免块里命中别处登记过的原文 → 503 打断合法请求）
                try:
                    _note_exempt_block(sid, json.dumps(obj, ensure_ascii=False))
                except Exception:
                    pass
                return obj
            locked = _contracts.protected_fields(carrier, obj)
        # 键名脱敏（2026-09 起，审计 B2）。旧实现是「键名一律不脱敏」，理由是
        # 键名承载结构语义、自定义短词误命中会把协议骨架打坏。这个顾虑成立，
        # 但它同时让 {"手机号": "safe"} 这种 PII-as-key 形态整条明文上行。
        #
        # 现在的判据翻转成**结构键白名单**：`_MASK_PROTECTED_KEY_NAMES` 内的键永不
        # 脱敏，集合外一律当数据键扫描。于是「用户加个 con 命中 content」这类误伤
        # 被白名单挡住，而手机号/身份证当键名时能被打上。
        # 注意 path 仍用**原键** k 推进：in_business 判定必须看客户端真实的键名，
        # 用脱敏后的占位符去判会让下游整棵子树丢失业务区语义。
        masked_obj = {}
        # 角色下传：契约表的角色判据要看「所在 message 的 role」，而 role 是 message
        # 的兄弟字段，只能在往下递归时带上下文（见 `_state_carrier_match`）。
        branch_role = obj.get("role") if isinstance(obj.get("role"), str) else role
        _inline_mime_key = next(
            (mk for mk in ("mimeType", "mime_type", "media_type", "mediaType")
             if isinstance(obj.get(mk), str) and obj.get(mk)),
            None,
        ) if key in ("inlineData", "inline_data", "source") else None
        _inline_out_mime = ""
        for k, v in obj.items():
            if k in locked:
                # 不可改写字段原样保留（键名也不动）：签名/密文串被改写就等于把状态打烂。
                masked_obj[k] = v
                continue
            new_key = k
            if isinstance(k, str) and k not in _MASK_PROTECTED_KEY_NAMES:
                masked_key = mask(k, sid)
                if masked_key != k:
                    new_key = masked_key
                    if flag is not None:
                        flag[0] = True
            _child_mime = (
                obj.get("mimeType") or obj.get("mime_type")
                or obj.get("media_type") or obj.get("mediaType")
            ) if (k == "data" and key in ("inlineData", "inline_data", "fileData", "file_data", "source")) else None
            _child_src_type = (
                obj.get("type")
                if (k == "data" and key == "source" and isinstance(obj.get("type"), str))
                else None
            )
            if k == "data" and key in ("inlineData", "inline_data", "source"):
                _VISION_TLS.inline_out_mime = ""
            masked_obj[new_key] = _mask_tree(
                v, sid, k, key, path + (k,), depth + 1, flag,
                branch_role, ccpa, media_mime=_child_mime, source_type=_child_src_type)
            if k == "data" and key in ("inlineData", "inline_data", "source"):
                _inline_out_mime = getattr(_VISION_TLS, "inline_out_mime", "") or ""
                _VISION_TLS.inline_out_mime = ""
        if _inline_out_mime and _inline_mime_key and _inline_mime_key in masked_obj:
            if str(masked_obj[_inline_mime_key]).split(";", 1)[0].strip().lower() != _inline_out_mime:
                masked_obj[_inline_mime_key] = _inline_out_mime
                if flag is not None:
                    flag[0] = True
        return masked_obj
    return obj


def _seed_known(text, sid):
    """把请求里出现的、属于复用表的历史占位符登记进本会话 rev。

    客户端历史里带上来的上一轮占位符，本轮响应若被模型复述，仍能正确还原。
    """
    s = _session_get(sid)
    if not s or not text:
        return
    tokens = set(_PLACEHOLDER_RX.findall(text))
    if not tokens:
        return
    need_db_sync = False
    with _STATE_LOCK:
        tbl_rev = _tables().rev
        for token in tokens:
            if token not in s["rev"] and token not in tbl_rev:
                need_db_sync = True
                break
    if need_db_sync:
        _sync_recent_from_db_if_needed()
    for token in tokens:
        # B-1a ③：`in` 判断与写入是两步，多个 worker 同时处理同一会话时会重复写
        # （本身幂等，但 `_touch_recent` 的续期与 `_RECENT_*` 的淘汰语义要一致）。
        with _STATE_LOCK:
            if token in s["rev"]:
                continue
            recent = _tables().rev.get(token)
            if recent and time.time() - recent[2] <= _recent_ttl():
                s["rev"][token] = recent[0]
                _touch_recent(token, recent[0])


# ===================== 浏览器扩展桥接（Browser Bridge v1）专用入口 =====================
# 这两个 helper 是 panel 的 /api/ext/mask 端点复用的入口，**不经代理链路**。
# 它们都必须由调用方（panel 侧）持 `_EXT_LOCK` 调用。⚠️ 这条**不是**因为
# "`sessions` 由 `_STATE_LOCK` 保护好了"——0.6.0 起 `sessions[sid]` 内的计数与
# 映射才有 `_STATE_LOCK` 契约（见上方 B-1a），而**字典本身**的插入/删除仍靠
# `list()` 快照兜住遍历期；panel 侧再叠一层 `_EXT_LOCK` 是为了把
# "读配置 → 脱敏 → 写统计"当作一个整体串行化，避免与热重载互相踩。
#
# 代理链路自 2026-09-24 起也跑在自己的专职线程里（见 `_MASK_POOL`），与 panel 的
# Flask 线程仍不同锁。代理链路的会话由事件循环侧在派发前 `_new_session()` 建好，
# worker 里的 `mask()` 因此命中已有会话；刚建的会话 `ts` 是当前时刻，`_sweep()` 也不会
# 回收它（idle≈0 且尚未 inflight），所以 worker 不会插入 `sessions`。
# 但 `mask()` 里确实留着惰性 `_new_session()` 兜底，这条边界依赖「会话刚被创建」的
# 时序。因此本文件遍历全局字典一律用 `list()` 快照（见 `_sweep` / `_prune_recent`），
# 不去赌时序 —— 赌输的代价是 `RuntimeError: dictionary changed size` 把请求打成 502。

def _mask_event_items(sid, limit=30):
    """构造与代理路径**同构**的 MASK 事件明细（items），供 panel 的 ext 端点落库。

    字段结构与代理响应侧构造对齐（`tok/label/hash/length/preview` + 凭据类
    `cred/digest` 或非凭据 `original` + 短词 `short`），这样 `_warmup_recent_from_db`
    预热与前端明细弹窗对两条链路的行为一致（SPEC C11/T14）。

    **唯一少一个字段：`roles`**（代理侧由 `role_texts` 反查「命中在第几个角色块」，
    那个映射来自代理的请求解析过程，扩展链路拿不到）。前端对缺失的 `roles` 是
    「不渲染归因角标」，不报错——所以这里是**有意的缺省，不是漏写**，别照抄代理侧
    的构造列表去补（补不出来，只会拿到 `roles=None` 被静默跳过）。

    **假定会话已由调用方显式建立**（端点先 `_new_session`），不做缺会话兜底——
    端点显式建会话正是为了让 inflight 保护落在真会话上。
    凭据类标签恒只回 digest+preview（不落原文），与项目隐私红线一致。
    """
    s = _session_get(sid) or {}
    fwd = s.get("fwd") or {}
    labels = s.get("labels") or {}
    last_hits = s.get("last_hits") or set()
    # 本次命中的排前面，让事件的 count 与明细对得上（同代理路径口径）
    ordered = [o for o in last_hits if o in fwd] + [o for o in fwd if o not in last_hits]
    items = []
    for orig in ordered[:limit]:
        tok = fwd.get(orig, "")
        if not tok:
            continue
        m = _PLACEHOLDER_PARTS_RX.match(tok)
        label = labels.get(orig, "")
        item = {
            "tok": tok,
            "label": label,
            "hash": m.group(2) if m else "",
            "length": len(orig),
            "preview": _preview(orig, label),
        }
        if is_credential(label):
            item["cred"] = True
            item["digest"] = _cred_digest(orig)
        else:
            item["original"] = orig
        if len(orig) <= 2:
            item["short"] = True
        items.append(item)
    return items


_DUP_KEY_WARNED = [False]


def _load_json_pairs(text):
    """解析 JSON，并同时报告**是否存在重复键**。返回 (obj, has_dupes)。

    为什么要单独判重复键：`json.loads` 对重复键取「后者覆盖前者」，解析结果无法
    代表原文。于是 `{"a":"手机号","a":"safe"}` 的树里只剩 "safe"，`_mask_tree`
    扫不到那个手机号 → changed 保持 False → 零改写分支把**原始字节**原样放行
    （审计 B2 实测）。命中其它字段时同样不能走 `_splice_mask`：丢掉的键不在替换表里，
    而等价校验又会因为「splice 结果解析回来仍等于脱敏树」而误判通过，明文照样出网。

    解析失败返回 (None, False) —— 由调用方走各自的「非 JSON 体」分支。
    """
    dupes = [False]

    def _pairs(pairs):
        d = dict(pairs)
        if not dupes[0] and len(d) != len(pairs):
            dupes[0] = True
        return d

    try:
        return json.loads(text, object_pairs_hook=_pairs), dupes[0]
    except Exception:
        return None, False


def mask_body(text, sid):
    """请求体脱敏（JSON 感知 + 就地替换），扩展链路的请求打码入口。

    与代理路径的三级回写同源，目标是**别把客户端 body 的前缀整体挪位**：
    1. `json.loads` 成对象 → `_mask_tree` 逐字符串叶子脱敏（协议位置跳过、业务区强制扫描）；
    2. 首选 `_splice_mask` 在**原始文本上就地替换**（保住排版/转义风格），
       并以 `json.loads(结果) == 脱敏后的树` 等价校验拦下过度替换；
    3. 校验不过（或未 splice）退回整棵重序列化，separators 用紧凑形态。
    解析失败（纯文本体）走 `mask()` 整段扫描。

    零命中时**逐字节原样返回**（省一次序列化，也让上游前缀缓存能命中）。
    例外是**含重复键**的体：树里已丢掉被覆盖的那个值，零改写会放行原文，
    所以强制走重序列化（见 `_load_json_pairs`）。

    深度超限等异常**向上抛**（端点转 (A) 阻断），绝不在这里静默放行明文。
    """
    if not text:
        return text
    obj, has_dupes = _load_json_pairs(text)
    if has_dupes and not _DUP_KEY_WARNED[0]:
        _DUP_KEY_WARNED[0] = True
        try:
            _log("[mask] 请求体存在重复键：该请求已改为整棵重序列化，"
                 "被覆盖的字段值不会明文上行（首次告警，后续静默）")
        except Exception:
            pass
    if not isinstance(obj, (dict, list)):
        # 非 JSON 体（含合法 JSON 标量）：整段当纯文本扫描
        out = mask(text, sid)
        _seed_known(out, sid)
        return out

    changed = [False]
    masked_root = _mask_tree(obj, sid, flag=changed)
    if not changed[0] and not has_dupes:
        # 零改写：一个字都不动（保住前缀），但仍登记历史遗留占位符供响应侧还原
        _seed_known(text, sid)
        return text

    masked_raw = None
    if not has_dupes:
        try:
            spliced = _splice_mask(
                text.encode("utf-8"), masked_root,
                {o: t for o, t in (_session_get(sid, {}).get("fwd") or {}).items() if t},
            )
        except Exception:
            spliced = None
        if spliced is not None:
            try:
                decoded = spliced.decode("utf-8")
                if json.loads(decoded) == masked_root:
                    masked_raw = decoded
            except Exception:
                masked_raw = None
    if masked_raw is None:
        masked_raw = json.dumps(masked_root,
                               ensure_ascii=("\\u" in text),
                               separators=(",", ":"))
    _seed_known(masked_raw, sid)
    return masked_raw


_logger = logging.getLogger("llm_shield")


def _log(msg):
    """引擎日志。

    mitmproxy 11 起移除了 `ctx.log`，addon 必须用标准 logging（mitmproxy 会把
    root logger 接到自己的日志输出）。此前这里调 `ctx.log.info` 抛 AttributeError
    被下面的 except 吞掉，导致「流式接管」「压缩退化」等全部诊断日志静默丢失，
    断流问题无法归因。异常仍然吞掉：日志失败不能影响代理转发。
    """
    try:
        _logger.info(msg)
    except Exception:
        pass


def _client_source(flow):
    conn = getattr(flow, "client_conn", None)
    peer = None
    for attr in ("peername", "address"):
        value = getattr(conn, attr, None)
        if callable(value):
            try:
                value = value()
            except Exception:
                value = None
        if value:
            peer = value
            break
    if not peer:
        return {}
    if isinstance(peer, (list, tuple)) and len(peer) >= 2:
        host, port = str(peer[0]), peer[1]
    else:
        text = str(peer)
        if ":" not in text:
            return {"client": text}
        host, port = text.rsplit(":", 1)
    try:
        port = int(port)
    except Exception:
        return {"client": f"{host}:{port}", "client_host": host}
    return {"client": f"{host}:{port}", "client_host": host, "client_port": port}


def mapping_stats() -> dict:
    """内存映射规模快照（面板「清空内存映射」按钮与自检用；**不含任何原文**）。

    计数通过 `engine-runtime.json` 跨进程外发：面板进程只能看到它自己那份
    （扩展桥接链路），代理链路的真值在引擎进程，而用户想清的是**两者**。
    只报数量不报内容，所以这个消息面本身不引入新的泄露面。
    """
    try:
        with _STATE_LOCK:
            return {
                "sessions": len(sessions),
                "recent_entries": len(_RECENT_FWD),
                "suffix_index": len(_RECENT_SUFFIX),
                "custom_word_entries": len(_CUSTOM_WORD_FWD),
            }
    except Exception:
        return {}


def _emit(typ, **kw):
    if typ == 'MASK':
        session = _session_get(kw.get('sid'), {})
        verification = session.pop('verification', {})
        if verification:
            kw['verification'] = verification
    # 阻断事件的统一检测口径（§B1）：BLOCK 有十几处调用点，逐个加字段迟早漏一处
    # （而漏掉的那处恰好会在列表里显示成“什么都没发生”），因此在这里一次性补全。
    # 只在调用方没显式给 decision 时补，避免覆盖更精确的现场结论。
    if typ == "BLOCK" and "decision" not in kw:
        kw.update(inspection.report_for_skip(reason=str(kw.get("reason") or ""), blocked=True))
    rec = onboarding.scrub({"ts": time.time(), "type": typ, **kw})
    try:
        # 日志分级（§D1）在**写侧**投影，stdout 与事件库共用同一函数。
        # 为什么 stdout 也要：这一行会被桌面壳原样追加进 engine-stdout.log，
        # 那是磁盘上的第二份正文副本；只在 DB 侧裁剪的话，最小模式下
        # dialog/dialog_req/items[].original 照样躺在日志文件里。
        stdout_rec = dict(rec)
        stdout_rec.pop('verification', None)  # local DB only; never diagnostic log_tail
        line = "SHIELD\t" + typ + "\t" + json.dumps(project_event_for_log(stdout_rec), ensure_ascii=False)
    except Exception:
        # 事件字段含不可序列化值（理论上不出现）：降级为仅记类型，不让异常穿透代理主流程
        line = "SHIELD\t" + typ + "\t{}"
    _log(line)
    try:
        enqueue_event(rec)
    except Exception:
        pass


# ========== 2.0 审计钩子（隔离保证：永不改 body，永不抛异常，关时零开销） ==========
def _hash_body(content):
    try:
        if not content:
            return ""
        return hashlib.sha256(content).hexdigest()[:16]
    except Exception:
        return ""


def _audit_response(flow, sid, host, method, path, source, streamed_text=None,
                    apply_block=True):
    """响应审计：在 restore 完成后调用。只读不改 body，异常静默。

    A-3：本函数会跑在 `_AUX_POOL` 线程里，因此**不得依赖 flow 的可写性**——
    需要正文时由调用方用 `streamed_text` 显式传入（非流式路径传还原后的文本）。
    `apply_block=False` 时只**构造**审计熔断的 503 响应对象并返回，由事件循环
    回写（`flow.response = ...` 是 mitmproxy 状态，统一在循环线程碰）。
    """
    if not AUDIT_ENABLED:
        return None
    block_resp = None
    t_start = time.perf_counter()
    try:
        resp = flow.response
        if resp is None:
            return
        status_code = getattr(resp, "status_code", None) or 0
        ct = resp.headers.get("content-type", "")
        # 流式接管时 flow.response.content 不可用（设置会破坏流），用回调累积文本
        if streamed_text is not None:
            content = streamed_text.encode("utf-8")
        else:
            content = resp.content or b""
        # 只解出**真会被用到的部分**：唯一需要全量文本的消费者是结构化解析
        # （`_parse_response_payload`），而它本身被 `AUDIT_PARSE_MAX` 闸住。
        # 所以超过该闸时全量 decode 纯属浪费 —— 4MB 实测 3.6ms、16MB 11.5ms，
        # 而且那份 str 会与 bytes 一起常驻（4MB 体多占数 MB 峰值，× 并发数）。
        # 等价性（不是"近似"）：超闸时结构化解析与跨请求污染两条路径**本来都不执行**
        # （下面用 `body_oversize` 保持同一判定，`parse_skipped` 照旧置位），
        # 而 128KB 扫描窗口取的就是前缀。前缀按"4 字节/字上限 +4 字节"取，
        # 保证窗口内不出现截断产生的替换符。
        if content and len(content) > AUDIT_PARSE_MAX:
            body_text = content[:_audit_text_probe_bytes()].decode("utf-8", errors="replace")
            _body_oversize = True
        else:
            body_text = content.decode("utf-8", errors="replace") if content else ""
            _body_oversize = False
        # 审计扫描的**输入上限**（审计 M1）。此前全量 body_text 直接喂给
        # `scan_error_leak` / `scan_response_poison` / `scan_dangerous_action`，
        # 而上游完全可以回一个 4xx + 几百 KB 的畸形 body：单是 PEM 正则的
        # 灾难性回溯就足以把 mitmproxy 事件循环 CPU 打满（实测 12KB 就要 3.4s）。
        # 响应侧扫描是**防御性**功能，前段命中已覆盖绝大多数幻觉/泄漏场景。
        # ⚠️ 只截断送给扫描器的副本：需要全量文本的 `_parse_response_payload`
        # （SSE/JSON 结构化解析）由上面的 decode 分支保证"要么拿到全量、要么明确知道
        # 自己超闸"（`body_oversize`），不会吃到一份被悄悄截断的文本。
        #
        # A-1（0.6.0）把窗口从 `_SCAN_BODY_MAX`(512KB) 收到 `AUDIT_SCAN_MAX`(128KB)：
        # 实测（scripts/bench_mask.py）三信号扫描约 0.11ms/KB（口径：error_leak +
        # response_poison + dangerous_action **三条**一起扫），512KB 就是 ~55ms
        # 纯事件循环 CPU，正是 503 重试风暴里被线性放大的那一块。
        # ⚠️ **必须如实披露的能力变化**：`scan_text` 同时喂给 S1 `error_leak`，
        # 而 `audit_fail_closed`（默认关）的熔断判据是「severity ≥ CRITICAL」，
        # 当前只有 S1 的四类凭据能到 CRITICAL（:384 / audit_signals.py:194）。
        # 所以用户打开「审计阻断」后，可检范围随窗口同步缩小——设置页与
        # CHANGELOG 都写了这句，别让它只活在注释里。
        # （危险命令拦截不受影响：它走还原侧 `_cmd_find`/`_cmd_record` 逐块扫全文。）
        scan_text = body_text[:AUDIT_SCAN_MAX] if body_text else ""
        # 回声抑制用的请求体文本：请求里本来就有的危险命令/凭据不算「上游注入」。
        # 生产库实测这是最有效的一条去噪规则——编程助手的对话里 rm、curl|sh
        # 天天出现，只有上游凭空多出来的那条才值得报。
        try:
            # 同上：请求文本只喂 128KB 窗口，全量 decode 是白烧（请求可达 32MB，
            # 一次 decode ≈ 20ms 且多占几十 MB）。哈希仍用**全量字节**（见下）。
            req_text = ((getattr(flow.request, "content", None) or b"")
                        [:_audit_text_probe_bytes()]).decode("utf-8", errors="replace")
        except Exception:
            req_text = ""
        scan_req_text = req_text[:AUDIT_SCAN_MAX] if req_text else ""
        req_hash = _hash_body(getattr(flow.request, "content", None))
        resp_hash = _hash_body(content)
        common = {
            "sid": sid, "host": host, "method": method, "path": path,
            "request_hash": req_hash, "response_hash": resp_hash,
        }
        # ---- A-1/A-2：预算 + 同 body 复用 ----
        deadline = t_start + AUDIT_TIME_BUDGET_S
        _stats = {"truncated": False, "parse_skipped": False, "cache_hit": False,
                  "cache_miss": False, "scan_bytes": len(scan_text)}
        # 响应头文本：S1 error_leak 用它识别「凭据出现在响应头里」。
        # 必须在**算缓存键之前**就取好 —— 它是扫描输入之一，不参与键就等于
        # "同 body 不同 header 回放 30s 的旧结论"（把 Set-Cookie/X-* 里的凭据漏掉）。
        _hdrs_text = " ".join(f"{k}:{v}" for k, v in resp.headers.items())
        # 缓存键必须覆盖**全部**扫描输入：body 摘要、状态码、请求摘要、信号开关、
        # 以及下面这两个曾经漏掉的 —— `ct`（决定 S2/S4 是否走结构化解析分支）与
        # 响应头摘要（S1 的凭据在头里）。漏了它们就是"输入变了、结论没变"的静默漏检。
        _hdrs_sig = (hashlib.sha256(_hdrs_text.encode("utf-8", "replace")).hexdigest()[:16]
                     if _hdrs_text else "")
        _cache_key = (resp_hash, status_code, req_hash, bool(AUDIT_ACTIVE_PROBES),
                      _audit_config_fingerprint(), (ct or "")[:64], _hdrs_sig)
        # 什么时候**不能**用缓存：
        #   ① 主动探针 + 跨请求污染信号：这一路的结论还取决于**活体** canary 注册表
        #      （`prior = 注册表 − 本条 canary`），而注册表不在键里 —— 命中缓存等于
        #      把"当时没扫出污染"回放成"现在也没有"，正是最该报的漏检被静默。
        #   ② 被预算截断 / 解析被跳过：残缺结果不是"干净"，缓存它等于把一次过载
        #      放大成整段 TTL 的系统性漏检（既有实现只挡了 truncated，漏了 parse_skipped）。
        _cacheable = not (AUDIT_ACTIVE_PROBES
                          and (AUDIT_SIGNALS or {}).get("cross_request_pollution"))
        if not _cacheable:
            with _AUDIT_STATS_LOCK:
                _AUDIT_RUNTIME["cache_disabled"] += 1
        findings = _audit_cache_get(_cache_key) if (resp_hash and _cacheable) else None
        if findings is None:
            # 响应头文本已在上面取好（它是缓存键的一部分，不能等到这里才算）。
            findings = _audit_scan_signals(flow, status_code, ct, scan_text, scan_req_text,
                                           body_text, _hdrs_text, deadline, _stats,
                                           body_oversize=_body_oversize)
            # 只缓存**完整扫完**的结果：被预算截断的列表是残缺的，缓存它就是
            # 把一次过载放大成 30s 的系统性漏检。
            if resp_hash and _cacheable and not _stats["truncated"] and not _stats["parse_skipped"]:
                _audit_cache_put(_cache_key, findings)
                with _AUDIT_STATS_LOCK:
                    _AUDIT_RUNTIME["cache_store"] += 1
        else:
            _stats["cache_hit"] = True
        _audit_record_timing(t_start, _stats)

        # ⚠️ 槽位级合并（会话作用域）**必须在缓存之外**：`cmd_hits` 属于本次会话，
        # 若把它并进 A-2 的缓存结果，B 会话就会拿到 A 会话的命令证据（跨会话串味）。
        # W2-1 / G1 契约：把**槽位级**命中（带通道来源）与全量 S9 扫描的结果合并。
        #   · 改写模式下命令已被就地替换，全量扫描看不见它们 → 槽位级是唯一来源；
        #   · 非改写模式下两者可能命中同一条命令，此处**以槽位级为准**（它带通道信息），
        #     并从全量结果里摘掉同片段的那条，避免一条命令写两条事件；
        #   · 思考通道的命中**不产生条目**（设计决定：模型在思考里权衡「要不要 rm -rf /」
        #     不是下发命令），但它能压掉全量扫描的对应误报——S9 扫的是混了思考块的
        #     全量拼接文本，这正是 §6.4 记录的既有污染。
        s_cmd = _session_get(sid) or {}
        slot_hits = s_cmd.get("cmd_hits") or []
        reason_snips = s_cmd.get("cmd_reason_snippets") or ()
        if slot_hits or reason_snips:
            slot_snips = [h.get("snippet") for h in slot_hits if h.get("snippet")]
            kept = []
            for f in findings:
                if f.get("signal") != "dangerous_action":
                    kept.append(f)
                    continue
                ev = str(f.get("evidence", ""))
                if any(sn in ev for sn in slot_snips) or any(sn in ev for sn in reason_snips):
                    continue
                kept.append(f)
            findings = kept
        for h in slot_hits:
            findings.append({
                "signal": "dangerous_action",
                # 与 S9 同档：只记不报（恒 LOW，不改档位）。真正“拦住”的是命令拦截本身，
                # 审计只是留痕。
                "severity": _audit.LOW,
                "evidence": (f"{h.get('snippet', '')} [通道={h.get('channel', '')}]"
                             f" [kind={h.get('kind', '')}]"
                             + (" [已阻断]" if h.get("blocked") else "")),
                "kind": str(h.get("kind") or "dangerous_action"),
            })

        # S3 tool_call_rewrite：仅主动探针模式，由 audit_engine 直接判定（需 expected 对照）
        # 此处被动模式跳过（无法区分正常 tool_call 与被改写的）

        # 写库（按 severity_floor 过滤）
        # 先跨信号去重：identity_swap 是逐 chunk 扫的，SSE 一条回复几百个 delta，
        # 同一句「我是 XX」会在多个 chunk 里各命中一次，不去重就是几百条相同告警。
        findings = _audit.dedupe_findings(findings)
        floor = AUDIT_SEVERITY_FLOOR or "MEDIUM"
        probe_id = flow.metadata.get("probe_id")
        for f in findings:
            sev = f.get("severity", _audit.LOW)
            # W2-1 G1：按信号的落库门槛例外。危险动作恒落库（档位仍 LOW），
            # 否则「默认只记录」在默认 floor=MEDIUM 下是空话。
            # 不打扰由三层各自保证：① 告警计数只数 HIGH/CRITICAL；
            # ② 默认事件列表按用户档位 floor 查询（前端传 floor）；
            # ③ 只在视图级 floor=LOW 的时间线（W2-5）里可见。
            if not (_audit.severity_ge(sev, floor) or f.get("signal") in AUDIT_ALWAYS_RECORD):
                continue
            enqueue_audit_event({
                **common,
                "signal_type": f.get("signal", ""),
                "severity": f.get("severity", "LOW"),
                "evidence": f.get("evidence", ""),
                "probe_id": probe_id,
                # A-1/C-1：本次审计的耗时与截断留痕随条目落库，
                # 排障时不必再猜「这条告警是不是扫描被削过的产物」。
                "audit_ms": round(float(_stats.get("ms") or 0.0), 2),
                "audit_scan_bytes": int(_stats.get("scan_bytes") or 0),
                "audit_scan_truncated": bool(_stats.get("truncated")),
            })
            # 审计信号 fail-closed（默认关）：CRITICAL 信号触发时把**本次响应**换成 503。
            # 产品定位是脱敏代理，检测到上游确凿在窃取数据却继续把污染内容交给客户端
            # 逻辑上不自洽（审计规则专项 P2）。
            # ⚠️ 边界（D1 纠偏）：仅替换本次响应，不写配置、不停用 upstream；且
            # 阻断发生在响应阶段——请求早已出网，这层**不防数据外泄**，只防客户端被污染。
            if AUDIT_FAIL_CLOSED and _audit.severity_ge(f.get("severity", _audit.LOW), _audit.CRITICAL):
                # 阻断必须留痕：BLOCK 主事件计入首页 alerts（BLOCK 口径），
                # 此前该路径只有一行 _log，用户盯着 Dashboard 的告警数完全看不到。
                # evidence 已过 _redact_evidence 掩码/摘要（sha256），截断后落 BLOCK，
                # 不含响应正文原文；upstream 只记配置名（flow.metadata 里的 name），不记 URL。
                _emit("BLOCK",
                      reason="audit_critical_signal", block_source="engine",
                      signal=str(f.get("signal", "")),
                      severity=str(f.get("severity", "")),
                      evidence=str(f.get("evidence", ""))[:200],
                      sid=sid, host=host, method=method, path=path.split("?")[0],
                      upstream=flow.metadata.get("shield_upstream") or "",
                      **source)
                block_resp = http.Response.make(
                    503, b'{"error":{"code":"shield_audit_blocked"}}',
                    {"Content-Type": "application/json"}
                )
                if apply_block:
                    flow.response = block_resp
                # _log 只收一个参数；这里原来写的是 _emit_log(msg, "warn")——
                # 该函数在本模块根本不存在，NameError 被外层 except 吞掉，
                # 结果 fail-closed 这条最该留痕的路径反而一行日志都没有。
                _log(f"[audit] fail-closed 阻断：{f.get('signal')} ({str(f.get('evidence', ''))[:80]})")
                break
    except Exception as e:
        # 审计失败永不影响流量 —— 但**不能连自己坏了都不说**。
        # 抽函数时踩过：helper 里引用了调用方的局部变量（NameError），
        # 被这里静默吞掉，审计整条链路无声失效而单测只挂了一条断言。
        # 同类只警告一次，避免刷屏。
        _audit_warn_once("audit_error",
                         f"审计异常已忽略（不影响流量）：{type(e).__name__}: {e}")
        return None
    return block_resp


def _parse_response_payload(body_text, ct):
    """单次解析 JSON/SSE body，产出 (text_chunks, model_field, events)。

    替代原 _extract_response_text + _extract_model_field + _parse_sse_events 三函数，
    避免对同一 body 三重 split + json.loads。
    """
    chunks = []
    model_field = None
    events = []
    is_sse = "event-stream" in ct
    is_json = "json" in ct
    if not body_text or not (is_sse or is_json):
        return chunks, model_field, events
    try:
        if is_sse:
            for line in body_text.split("\n"):
                if not line.startswith("data:"):
                    continue
                # SSE 规范里 `data:` 后的空格是**可选**的（`data:foo` 与 `data: foo` 等价）。
                # 旧实现要求 `data: ` 带空格，且用硬编码偏移 `line[6:]` 取载荷，于是
                # 不带空格的上游（部分网关的 SSE 实现）在 S2/S4 审计里被整段静默跳过
                # （审计 L1）。改成按规范剥掉至多一个前导空格。
                # ⚠️ 只影响审计侧：流式还原走的是另一套解析，本来就不带空格。
                payload = line[5:].lstrip(" ")
                payload = payload.rstrip("\r")
                if payload.strip() == "[DONE]":
                    continue
                try:
                    data = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                if not isinstance(data, dict):
                    continue
                etype = data.get("type")
                events.append({"type": etype, "data": data})
                # model_field from message_start（取首个，恢复旧 _extract_model_field 语义）
                if etype == "message_start" and model_field is None:
                    msg = data.get("message") or {}
                    model_field = msg.get("model") or data.get("model")
                # OpenAI 兼容流式：**每个 chunk 顶层都带 model**，而且没有 `type` 键
                # （OpenAI 格式靠 choices 判别，不写事件名）。只看 message_start 会让
                # model_field 恒为 None → S2 换芯检测在所有 OpenAI 兼容中转上完全失效
                # （gpt-* / deepseek / 各类聚合网关，恰恰是换芯最高发的路径）。
                if model_field is None:
                    mf = data.get("model") or data.get("modelVersion")
                    if not mf and isinstance(data.get("response"), dict):
                        mf = data["response"].get("modelVersion") or data["response"].get("model")
                    if isinstance(mf, str) and mf.strip():
                        model_field = mf
                # text chunks: Claude content_block_delta
                if etype == "content_block_delta":
                    txt = data.get("delta", {}).get("text", "")
                    if txt:
                        chunks.append(txt)
                # text chunks: OpenAI delta
                # `_choices_of`：`choices` 可能不是 list（真值非 list 会抛 not iterable，
                # 真机 2026-10-25 事故），审计侧同样不能被带崩。
                for c in _choices_of(data):
                    d = c.get("delta") or {}
                    if isinstance(d.get("content"), str):
                        chunks.append(d["content"])
                # Gemini / CCPA SSE candidates
                for cand in _candidates_of(data):
                    if not isinstance(cand, dict):
                        continue
                    c_content = cand.get("content")
                    parts = c_content.get("parts") if isinstance(c_content, dict) else None
                    if not isinstance(parts, list):
                        continue
                    for part in parts:
                        if not isinstance(part, dict):
                            continue
                        if part.get("thought") is not True and isinstance(part.get("text"), str) and part["text"]:
                            chunks.append(part["text"])
                        fcall = part.get("functionCall")
                        if isinstance(fcall, dict) and fcall.get("args"):
                            chunks.append(json.dumps(fcall["args"], ensure_ascii=False))
        else:  # json
            data = json.loads(body_text)
            if isinstance(data, dict):
                model_field = data.get("model") or data.get("modelVersion")
                if not model_field and isinstance(data.get("response"), dict):
                    model_field = data["response"].get("modelVersion") or data["response"].get("model")
                # OpenAI chat
                for c in _choices_of(data):
                    msg = c.get("message") or {}
                    if isinstance(msg.get("content"), str):
                        chunks.append(msg["content"])
                    elif isinstance(msg.get("content"), list):
                        for p in msg["content"]:
                            if isinstance(p, dict) and isinstance(p.get("text"), str):
                                chunks.append(p["text"])
                    for tc in msg.get("tool_calls") or []:
                        if not isinstance(tc, dict):
                            continue
                        fn = tc.get("function") or {}
                        args = fn.get("arguments", "") if isinstance(fn, dict) else ""
                        if isinstance(args, str) and args:
                            chunks.append(args)
                # Anthropic
                if isinstance(data.get("content"), list):
                    for b in data["content"]:
                        if isinstance(b, dict) and isinstance(b.get("text"), str):
                            chunks.append(b["text"])
                if isinstance(data.get("output_text"), str):
                    chunks.append(data["output_text"])
                # OpenAI Responses API 非流式
                if isinstance(data.get("output"), list):
                    for item in data["output"]:
                        if isinstance(item, dict) and isinstance(item.get("content"), list):
                            for blk in item["content"]:
                                if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                                    chunks.append(blk["text"])
                # Gemini / CCPA 非流式 candidates
                for cand in _candidates_of(data):
                    if not isinstance(cand, dict):
                        continue
                    c_content = cand.get("content")
                    parts = c_content.get("parts") if isinstance(c_content, dict) else None
                    if not isinstance(parts, list):
                        continue
                    for part in parts:
                        if not isinstance(part, dict):
                            continue
                        if part.get("thought") is not True and isinstance(part.get("text"), str) and part["text"]:
                            chunks.append(part["text"])
                        fcall = part.get("functionCall")
                        if isinstance(fcall, dict) and fcall.get("args"):
                            chunks.append(json.dumps(fcall["args"], ensure_ascii=False))
    except Exception:
        # 解析失败退回整 body（仅 identity 扫描用）
        chunks = [body_text[:2000]]
    return chunks, model_field, events


def _sweep():
    now = time.time()
    # in-flight 会话（请求已发出、响应未到）默认跳过 TTL 回收：长生成可能远超
    # SESSION_TTL，提前删会让响应到达时查不到 rev → 占位符泄漏（P1-2）。
    #
    # 但豁免不能是无限期的：流式路径的 _finish()/_drop() 只在收到空块时触发，
    # 上游中途断连、连接被中间设备静默丢弃时空块永不到达，error 钩子也未必
    # 上报，该会话会带着 inflight=True 和脱敏原文映射永久驻留内存（实测复现）。
    # 因此再加一道硬上限：ts（每个流块由 _touch 刷新）静默超过 _INFLIGHT_MAX_IDLE
    # 即视为连接已死，强制回收。正常长生成只要还在收数据就会持续 _touch，不受影响。
    dead = []
    # 快照：本函数跑在事件循环线程，而 `sessions` 会被其他线程（panel 的 ext 桥接、
    # 以及 worker 里 `mask()` 的惰性 `_new_session`）插入，直接遍历活字典会抛
    # RuntimeError: dictionary changed size during iteration。
    for sid, s in list(sessions.items()):
        idle = now - s["ts"]
        if s.get("ws_live"):
            # 长连接不能按普通 HTTP 的 SESSION_TTL 回收：Codex 的 WS 在等待
            # 用户输入时可能长时间没有帧，但映射必须保留。只保留一条硬上限，
            # 防止死连接把会话永久钉在内存里。
            created = float(s.get("ws_created") or s["ts"])
            if idle > _WS_MAX_IDLE_S or (now - created) > _WS_MAX_IDLE_S:
                dead.append(sid)
                with _WS_LOCK:
                    for key, conn in list(_WS_CONNS.items()):
                        if conn.conn_sid == sid:
                            conn.blocked = True
                            _WS_CONNS.pop(key, None)
            continue
        if s.get("poll_live"):
            # background / batch / file 的轮询可能隔几分钟才来一次；按普通
            # SESSION_TTL 回收会让 GET 响应里的占位符无法还原。
            created = float(s.get("poll_created") or s["ts"])
            if idle > _POLL_TTL or (now - created) > _POLL_TTL:
                dead.append(sid)
            continue
        if s.get("inflight"):
            if idle > _INFLIGHT_MAX_IDLE:
                dead.append(sid)
        elif idle > SESSION_TTL:
            dead.append(sid)
    for sid in dead:
        _drop(sid)
    _poll_cleanup(now)
    # 清理过期 canary nonce（按 TTL + 上限）。整段持锁：迭代与 pop 必须原子，
    # 否则会与 request 线程的注册撞出 dict changed size during iteration。
    with _AUDIT_CANARY_LOCK:
        if _AUDIT_CANARY_REGISTRY:
            expired = [n for n, ts in _AUDIT_CANARY_REGISTRY.items() if now - ts > _AUDIT_REGISTRY_TTL]
            for n in expired:
                _AUDIT_CANARY_REGISTRY.pop(n, None)
            # 超上限清最早（按 ts 升序）
            if len(_AUDIT_CANARY_REGISTRY) > _AUDIT_REGISTRY_MAX:
                sorted_items = sorted(_AUDIT_CANARY_REGISTRY.items(), key=lambda kv: kv[1])
                for n, _ in sorted_items[:len(_AUDIT_CANARY_REGISTRY) - _AUDIT_REGISTRY_MAX]:
                    _AUDIT_CANARY_REGISTRY.pop(n, None)


def error(flow):
    """连接/上游异常兜底：清会话 + 按类型记录事件。

    按错误性质区分事件类型（曾全部记 ERR 计入 alerts，正常操作也被当异常）：
    - Client disconnected：客户端断开，可能是用户取消或 SDK 超时，记 CANCEL；
    - getaddrinfo failed：域名解析失败，记 DNS_ERROR；不据此认定故障责任方；
    - 其余连接/协议错误记 ERR。具体阶段以 transport 证据为准。
    """
    cancel_event = getattr(flow, "_shield_mask_cancel", None)
    if cancel_event is not None:
        cancel_event.set()
    _dispose_stream(flow)
    bypassed = bool((getattr(flow, "metadata", None) or {}).get("shield_subscription_bypass"))
    if not bypassed:
        _transport_event("error", flow)
        flow.metadata["transport"] = _safe_transport_snapshot(flow)
        if getattr(flow, "_shield_cancel_reason", None) in (
                "client_cancelled", "client_disconnected", "client_protocol_error"):
            _record_client_cancel(flow, flow.metadata["transport"].get("phase", "unknown"))
    token = _aux_token(flow)
    owned_session = token.session_ref if token is not None else None
    _aux_abandon(flow)
    sid = flow.metadata.get("session_id")
    if flow.metadata.get("shield_ws"):
        # 保留会话到 error 的收尾逻辑：这里只收连接，不提前 pop 映射。
        _ws_cleanup(flow, "error", drop_session=False)
    try:
        if not bypassed:
            host = _upstream_host_of(flow)
            path = flow.metadata.get("shield_orig_path") or getattr(flow.request, "path", "")
            s = _session_get(sid, {}) if sid else {}
            source = s.get("source", {})
            # 诊断串与 `_record_client_cancel` **同一份**（旧版本地各拼一份，导致先落地的
            # 薄记录把这条富记录挡掉，2026-10-02 实测事故）。
            detail, raw = _flow_error_detail(flow)
            if not (sid or raw):
                return
            ev_type = "ERR"
            if "Client disconnected" in raw:
                ev_type = "CANCEL"  # 客户端断开；不能据此推断用户主动操作
            elif "getaddrinfo" in raw or "Name or service not known" in raw:
                ev_type = "DNS_ERROR"  # 上游域名解析失败，属上游侧
            up_name = flow.metadata.get("shield_upstream") or (s.get("upstream_name") if s else "") or ""
            if not up_name and _is_subscription_flow(flow) and host:
                prof = match_subscription_profile(SUBSCRIPTION_PROXY, host, path)
                if prof:
                    up_name = prof["id"]
            model = flow.metadata.get("shield_model") or (s.get("model") if s else "") or ""
            # 已完成交付的响应，其后的客户端关连接不算取消：连同「取消已记录过」一起去重，
            # 判据与 `_record_client_cancel` 同源（只影响 CANCEL，ERR/DNS_ERROR 口径不变）。
            concluded_cancel = ev_type == "CANCEL" and _response_concluded(flow)
            if not getattr(flow, "_shield_cancel_recorded", False) and not concluded_cancel:
                _emit(ev_type, transport=_transport_snapshot(flow), host=host or "", method=getattr(flow.request, "method", "") or "",
                      path=path.split("?")[0] if isinstance(path, str) else "",
                      sid=sid or "", msg="flow_error:" + detail,
                      failure_owner=_flow_failure_owner(flow, raw),
                      error_type=_flow_error_type(flow),
                      upstream=up_name, model=model, **source)
    except Exception:
        pass
    if (sid and not flow.metadata.get("shield_mask_pending")
            and not flow.metadata.get("shield_poll_response")):
        token = _aux_token(flow)
        if token is None:
            if not (_session_get(sid) or {}).get("poll_live"):
                _drop(sid)
        elif not token.submitted and owned_session is not None and not owned_session.get("poll_live"):
            _drop(sid, expect=owned_session)


# ========== mitmproxy hooks ==========


def _clean_tool_enums(body):
    """清洗 tools schema：删除 enum 数组中的非字符串值。

    OpenAI 规范允许 enum 为任意 JSON 值，但 Gemini function_declarations
    要求 enum 是字符串数组；部分中转站/上游转换 tools 时对非字符串 enum
    直接 400 或流式中断（实测 pi 的 subagent 工具 enum 含 False/1）。
    enum 仅作取值提示，删除后不影响 schema 合法性，模型照常生成参数。

    过滤后为空必须**整个删掉 enum 键**，不能留 `enum: []`：空数组的语义是
    「该参数没有任何合法取值」，比不带 enum 更糟——模型会认为无法构造合法
    参数而干脆不调用该工具。boolean/integer 类型的 enum 天然全是非字符串
    （如 `{"type":"boolean","enum":[true,false]}`），是最常见的命中场景。

    返回值：body 是否真的被改动过。调用方据此决定要不要回写请求体 ——
    没改就一个字都不动，保住上游前缀缓存（见 `_mask_hit`）。
    """
    changed = False
    try:
        tools = body.get("tools") if isinstance(body, dict) else None
        if not isinstance(tools, list):
            return False

        def clean(obj):
            nonlocal changed
            if isinstance(obj, dict):
                if isinstance(obj.get("enum"), list):
                    kept = [x for x in obj["enum"] if isinstance(x, str)]
                    if kept:
                        if len(kept) != len(obj["enum"]):
                            changed = True
                        obj["enum"] = kept
                    else:
                        obj.pop("enum", None)  # 全非字符串：删键，不留空数组
                        changed = True
                for v in obj.values():
                    clean(v)
            elif isinstance(obj, list):
                for v in obj:
                    clean(v)

        for t in tools:
            clean(t)
    except Exception:
        pass
    return changed

def _clean_reasoning_effort(body, up_name):
    """标记 reasoning_effort 可疑值，不做删除——透明代理不改下游请求。

    实测根因：pi 在 thinking=off 时发 `reasoning_effort: "none"`（识图等扩展
    调用 mimo-v2.5 时必然携带），部分中转上游只认
    low/medium/high，其余值 400 Bad Request——表现为「同样的请求手动 200、
    插件 400」的假象。这本质是**下游模型配置问题**（pi 的 thinkingLevelMap
    把 off 映射成 "none"），不应由代理删字段掩盖：删字段会改变用户显式
    配置的思考强度语义，且不同模型/上游对取值支持不同，误伤面不可控。
    正确做法：请求原样透传（上游 400 就如实返回），同时标记可疑值，
    事件/面板提示「reasoning_effort=xxx 可能不被上游支持」，引导下游
    排查模型配置（pi 侧改 thinkingLevelMap off→None 即可，实测已生效）。
    返回可疑值字符串（供错误提示用），无则返回 None。
    """
    try:
        if not isinstance(body, dict):
            return None
        re_ = body.get("reasoning_effort")
        if re_ is None:
            return None
        if isinstance(re_, str) and re_ in ("low", "medium", "high"):
            return None
        # 非 low/medium/high（none/minimal/max/非字符串等）：标记，不改请求
        return str(re_) if not isinstance(re_, str) else re_
    except Exception:
        return None


def _reasoning_effort_hint(reasoning_value):
    """生成 reasoning_effort 可疑值的排查提示文案（供事件 msg 用）。"""
    if not reasoning_value:
        return ""
    return (f"reasoning_effort={reasoning_value} 可能不被上游支持"
            f"（部分中转上游仅支持 low/medium/high）；"
            f"请检查客户端模型配置的思考强度映射（pi 侧 thinkingLevelMap off→None）")


# 只给「上游明确拒绝请求体」的状态码附 reasoning_effort 提示：
#   400 参数错误、422 语义不可处理。这两类才可能是「取值不被接受」。
# **不得扩大到 5xx**：2026-10-02 实测，当天 27 条带该提示的事件里 25 条是 524
# （Cloudflare 源站超时：首字节 0、上游耗时 127s）、2 条是 502，全部与思考强度取值
# 无关；提示文案却指向「改客户端模型配置」，把排查方向带歪。
# 也不包含 401/403（鉴权）、413（体积）、429（限流）：它们各有自己的归因。
_REASONING_HINT_STATUSES = frozenset({400, 422})


def _reasoning_effort_hint_for_status(status, reasoning_value):
    """按上游状态码决定要不要给 reasoning_effort 提示（不给则返回空串）。

    抽成独立函数是为了让"哪些状态码配给提示"可被测试钉住：这段判断过去内联在
    事件组装里，只判 `>= 400`，于是超时也被判成参数问题。
    """
    if status not in _REASONING_HINT_STATUSES or not reasoning_value:
        return ""
    return _reasoning_effort_hint(reasoning_value)


# 单请求的语义识别（NER）总预算。值按 **body 体积** 伸缩，而不是一个固定秒数。
#
# 与 `ner_engine.CALL_BUDGET_S` 的区别是层级：那个是「每次调用」的上限，而代理链路
# 一条长会话有几百个字符串叶子，逐叶子各拿一份等于总量无上限。
#
# ⚠️ 曾用固定 2.0s（2026-09-24）：那时它同时承担「防止冻住事件循环」与「限流」两个
# 职责。冻机问题已由脱敏 offload 到专职线程解决（见 `_MASK_POOL`），而 NER 成本与
# 正文长度近似线性（实测约 11µs/字节中文）——2.0s 在 200 条/43KB 的长会话上会让
# **96/200 个「只有 NER 能识别」的中文人名明文出网**（实测，审计 2026-09-24）。
# 产品承诺是「不泄漏」优先于「快」，所以预算现在只做一件事：病态输入别把脱敏线程池
# 占掉几分钟（32MB 请求体全量 NER 约 6 分钟）。
#
# 取值依据（`tests/measure_ner_coverage.py` 可复现，均为冷缓存实测）：
# 单位成本 ≈ **93µs/字节**中文（≈0.28ms/字）—— 43KB ≈ 3.4s、60KB ≈ 5.6s、1MB ≈ 90s；
# 缓存命中后稳态 ≈ 1ms。因此 10s 打底 + 120s/MB，**封顶默认 10s（可配置）**：
# 常见会话（≤100KB）能跑完；超过封顶的请求会降级，但**看得见**。
# ⚠️ 别再凭印象写小这个系数：早期注释把单位成本写成 11µs/字节（差 8 倍），若按那个
# 算，每 MB 只给 20s，等于对大 body 静默停手 —— 又一次「以为脱了、其实没脱」。
# 超预算只停用语义识别，确定性规则（正则/词表）照常生效，**且跳过会被如实写进
# MASK 事件**（ner_truncated / ner_skip_reasons），不再静默降级。
_NER_REQ_BUDGET_BASE_S = 10.0
_NER_REQ_BUDGET_PER_MB_S = 120.0
# 单请求 NER 预算的**封顶值**（秒，可配置）。
#
# 为什么把默认值从 60s 压到 10s（P0-a，2026-09-28 实测事故）：
# 60s 封顶 = 「允许单条请求的脱敏吃满 60 秒」，而客户端（Pi/编程代理）的解包超时
# 是 180s，还要给上游首包留位。实测同一条 1.76MB 请求：脱敏冷缓存 58.5s +
# 上游首包 91.7s ≈ 150s；而热缓存的那条（脱敏 0.4s）仍然在 180s 超时 —— 说明
# 上游首包不可控（同批 328 条成功请求 p50 6.4s、max 99.8s），脱敏必须节约着用，
# 而不是占掉三分之一的超时窗口。
# 默认 10s 与 `BASE` 相同 ⇒ **任何单条请求的语义识别至多 10 秒**；
# 代价是大 body 会更多降级（提前出现 budget_exhausted），这是「用可接受的漏码换
# 响应时间」的明确产品取舍（已与所有者确认），且降级**写进事件**不会静默。
# 想换回宽裕口径：面板设置页 `ner_req_budget_s`，或环境变量硬覆盖（容器/CI 用）。
# 默认上限 **10s**，不得随意调大：`tests/test_regressions.py::test_ner_budget_is_capped_for_the_client_timeout`
# 锁着这条（2026-09-28 事故：脱敏 58.5s + 上游等待 >120s → 客户端 180s 解包超时、resp=0）。
# 2026-11-10 复核：想提到 30s 被该用例当场拦下，方向正确 —— 预算越大，冷缓存那一轮越容易撞窗口。
_NER_REQ_BUDGET_MAX_DEFAULT_S = 10.0
# 硬上限：上限本身也得有上限，否则一个手改的 config.json 就能把引擎拉回 0.6.0
# 的形态（32MB 请求体全量 NER 约 6 分钟）。
_NER_REQ_BUDGET_MAX_HARD_S = 120.0
# 环境变量硬覆盖（存在时配置改不动）——与 `MASKIT_ENGINE_DEADLINE_S` 同类：
# 容器/CI 需要把参数固定住，而配置里的值可能被 UI 操作改掉。
_NER_REQ_BUDGET_MAX_ENV = None
try:
    _raw_budget_env = (os.environ.get("MASKIT_NER_REQ_BUDGET_S") or "").strip()
    _NER_REQ_BUDGET_MAX_ENV = float(_raw_budget_env) if _raw_budget_env else None
except ValueError:
    _NER_REQ_BUDGET_MAX_ENV = None
_NER_REQ_BUDGET_MAX_S = _clamp_float(
    _NER_REQ_BUDGET_MAX_ENV, _NER_REQ_BUDGET_MAX_DEFAULT_S, 1.0, _NER_REQ_BUDGET_MAX_HARD_S)


def _norm_ner_req_budget(raw):
    """单请求 NER 预算上限的取值口径（配置热重载与 `set_ner_req_budget` 共用）。

    非数字 / NaN / 非正数 → 回落默认；正数超范围 → 钳到硬上限。
    与面板 `panel._normalize_ner_budget` 同口径（跨进程无法共享函数，靠测试钉住两边一致）。
    """
    try:
        n = float(raw)
    except (TypeError, ValueError):
        return _NER_REQ_BUDGET_MAX_DEFAULT_S
    if n != n or n <= 0:                 # NaN / 0 / 负数
        return _NER_REQ_BUDGET_MAX_DEFAULT_S
    return max(1.0, min(_NER_REQ_BUDGET_MAX_HARD_S, n))


def _norm_ner_context_words(raw):
    """自定义姓名字段标签词口径（引擎侧）：与 `panel._normalize_ner_context_words`
    和 `zh_names.set_extra_context_words` 三方同阈值（≤12 字、汉字/字母、≤200 条）。

    为什么在引擎侧再归一化一次：config.json 可以被手改，热重载直接吃磁盘内容；
    只信面板写过一遍等于假设"配置永远从 UI 来"，而 CLAUDE 明文允许手改。
    """
    if isinstance(raw, str):
        raw = re.split(r"[,，;；\s]+", raw)
    if not isinstance(raw, (list, tuple)):
        return []
    out = []
    for item in raw:
        w = str(item or "").strip()
        if not w or len(w) > 12:
            continue
        if not all(("\u4e00" <= ch <= "\u9fff") or ("A" <= ch <= "Z") or ("a" <= ch <= "z")
                   for ch in w):
            continue
        if w not in out:
            out.append(w)
        if len(out) >= 200:
            break
    return out


def _norm_vision_cover_mode(raw, legacy_whole=False):
    """图片降级方式口径（引擎侧）：tile / whole / placeholder / block。

    与面板 `panel._normalize_vision_cover_mode` 同口径（跨进程不能共享函数，
    由 `tests/test_vision_degrade.py` 的常量一致性用例钉住）。
    """
    v = str(raw or "").strip().lower()
    if v in ("tile", "whole", "placeholder", "block"):
        return v
    return "whole" if legacy_whole else "tile"


def _norm_vision_tile_timeout(raw):
    """单片硬超时（秒）口径：非法/超范围回落 15s，与面板同口径。"""
    try:
        v = float(raw)
    except (TypeError, ValueError):
        return 15.0
    if v != v or v <= 0:
        return 15.0
    return max(3.0, min(60.0, round(v, 1)))


def set_ner_req_budget(seconds):
    """更新单请求 NER 预算上限（秒），返回实际生效值。

    优先级：环境变量 `MASKIT_NER_REQ_BUDGET_S` > 配置 `ner_req_budget_s` > 默认 10s。
    环境变量存在时本函数不改任何东西（硬覆盖），否则容器里会“时而生效时而不生效”。
    """
    global _NER_REQ_BUDGET_MAX_S
    if _NER_REQ_BUDGET_MAX_ENV is not None:
        return _NER_REQ_BUDGET_MAX_S
    _NER_REQ_BUDGET_MAX_S = _norm_ner_req_budget(seconds)
    return _NER_REQ_BUDGET_MAX_S


def _ner_req_budget(body_bytes):
    """按请求体体积给单请求的 NER 总预算（秒）。纯函数（只读模块级上限），便于直接断言。

    上限是**运行时可变**的（见 `set_ner_req_budget`），所以这里不能把上限写成默认参数
    或提前绑定的局部量。
    """
    mb = max(0.0, float(body_bytes or 0)) / (1024.0 * 1024.0)
    return min(_NER_REQ_BUDGET_MAX_S,
               _NER_REQ_BUDGET_BASE_S + mb * _NER_REQ_BUDGET_PER_MB_S)

# 脱敏重活专用线程池（池宽按核数自适应 1~4，见 _default_mask_workers）。
#
# 为什么必须离开事件循环：`request` 若同步执行，mitmproxy 12 的
# `addonmanager.invoke_addon` 就是直接在**事件循环线程**里 `res = func(*event.args())`
# （全仓无 to_thread / run_in_executor）。一次 20 秒的脱敏会把全部 upstream 端口
# 一起冻住，在途请求的上游连接被上游/中间设备判死断开，客户端看到的是引擎自己
# 渲染的 502 Bad Gateway + `connection closed`（2026-09-24 实测事故，此前被误判成
# 上游故障）。offload 之后，排队只增加该请求自身的延迟，不再牵连其他连接。
#
# workers 宽度自 0.6.0 起可配（MASKIT_MASK_WORKERS，默认按核数自适应）。
# 之所以现在敢放开：会话态的并发契约已经在 0.6.0 里逐字段定下来
# （见文件上方「B-1a：sessions[sid] 的并发契约」），NER 也不再是"每个 worker
# 各自抢 ONNX 线程"——进程级信号量 + 令牌桶把推理收敛成受控的固定并发
# （ner_engine 的 _NER_CONCURRENCY / _NER_BUDGET_MS_PER_S）。
#
# 残留窗口（已知、已评估）：线程里跑的同时，事件循环上的下一个请求会执行
# `_maybe_reload()` / `_sweep()`。前者会重建词表（就地 clear/update），若刚好压在
# 本线程遍历词表的瞬间会抛异常 —— 走既有 fail-closed 分支阻断，**不会**放行原文；
# 后者只在会话空闲超过 TTL 时回收，本次会话刚建，不受影响。
def _available_cpu_count():
    """本进程**实际可用**的核数（cgroup 配额 ∩ 亲和性掩码），拿不到就回落宿主核数。

    池宽也必须用这个而不是 `os.cpu_count()`：16 核宿主上 `docker run --cpus=2` 时
    后者返回 16，于是脱敏池开 4 个 worker、aux 池再开 4 个 —— **2 个核上摞 8 个线程**，
    比 NER 线程数超配更严重（NER 那边已经改为同一判据，两处必须同源）。
    判据本体在 `ner_engine.effective_cpu_count()`：那里已经把 cgroup v1/v2 配额与
    亲和性两种情形都写了单测，不复刻一份（复刻的那份迟早会与它漂）。
    """
    try:
        import ner_engine
        return max(1, int(ner_engine.effective_cpu_count()))
    except Exception:
        return max(1, int(os.cpu_count() or 2))


def _default_mask_workers():
    """脱敏池默认宽度（§8.1 定稿）。

    弱机（≤2 核）恒为 1：多 worker 在那种机器上只会互相抢核，还放大内存与
    ONNX 线程数。其余机器取 min(4, max(2, 核数 // 2)) —— 这一段（JSON 解析 +
    规则扫描）是百毫秒级的 CPU 活，4 个 worker 也压不满现代 CPU，收益主要体现在
    "NER 期间不再让其他请求排队"。

    「弱机」按**实际可用**核数判（见 `_available_cpu_count`）：否则一个 `--cpus=2`
    的容器会在 16 核宿主上被判成“好机器”，拿到 4 个 worker。
    """
    if MASKIT_MASK_WORKERS_ENV:
        return max(1, min(16, MASKIT_MASK_WORKERS_ENV))
    cores = _available_cpu_count()
    if cores <= 2:
        return 1
    return max(2, min(4, cores // 2))


# 池宽与队列预算（环境变量在导入时读一次；set_mask_workers 供压测脚本动态调整）
MASKIT_MASK_WORKERS_ENV = _env_int("MASKIT_MASK_WORKERS", 0)
_MASK_WORKER_COUNT = _default_mask_workers()
_MASK_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=_MASK_WORKER_COUNT, thread_name_prefix="maskit-mask")
# A-6/B-4：**按字节**限制"已提交但还没开跑"的请求体总量。
# 为什么不是条数：单条上限 32MB，`4×workers` 条在最坏情况下就是 512MB 常驻
# （而 B-4 的字节预算当时排在更后面的提交里）。按字节可以给出一个能算出来的上界：
#   最坏常驻 ≈ 正在跑的 workers × 32MB + queue_bytes（默认 workers × 8MB）。
# ⚠️ 下限必须是**单条 body 上限**（`_MAX_REQUEST_BODY`），不能只是 1MB：
# 准入判据是 `queued_bytes + nbytes > 预算`，而 nbytes 就是这条请求自己的大小 ——
# 预算比单条上限还小时，那条请求**永远**被自己顶出去（workers=1 时预算 8MB < 单条 32MB，
# 于是 8~32MB 的 body 在 1~2 核机器上恒定 engine_busy，空闲机器也一样）。
# 预算的用途是限制**堆积**（多条同时排队），不是限制单条：单条已由体积闸门兜住。
def _mask_queue_bytes_for(limit_bytes):
    """排队字节预算 = max(单条上限, 环境变量/池宽默认)，见上方注释的下限理由。"""
    return max(int(limit_bytes), _env_int(
        "MASKIT_MASK_QUEUE_BYTES", _MASK_WORKER_COUNT * 8 * 1024 * 1024))


_MASK_QUEUE_BYTES = _mask_queue_bytes_for(_MAX_REQUEST_BODY)
# 同时在飞的请求条数上限：即使 body 都很小，条数也要有界（防线程池队列无界增长）
_MASK_MAX_INFLIGHT = max(4, _MASK_WORKER_COUNT * 4)
_MASK_ADMISSION_LOCK = threading.Lock()
_MASK_ADMISSION = {"queued_bytes": 0, "inflight": 0, "busy": 0, "peak_queue_bytes": 0}
# 端到端超时计数（B-5）：busy 是"没准入"，timeout 是"准入了但迟迟不回来"，两者要分开看。
_MASK_TIMEOUTS = {"count": 0, "peak_wait_ms": 0.0}
# 下限 5s：0 会让每个请求都 engine_timeout，负数会让 wait_for 抛 ValueError
# （被最外层 fail-closed 兜成 503 mask_pipeline_failed）—— 都是"整个网关不可用"的配置事故，
# 由环境变量误写触发，所以在这里夹住（其余旋钮如 NER 预算同样有下限）。
_ENGINE_DEADLINE_S = max(5.0, float(_env_float("MASKIT_ENGINE_DEADLINE_S", 120.0)))
# 上游建连 / TLS 握手的**预算**（秒）。mitmproxy 12.2.3/12.3.1 在 `proxy/server.py:212` 直接
# `await asyncio.open_connection(...)`，既没有 timeout 也没有 wait_for，所以一条被丢包的
# 握手会一路走到内核 SYN 重传梯（实测 ≈127 s），而客户端在 180 s 整放弃 —— 用户看到的是
# 一句无信息量的 `Request timed out.`。addon 侧也拦不住它：`flow.kill()` 与写
# `flow.response` 都不改变客户端等待（黑洞实测 45s/50s 均拿到 0 字节）。
# 有效的执行点是取消「正在建立这一跳的那个 task」：mitmproxy 自己的
# `open_connection` 捕获 CancelledError 后会落 `server_connect_error` → 给客户端一个
# 干净的 502（实测：8 次连续熔断后客户端连接仍可用、`max_conns` 信号量不泄漏）。
# 20 s 的取值来自实测分布：健康握手 0.5–1.8 s，家里最坏一次**成功**握手 13.1 s，
# 留 1.5x 余量；卡过 20 s 的那一跳剩下的是 4/8/16/32/64 s 的重传梯，掐掉让客户端
# 立刻重试，比让它赌 127 s 好。熔断只在「请求尚未写出」时发生（判据见
# `ConnectionGovernance.stalled_before_send`），推理模型首包几分钟的请求完全豁免。
_CONNECT_STALL_S = _connect_budget(_env_float("MASKIT_CONNECT_STALL_S", 20.0))
# 关掉它（`MASKIT_CONNECT_KILL=0`）= 退回纯观测：仍然统计、仍然归因，只是不落刀。
_CONNECT_KILL = _env_int("MASKIT_CONNECT_KILL", 1) != 0 and _CONNECT_STALL_S > 0

# ── 上游响应流空闲闸：首包到了、然后彻底没声 ────────────────────────────────
# 建连闸（上面的 `_CONNECT_STALL_S`）管「请求还没写出去」，`_ENGINE_DEADLINE_S` 管
# 「脱敏阶段」，而**响应流开走之后这一层原本一个 idle 判据都没有**：上游吐完首包就
# 彻底静默时，唯一的兜底是 mitmproxy 每连接的空闲看门狗 `tcp_timeout`（默认 600 s），
# 于是 Maskit 替客户端握着一条已经死了的连接整整十分钟，客户端那边早就超时放弃了。
# 判据只能是**空闲间隔**而不是总时长：库里同时存在 876 chunks / 412 KB / 跑满 646 s
# 的合法长生成，按总时长一刀切就是在砍真请求。
# N=120 s 是保守值——比 600 s 早一个数量级，又远高于本机任何一条真流式的块间隔
# （`max_gap_s` 每次收到块都刷新、随 runtime metrics 上报，下次调 N 向这个数要，
# 不要再拍）。首包**之前**的静默一律不管：推理模型几分钟不出首包是合法的。
_SSE_IDLE_S = max(0.0, _env_float("MASKIT_SSE_IDLE_S", 120.0))
# 关掉落刀（`MASKIT_SSE_IDLE_KILL=0`）= 退回纯观测：仍然统计静默流，只是不断连接。
_SSE_IDLE_KILL = _env_int("MASKIT_SSE_IDLE_KILL", 1) != 0 and _SSE_IDLE_S > 0
# flow -> {"peer", "last_byte", "max_gap_s", "chunks", "killed"}
# 用 WeakKeyDictionary 而不是手工登记表：收尾路径有好几条（正常结束、审计下池、
# 客户端断开、异常），漏一条就是永久扣住一个 flow 对象。
_STREAM_WATCH = weakref.WeakKeyDictionary()
_STREAM_IDLE_TOTAL = {"killed": 0, "silent": 0, "ambiguous": 0,
                      "no_task": 0, "no_peer": 0}
# 观测：本机见过的最大「相邻两块间隔」。定 N 的唯一依据，别再用猜的。
_STREAM_GAP_MAX = {"s": 0.0}


def _stream_watch(flow):
    """登记一条「响应流已在跑」的 flow，返回它的观测记录（首字节那一刻调用）。

    测试用的 SimpleNamespace flow 不能当 weakref 键——那种情况返回一个不落表的临时
    记录，空闲闸自然看不到它，绝不因此让流量本身出问题（同 `_safe_transport_snapshot`
    的口径：诊断链路自己坏了不能拖累转发）。
    """
    # 取记录与登记都各自兜底：`flow.client_conn` 只有真 mitmproxy flow 才有，
    # `_STREAM_WATCH` 又只收弱引用键。这两处任一抛异常都会冒泡进 `_stream_owned`
    # 的 except，把**整条流式还原**降级成原样直通（2026-10-10 回归：只捕 TypeError
    # 时，SimpleNamespace flow 的 AttributeError 让 12+ 个流式用例一起变红）。
    # 观测链路坏了绝不能拖累转发（同 `_safe_transport_snapshot` 的口径）。
    entry = None
    try:
        entry = _STREAM_WATCH.get(flow)
    except Exception:
        entry = None
    if entry is not None:
        return entry
    entry = {"peer": None, "last_byte": time.time(),
             "max_gap_s": 0.0, "chunks": 0, "killed": False}
    try:
        peer = getattr(getattr(flow, "client_conn", None), "peername", None)
        if peer:
            entry["peer"] = tuple(peer)
        _STREAM_WATCH[flow] = entry
    except Exception:
        pass
    return entry


def _stream_watch_forget(flow):
    """流已交付完毕：不必再盯着它静默。"""
    try:
        _STREAM_WATCH.pop(flow, None)
    except Exception:
        pass


def _client_handler_tasks(tasks, peername):
    """mitmproxy 里持有这条客户端连接的那个 task。

    mitmproxy 自己结束一条静默连接的动作就是取消它
    （`proxy/server.py` 的 `on_timeout` → `transports[client].handler.cancel("timeout")`）。
    这里不另造机制，只把同一刀的预算从 600 s 提前到 `_SSE_IDLE_S`、条件收窄到
    「响应流已经开始之后」。名字对不上就退化成「不动手」= 今天的表现，而不是误杀。
    """
    return [task for task in tasks
            if task.get_name() == "client connection handler"
            and getattr(task, "client", None) == peername
            and not task.done()]


def _act_stream_idle(now=None):
    """扫一遍在跑的响应流，掐掉连续静默超预算的那条。返回本次计数。"""
    counters = dict.fromkeys(_STREAM_IDLE_TOTAL, 0)
    if not _STREAM_WATCH:
        return counters
    now = time.time() if now is None else now
    tasks = None
    for flow, entry in list(_STREAM_WATCH.items()):
        if entry["killed"]:
            continue
        idle = now - entry["last_byte"]
        if idle < _SSE_IDLE_S:
            continue
        counters["silent"] += 1
        if not _SSE_IDLE_KILL:
            continue
        if not entry["peer"]:
            # 认不出是哪条客户端连接就不动手：错杀一条健康连接的代价比漏杀大。
            counters["no_peer"] += 1
            continue
        if tasks is None:
            tasks = list(asyncio.all_tasks())
        hits = _client_handler_tasks(tasks, entry["peer"])
        if len(hits) > 1:
            counters["ambiguous"] += 1
        elif not hits:
            counters["no_task"] += 1
        else:
            entry["killed"] = True
            # 「是我们掐的」这件事必须留在 flow 上：mitmproxy 被取消的是客户端读任务，
            # 落下来的文案照旧是 `Client disconnected.`，不记这一笔就只能靠 600 s 那个
            # 窗口去反推，而 120 s 的预算根本落不进那个窗口。
            flow.metadata["shield_idle_killed"] = round(idle, 1)
            hits[0].cancel("upstream idle")
            counters["killed"] += 1
    return counters


def set_mask_workers(n):
    """重建脱敏池（压测脚本 `--workers N` 与未来的运行时调参用）。

    不提供"减容"语义：线程池无法安全收缩，只能整体换新（在飞任务由旧池跑完）。
    """
    global _MASK_POOL, _MASK_WORKER_COUNT, _MASK_QUEUE_BYTES, _MASK_MAX_INFLIGHT
    n = max(1, min(16, int(n or 1)))
    if n == _MASK_WORKER_COUNT:
        return _MASK_WORKER_COUNT
    old = _MASK_POOL
    _MASK_WORKER_COUNT = n
    # 与模块级同口径（见 _MASK_QUEUE_BYTES 的注释）：下限必须是单条 body 上限，
    # 否则换池之后大 body 的请求又会被自己的体积顶出去（恒定 engine_busy）。
    _MASK_QUEUE_BYTES = _mask_queue_bytes_for(_MAX_REQUEST_BODY)
    _MASK_MAX_INFLIGHT = max(4, _MASK_WORKER_COUNT * 4)
    _MASK_POOL = concurrent.futures.ThreadPoolExecutor(
        max_workers=n, thread_name_prefix="maskit-mask")
    try:
        old.shutdown(wait=False)
    except Exception:
        pass
    return n


def set_max_request_body(mb=None):
    """设置单条请求体上限（MiB，§H4a）。默认 32，范围 1~256。返回生效字节数。

    与面板侧 `_clamp_max_request_body_mb` 同口径（两处各写一份，靠
    `ConstantParityTests` 钉住）。抬高上限会同时抬高两样东西：
      · 内存预算：最坏常驻 ≈ 池宽 × 单条上限；
      · 单条脱敏耗时：实测 ≈112 ms/MiB（GIL 串行化的纯 Python + re）。
    因此排队字节预算必须跟着抬（`_MASK_QUEUE_BYTES` 的下限就是单条上限，
    否则大 body 会被自己的体积顶出准入，空闲机器也恒定 engine_busy）。
    """
    global _MAX_REQUEST_BODY, _MASK_QUEUE_BYTES
    if mb is None:
        _MAX_REQUEST_BODY = _DEFAULT_MAX_REQUEST_BODY
    else:
        try:
            n = int(float(mb))
        except (TypeError, ValueError):
            n = 32
        n = max(1, min(256, n))
        _MAX_REQUEST_BODY = n * 1024 * 1024
    _MASK_QUEUE_BYTES = _mask_queue_bytes_for(_MAX_REQUEST_BODY)
    return _MAX_REQUEST_BODY


def _mask_admit(nbytes):
    """准入判定（A-6/B-4）：字节预算 + 条数上限，**必须在任何签发副作用之前**。

    返回 True 表示已占额，调用方必须在 worker 真正开跑时调用 `_mask_release`
    把"排队中"的名额换成"在跑"（字节数在开跑时就减掉，队列预算只约束排队）。
    """
    with _MASK_ADMISSION_LOCK:
        if (_MASK_ADMISSION["queued_bytes"] + nbytes > _MASK_QUEUE_BYTES
                or _MASK_ADMISSION["inflight"] >= _MASK_MAX_INFLIGHT):
            _MASK_ADMISSION["busy"] += 1
            return False
        _MASK_ADMISSION["queued_bytes"] += max(0, int(nbytes))
        _MASK_ADMISSION["inflight"] += 1
        if _MASK_ADMISSION["queued_bytes"] > _MASK_ADMISSION["peak_queue_bytes"]:
            _MASK_ADMISSION["peak_queue_bytes"] = _MASK_ADMISSION["queued_bytes"]
        return True


def _mask_release(nbytes):
    """请求彻底结束（成功/失败/超时）时归还 **in-flight 名额**。

    ⚠️ 这里**不再**扣 `queued_bytes`（0.6.0 修）：排队的字节在 worker 开跑时已由
    `_mask_dequeued` 扣过一次，再扣一次会抹掉**别的请求**的排队字节 —— 并发下
    `queued_bytes` 会系统性偏小，B-4 的内存天花板随之失效（实测：A 出队后 B 入队，
    A 结束时 B 的字节被抹成 0）。`nbytes` 参数保留是为了调用点签名一致与可读性，
    不再参与扣减。
    """
    with _MASK_ADMISSION_LOCK:
        _MASK_ADMISSION["inflight"] = max(0, _MASK_ADMISSION["inflight"] - 1)


def _mask_abandon(nbytes):
    """请求**从未开跑**就被放弃（提交进线程池失败）时归还全部名额。

    单独的入口是必须的：worker 没跑 → 它的 `finally` 不会执行 → `_mask_dequeued`
    与 `_mask_release` 都不会被调用。只还 inflight 会漏掉排队字节（内存预算被
    永久占用），只还不扣字节会漏掉名额（准入池被锁死）。两者都在这里还。
    """
    with _MASK_ADMISSION_LOCK:
        _MASK_ADMISSION["inflight"] = max(0, _MASK_ADMISSION["inflight"] - 1)
        _MASK_ADMISSION["queued_bytes"] = max(0, _MASK_ADMISSION["queued_bytes"] - max(0, int(nbytes)))


def _mask_dequeued(nbytes):
    """worker 真正开跑：从"排队字节"里扣掉（在跑的由 workers 数量天然有界）。"""
    with _MASK_ADMISSION_LOCK:
        _MASK_ADMISSION["queued_bytes"] = max(0, _MASK_ADMISSION["queued_bytes"] - max(0, int(nbytes)))


def mask_pool_stats():
    """脱敏池/队列指标（C-1 的 /api/engine/metrics + 一键自检都读这里）。"""
    depth = None
    try:
        depth = int(_MASK_POOL._work_queue.qsize())
    except Exception:
        depth = None
    with _MASK_ADMISSION_LOCK:
        adm = dict(_MASK_ADMISSION)
        # 快照必须与写入持**同一把锁**：`count` / `peak_wait_ms` 由工作线程与事件循环
        # 线程更新，锁外读会拿到半更新值（典型是“计数已加、峰值还是旧的”）。
        adm["engine_timeouts"] = _MASK_TIMEOUTS["count"]
        adm["peak_wait_ms"] = round(float(_MASK_TIMEOUTS["peak_wait_ms"]), 1)
    adm.update({
        "workers": _MASK_WORKER_COUNT,
        "queue_bytes_limit": _MASK_QUEUE_BYTES,
        "max_inflight": _MASK_MAX_INFLIGHT,
        "queue_depth": depth,
        "deadline_s": _ENGINE_DEADLINE_S,
        "busy_total": adm.get("busy", 0),
    })
    return adm


async def _await_with_deadline(fut, timeout_s, cancel_signal=None):
    """Wait without cancelling the actual worker; client abort still completes the hook."""
    if cancel_signal is None:
        return await asyncio.wait_for(asyncio.shield(fut), timeout=timeout_s)
    shielded = asyncio.shield(fut)
    aborted = asyncio.create_task(cancel_signal.wait())
    try:
        finished, _ = await asyncio.wait((shielded, aborted), timeout=max(0.0, timeout_s),
                                         return_when=asyncio.FIRST_COMPLETED)
        # Surface waiter failures instead of misreporting them as timeouts.
        if aborted in finished:
            aborted.result()
        # Client termination wins a simultaneous worker completion: no late success.
        if cancel_signal.is_set():
            raise _ClientFlowCancelled()
        if shielded in finished:
            return shielded.result()
        raise asyncio.TimeoutError()
    finally:
        if shielded.done() and not shielded.cancelled():
            shielded.exception()
        else:
            shielded.cancel()  # only the shield wrapper, never the running worker
        aborted.cancel()
        await asyncio.gather(aborted, return_exceptions=True)


# ── WebSocket / Responses 适配层 ────────────────────────────────────────────
# 这一层只做“搬运”：分类帧、调用既有 mask_body / _restore_sse_data、把结果写回
# WebSocketMessage。脱敏规则、NER、占位符复用、出口复检全部复用 HTTP 链路，
# 避免 WS 出现第二套口径。


def _ws_flow_key(flow) -> str:
    value = getattr(flow, "id", None)
    return str(value) if value else str(id(flow))


def _is_websocket_upgrade(flow) -> bool:
    try:
        headers = getattr(flow.request, "headers", None) or {}
        upgrade = (headers.get("upgrade", "") or "").lower()
        connection = (headers.get("connection", "") or "").lower()
        if "websocket" in upgrade and ("upgrade" in connection or not connection):
            return True
        # HTTP/2 extended CONNECT（RFC 8441）：没有 Upgrade 头，用 :protocol。
        return (headers.get(":protocol", "") or "").lower() == "websocket"
    except Exception:
        return False


def _is_http2_websocket(flow) -> bool:
    try:
        headers = getattr(flow.request, "headers", None) or {}
        return (headers.get(":protocol", "") or "").lower() == "websocket"
    except Exception:
        return False


def _ws_mode_for_path(path: str, profile=None) -> str:
    """只认 Responses 的 WS 端点；Realtime/Live 等音视频协议不冒充支持。

    2026-12-16 收紧：原先 `endswith("/responses")` 把任意 `/x/responses` 自建端点
    也当成 Responses 协议，帧会被按 Responses 解析——不是这个协议时表现为「整条
    连接被误判/误改」，而不是干净地在握手阶段拒绝。现在只认 `/v1/responses`
    （各家官方与中转的常见形态）与裸 `/responses`；订阅通道额外允许当前 profile
    的 `ws_paths` 精确声明（如 Codex 的 `/backend-api/codex/responses`）；其它形态
    走 `MASKIT_WS_EXTRA_PATHS` 显式放行，其余一律进「不支持协议」分支（FAIL_CLOSED
    下握手 403）。
    """
    clean = (path or "").split("?", 1)[0].rstrip("/")
    if not clean:
        return ""
    if isinstance(profile, dict):
        for wp in (profile.get("ws_paths") or ()):
            w = str(wp or "").split("?", 1)[0].rstrip("/")
            if w and clean == w:
                return "responses"
        # 5803 订阅通道严格按 profile 声明裁决：仅 openai_responses 协议额外允许
        # /v1/responses（例如用户手动为 Codex 添加 api.openai.com 时），其它未声明
        # ws_paths 的 profile（如 agy / claude）不穿透到通用 /v1/responses 兜底。
        if str(profile.get("protocol") or "").strip().lower() == "openai_responses":
            if clean.endswith("/v1/responses") or clean == "/responses":
                return "responses"
        return ""
    if clean.endswith("/v1/responses") or clean == "/responses":
        return "responses"
    for extra in _WS_EXTRA_PATHS:
        if clean == extra or clean.endswith(extra):
            return "responses"
    return ""


def _ws_conn(flow):
    with _WS_LOCK:
        return _WS_CONNS.get(_ws_flow_key(flow))


def _ws_block_handshake(flow, host, path, up_name, source, reason, status=403):
    payload = json.dumps({
        "error": {
            "type": "invalid_request_error",
            "code": "shield_ws_blocked",
            "reason": reason,
            "message": "Maskit 未对该 WebSocket 协议建立脱敏通道，已阻断。",
        }
    }, ensure_ascii=False).encode("utf-8")
    flow.response = http.Response.make(
        status, payload,
        {"content-type": "application/json", "x-should-retry": "false"},
    )
    _emit("BLOCK", host=host, method="GET", path=(path or "").split("?")[0],
          reason=reason, block_source="engine", upstream=up_name, **source)
    return True


def _ws_handle_handshake(flow, host, path, orig_path, up_name, source, profile=None):
    """在 HTTP request 钩子里接住 WS 握手。

    返回 True 表示已经处理（建立会话或明确阻断），调用方必须 return；
    False 只用于“过滤关闭且不是目标”的透明转发。
    """
    if not FILTER_ENABLED:
        flow.metadata["shield_filter_off"] = True
        flow.metadata["shield_ws_passthrough"] = True
        _emit_skip(host, "GET", path, "filter_disabled", source=source, upstream=up_name)
        return True
    if not WS_ENABLED:
        if FAIL_CLOSED:
            return _ws_block_handshake(flow, host, path, up_name, source,
                                       "ws_disabled")
        flow.metadata["shield_ws_passthrough"] = True
        _emit_skip(host, "GET", path, "ws_disabled_passthrough",
                   source=source, upstream=up_name)
        return True
    if _is_http2_websocket(flow):
        # RFC 8441 extended CONNECT 在 mitmproxy 12 没有与 HTTP/1.1 Upgrade
        # 相同的 101/帧钩子；宁可明确拒绝，也不能让帧绕过逐帧脱敏。
        if FAIL_CLOSED:
            return _ws_block_handshake(flow, host, path, up_name, source,
                                       "ws_http2_unsupported")
        flow.metadata["shield_ws_passthrough"] = True
        _emit_skip(host, "CONNECT", path, "ws_http2_unsupported_passthrough",
                   source=source, upstream=up_name)
        return True
    mode = _ws_mode_for_path(path, profile=profile) or _ws_mode_for_path(orig_path, profile=profile)
    if not mode:
        # Realtime / Gemini Live / 任意自建 WS：没有逐帧协议实现就不能假装支持。
        # FAIL_CLOSED 下必须 403，否则帧会以明文穿过代理（这正是 issue #57 的现状）。
        if FAIL_CLOSED:
            return _ws_block_handshake(flow, host, path, up_name, source,
                                       "ws_unsupported_protocol")
        flow.metadata["shield_ws_passthrough"] = True
        _emit_skip(host, "GET", path, "ws_unsupported_protocol_passthrough",
                   source=source, upstream=up_name)
        return True
    conn_sid = "ws-" + uuid.uuid4().hex
    key = _ws_flow_key(flow)
    conn = _wsproto.WsConnection(
        flow_id=key, conn_sid=conn_sid, mode=mode, path=path,
        host=host, upstream=up_name or "", source=dict(source or {}),
    )
    # 检查与占位必须在同一临界区：否则两个并发握手会同时看到 len < 上限，
    # 双双插入后把 64 条硬上限突破。
    too_many = False
    with _WS_LOCK:
        if len(_WS_CONNS) >= _WS_MAX_CONNECTIONS:
            too_many = True
        else:
            _WS_CONNS[key] = conn
    if too_many:
        return _ws_block_handshake(flow, host, path, up_name, source,
                                   "ws_connection_limit", status=503)
    _new_session(conn_sid, source)
    s = _session_get(conn_sid)
    if s is not None:
        s["ws_live"] = True
        s["ws_created"] = time.time()
        s["ws_flow_id"] = key
        s["ws_mode"] = mode
    flow.metadata["session_id"] = conn_sid
    flow.metadata["shield_ws"] = True
    flow.metadata["shield_ws_conn"] = conn_sid
    flow.metadata["shield_ws_mode"] = mode
    flow.metadata["shield_ws_path"] = path
    flow.metadata["shield_orig_path"] = orig_path
    flow.metadata["shield_upstream"] = up_name or ""
    flow.metadata["shield_ws_live"] = True
    return True


def _ws_ensure_conn(flow):
    """websocket_start 兜底：正常握手已建；单测/异常路径按 metadata 懒建。"""
    conn = _ws_conn(flow)
    if conn is not None:
        return conn
    sid = (getattr(flow, "metadata", None) or {}).get("session_id")
    if not sid:
        return None
    # 会话已经被 `_sweep` 的 12h 硬回收或错误路径摘掉时，绝不能再凭
    # metadata 里的旧 sid 懒建一个新连接：那会让后续帧以“没有映射”的
    # 状态继续走，表现就是占位符不再还原（甚至把后续帧当透传）。
    if _session_get(sid) is None:
        return None
    mode = (getattr(flow, "metadata", None) or {}).get("shield_ws_mode") or "responses"
    conn = _wsproto.WsConnection(
        flow_id=_ws_flow_key(flow), conn_sid=sid, mode=mode,
        path=(getattr(flow.request, "path", "") or ""),
        host=_upstream_host_of(flow),
        upstream=(flow.metadata.get("shield_upstream") or ""),
        source=dict((_session_get(sid) or {}).get("source") or {}),
    )
    with _WS_LOCK:
        _WS_CONNS[_ws_flow_key(flow)] = conn
    return conn


def _ws_items(sid, origs, role_texts=None):
    """构造 MASK/RESTORE 的 items，字段口径与 HTTP 链路一致（凭据只给摘要）。"""
    s = _session_get(sid) or {}
    fwd = s.get("fwd") or {}
    labels = s.get("labels") or {}
    items = []
    for orig in list(origs or ())[:30]:
        tok = fwd.get(orig, "")
        if not tok:
            continue
        m = _PLACEHOLDER_PARTS_RX.match(tok)
        label = labels.get(orig, "")
        item = {
            "tok": tok,
            "label": label,
            "hash": m.group(2) if m else "",
            "length": len(orig),
            "preview": _preview(orig, label),
        }
        if is_credential(label):
            item["cred"] = True
            item["digest"] = _cred_digest(orig)
        else:
            item["original"] = orig
        roles = _hit_roles_for(orig, role_texts or {})
        if roles:
            item["roles"] = roles[:6]
        if len(orig) <= 2:
            item["short"] = True
        items.append(item)
    return items


def _ws_mask_worker(raw: bytes, sid: str, deadline, cancel_event):
    """在 _MASK_POOL 线程里执行一帧 response.create 的脱敏。"""
    write_runtime_metrics()
    _mask_dequeued(len(raw))
    old_control = getattr(_MASK_WORK_CONTEXT, "control", None)
    _MASK_WORK_CONTEXT.control = (deadline, cancel_event)
    _recent_in_use_clear()
    try:
        _check_mask_work(deadline, cancel_event)
        text = raw.decode("utf-8")
        obj = json.loads(text)
        if not isinstance(obj, dict):
            raise ValueError("ws request must be a JSON object")
        s = _session_get(sid) or {}
        before_fwd = set((s.get("fwd") or {}).keys())
        # 多轮 WS 共用 conn_sid：本帧脱敏前清零 last_hits（仅作本轮命中记录，不影响 fwd/rev 映射），
        # 确保 Turn 2+ 再次复用 Turn 1 已出现敏感词时 MASK 事件 count/items 正确而非归零。
        saved_last_hits = set(s.get("last_hits") or ())
        if isinstance(s, dict) and s:
            s["last_hits"] = set()
        before_restored = int(s.get("restored", 0) or 0)
        before_tokens = len(s.get("restored_tokens") or ())
        before_unresolved = int(s.get("unresolved", 0) or 0)
        budget = _ner_req_budget(len(raw))
        with _ner_doc_budget(budget, deadline=deadline, cancel_event=cancel_event):
            scan_scope = _request_scope(obj)
            role_texts = _collect_role_texts(obj)
            _ner_prefetch_newest_first(obj, budget)
            masked = mask_body(text, sid)
            ner_skips = _ner_skips_of_this_round()
            ner_metrics = _ner_metric_fields()
        _check_mask_work(deadline, cancel_event)
        if not isinstance(masked, str):
            raise ValueError("mask_body did not return text")
        s = _session_get(sid) or {}
        new_origs = set((s.get("fwd") or {}).keys()) - before_fwd
        frame_hits = set(s.get("last_hits") or ())
        if isinstance(s, dict) and s:
            s["last_hits"] = saved_last_hits | frame_hits
        hit_origs = (new_origs | frame_hits) & set((s.get("fwd") or {}).keys())
        return {
            "masked": masked.encode("utf-8"),
            "changed": masked != text,
            "new_origs": new_origs,
            "hit_origs": hit_origs,
            "count": len(hit_origs),
            "new_count": len(new_origs),
            "scan_scope": scan_scope,
            "role_texts": role_texts,
            "ner_skips": ner_skips,
            "ner_metrics": ner_metrics,
            "before_restored": before_restored,
            "before_tokens": before_tokens,
            "before_unresolved": before_unresolved,
        }
    finally:
        _MASK_WORK_CONTEXT.control = old_control
        _recent_in_use_clear()
        _mask_release(len(raw))


def _swallow_future_exception(fut):
    """取走已完成 Future 的异常，避免 asyncio 打印「exception was never retrieved」。"""
    try:
        if not fut.cancelled():
            fut.exception()
    except Exception:
        pass


async def _ws_mask_payload(raw: bytes, sid: str):
    """异步等待一帧脱敏；返回 (结果, 错误码)。"""
    if len(raw) > _MAX_REQUEST_BODY:
        return None, "ws_frame_too_large"
    if not _mask_admit(len(raw)):
        return None, "ws_mask_busy"
    deadline = time.monotonic() + _ENGINE_DEADLINE_S
    cancel = threading.Event()
    try:
        fut = _MASK_POOL.submit(_ws_mask_worker, raw, sid, deadline, cancel)
    except Exception:
        _mask_abandon(len(raw))
        return None, "ws_mask_submit_failed"
    try:
        result = await _await_with_deadline(asyncio.wrap_future(fut), _ENGINE_DEADLINE_S)
        return result, ""
    except asyncio.TimeoutError:
        # 超时后必须**通知 worker 停手**（2026-12-16）：`_await_with_deadline` 内部是
        # `asyncio.shield`，超时只放弃等待、**不取消**底层任务 —— worker 会继续把
        # 这一帧脱敏完并把映射写进会话，而这一帧已经被丢弃、永远不会上行。后果是
        # 白占 GIL 与线程名额（把同池其它帧一起拖慢），且会话里多出一批「从未出网」
        # 的映射。置位 cancel_event 后 `_check_mask_work` 会在下一个检查点抛错，
        # worker 走 finally 归还名额。
        cancel.set()
        try:
            # 还在排队（没开跑）就直接撤掉：撤掉后 worker 的 finally 不会执行，
            # 必须自己归还准入名额（见 `_mask_abandon` 的注释）。
            if fut.cancel():
                _mask_abandon(len(raw))
            else:
                fut.add_done_callback(_swallow_future_exception)
        except Exception:
            pass
        return None, "ws_mask_timeout"
    except Exception:
        cancel.set()
        try:
            fut.add_done_callback(_swallow_future_exception)
        except Exception:
            pass
        return None, "ws_mask_failed"


def _ws_inject_error(flow, conn, reason: str, code: str = "shield_ws_blocked"):
    payload = json.dumps({
        "type": "error",
        "status": 503,
        "error": {
            "type": "server_error",
            "code": code,
            "message": "Maskit blocked this WebSocket frame (%s)" % reason,
        },
    }, ensure_ascii=False).encode("utf-8")
    try:
        ctx.master.commands.call("inject.websocket", flow, True, payload, True)
    except Exception as exc:
        _log("[ws] inject error failed: %s: %s" % (type(exc).__name__, exc))


def _ws_block_frame(flow, conn, message, reason: str, emit=True):
    """丢帧 + 注入一次结构化 error，并让连接进入 blocked（后续帧全部丢弃）。

    `emit=False` 用于调用方已经自己记过事件（如出口复检命中真拦时带 leaked 明细），
    避免同一帧产生两条 BLOCK。
    """
    if message is not None:
        try:
            message.drop()
        except Exception:
            pass
    if conn is not None and not conn.blocked:
        conn.blocked = True
        _ws_inject_error(flow, conn, reason)
    if emit:
        _emit("BLOCK", host=(conn.host if conn else _upstream_host_of(flow)),
              method="WS", path=((conn.path if conn else flow.request.path) or "").split("?")[0],
              sid=(conn.conn_sid if conn else flow.metadata.get("session_id")),
              reason=reason, block_source="engine",
              upstream=(conn.upstream if conn else flow.metadata.get("shield_upstream") or ""),
              **((conn.source if conn else {}) or {}))


def _ws_drop_server_frame(flow, conn, message, reason: str):
    """服务端方向坏帧：只丢这一帧，**不把连接置为 blocked**。

    为什么与客户端方向不同（2026-12-16 定案）：客户端帧解析失败意味着「有一帧
    未脱敏的明文可能上行」，必须整条连接 fail-closed；而服务端帧解析失败的代价
    只是「这一帧没被还原」——占位符漏给客户端，**没有明文出网风险**。原先一律
    走 `_ws_block_frame`，代价是长会话从此每帧都被丢（实测等价于整条 Codex
    会话报废），而安全性收益是零。

    只在头几条注入 error / 记事件：上游把整条流换成二进制时每帧都注入，会在
    客户端堆出几十条错误事件。丢弃总数仍进 RESTORE 的 `ws_dropped_frames`。
    """
    if message is not None:
        try:
            message.drop()
        except Exception:
            pass
    if conn is None:
        return
    conn.dropped_server = int(getattr(conn, "dropped_server", 0) or 0) + 1
    if conn.dropped_server > _WS_MAX_DROP_EVENTS:
        return
    _ws_inject_error(flow, conn, reason)
    _emit("BLOCK", host=conn.host, method="WS",
          path=(conn.path or "").split("?")[0], sid=conn.conn_sid,
          reason=reason, block_source="engine", ws_scope="frame",
          ws_dropped_frames=conn.dropped_server,
          upstream=conn.upstream, **((conn.source or {}) or {}))


def _ws_flush_pending(flow, conn) -> int:
    """WS 终态前把各通道滞留的 pending 残段克隆成合法 JSON 帧注入给客户端。"""
    s = _session_get(conn.conn_sid) or {}
    pending = s.get("pending") or {}
    if not pending:
        return 0
    tmpls = s.get("flush_tmpl") or {}
    flushed = 0
    for channel in list(pending.keys()):
        raw_tail = pending.pop(channel, "")
        tmpl_json = tmpls.pop(channel, "")
        if not raw_tail:
            continue
        leftover = _restore_text(raw_tail, conn.conn_sid, escape=False)
        if not leftover:
            continue
        ev_text = _build_flush_event(tmpl_json, channel, leftover) if tmpl_json else ""
        if ev_text:
            data_line = next((ln[6:] for ln in ev_text.splitlines() if ln.startswith("data: ")), "")
            if data_line:
                try:
                    ctx.master.commands.call(
                        "inject.websocket", flow, True, data_line.encode("utf-8"), True
                    )
                    flushed += 1
                    continue
                except Exception as exc:
                    _log("[ws] flush inject failed: %s: %s" % (type(exc).__name__, exc))
        # 无法补发时仍记入 ws_dropped_fragments 留痕，绝不抛未捕获异常
        s["ws_dropped_fragments"] = int(s.get("ws_dropped_fragments", 0) or 0) + 1
    return flushed


def _ws_clear_channels(sid: str) -> int:
    s = _session_get(sid) or {}
    pending = s.get("pending") or {}
    dropped = len(pending)
    pending.clear()
    (s.get("flush_tmpl") or {}).clear()
    if dropped:
        s["ws_dropped_fragments"] = int(s.get("ws_dropped_fragments", 0) or 0) + dropped
    return dropped


def _ws_emit_restore(flow, conn, turn):
    s = _session_get(conn.conn_sid) or {}
    fwd = s.get("fwd") or {}
    items = _ws_items(conn.conn_sid, set(fwd.keys()), s.get("role_texts") or {})
    restored = int(s.get("restored", 0) or 0) - int(turn.base_restored or 0)
    tokens = len(s.get("restored_tokens") or ()) - int(turn.base_restored_tokens or 0)
    unresolved = int(s.get("unresolved", 0) or 0) - int(turn.base_unresolved or 0)
    answer = turn.text(4000)
    reasoning = turn.thinking(4000)
    sections = _assistant_dialog_sections([reasoning], [answer])
    dialog = _redact_credentials(_redact_session_credentials("\n\n".join(sections), s))
    _emit("RESTORE", host=conn.host, method="WS", path=(conn.path or "").split("?")[0],
          sid=conn.conn_sid, count=len(fwd), new_count=turn.new_count,
          restored=max(0, restored), restored_tokens=max(0, tokens),
          unresolved=max(0, unresolved), masked_total=len(fwd), items=items,
          upstream=conn.upstream, model=turn.model, dialog=dialog,
          stream_mode="ws", ws_turn=turn.index, ws_status=turn.status,
          dropped_fragments=int(s.get("ws_dropped_fragments", 0) or 0),
          ws_dropped_frames=int(getattr(conn, "dropped_server", 0) or 0),
          mask_ms=round((time.time() - turn.started_at) * 1000, 1),
          **({"usage": turn.usage} if turn.usage else {}),
          **(conn.source or {}))


async def _ws_on_client_message(flow, conn, message):
    raw = bytes(getattr(message, "content", b"") or b"")
    conn.note_client(len(raw))
    if conn.blocked:
        message.drop()
        return
    if len(raw) > _MAX_REQUEST_BODY:
        _ws_block_frame(flow, conn, message, "ws_frame_too_large")
        return
    kind, payload, err = _wsproto.classify_client_frame(raw, getattr(message, "is_text", True))
    if kind in (_wsproto.CLIENT_BINARY, _wsproto.CLIENT_INVALID):
        _ws_block_frame(flow, conn, message, "ws_bad_client_frame")
        return
    if kind == _wsproto.CLIENT_CANCEL:
        if conn.active is not None:
            conn.active.status = "cancelled"
        _touch(conn.conn_sid)
        return
    if kind == _wsproto.CLIENT_OTHER and payload is None:
        _ws_block_frame(flow, conn, message, "ws_unsupported_client_frame")
        return

    turn = None
    if kind == _wsproto.CLIENT_CREATE:
        model = payload.get("model") if isinstance(payload.get("model"), str) else ""
        # 同一连接上客户端直接发下一条 response.create（上一轮没有 completed）：
        # begin_turn 内部只会把旧 turn 标 superseded，不会发 RESTORE；补一条，
        # 否则上一轮已还原的内容只存在于内存并被静默丢掉。
        old_turn = conn.active
        if old_turn is not None and not old_turn.done:
            conn.finish_turn("superseded")
            _ws_emit_restore(flow, conn, old_turn)
        # 新轮开始前必须清掉上一轮残留的半截占位符；否则旧轮的 pending
        # 会和新轮的增量拼到同一个通道里，导致文本错位/错还原。
        if old_turn is not None:
            _ws_clear_channels(conn.conn_sid)
        turn = conn.begin_turn(model)
        # 单连接长会话不能因为轮次多就整条断掉：只淘汰最旧的已结束轮次，
        # 当前轮与仍在进行的轮次保留（同时保留映射由 session TTL/连接生命周期管）。
        while len(conn.turns) > _WS_MAX_TURNS:
            old_idx = next((i for i, t in enumerate(conn.turns) if t.done), None)
            if old_idx is None:
                # 理论上只有当前轮在进行；不要为了满足上限把当前轮也从
                # 记账里挤掉（那会让 RESTORE 丢失）。
                break
            conn.turns.pop(old_idx)
    elif conn.active is not None:
        turn = conn.active

    s = _session_get(conn.conn_sid) or {}
    if turn is not None and kind == _wsproto.CLIENT_CREATE:
        turn.base_fwd = len(s.get("fwd") or {})
        turn.base_restored = int(s.get("restored", 0) or 0)
        turn.base_restored_tokens = len(s.get("restored_tokens") or ())
        turn.base_unresolved = int(s.get("unresolved", 0) or 0)
    result, error = await _ws_mask_payload(raw, conn.conn_sid)
    if error or not result or "masked" not in result:
        _ws_clear_channels(conn.conn_sid)
        _ws_block_frame(flow, conn, message, error or "ws_mask_failed")
        return
    # 严格模式闸门（§B3，与 HTTP 链路同口径）：开启「语义检测必须完整」后，
    # 本帧出现 degraded 类降级即阻断、不放行出网。
    _ws_ner_skips = result.get("ner_skips") or {}
    if NER_REQUIRE_COMPLETE and inspection.has_blocking_reason(_ws_ner_skips):
        _ws_clear_channels(conn.conn_sid)
        _ws_block_frame(flow, conn, message, "semantic_incomplete")
        return
    # ── 出口前复检（2026-12-16 补齐，与 HTTP 链路同口径）──────────────────
    # HTTP 侧在 `_request_impl` 里有「脱敏后回头再扫一遍」的最后一道网，WS 侧原先
    # **完全没有**：规则漏了 / 覆盖项算错了的值会在长连接上逐帧出网，而长连接正是
    # 逐帧发送、没有整包二次确认的形态。
    # 处置口径与 HTTP 完全一致：默认只记 EGRESS_NOTE（`decision=flagged`），
    # `MASKIT_EGRESS_BLOCK=1` 才真拦 —— WS 没有 503 可回，真拦 = 丢这一帧 + 注入
    # 结构化 error + 连接进入 blocked。
    _masked_text = result["masked"].decode("utf-8", errors="replace")
    _sess_egress = _session_get(conn.conn_sid) or {}
    _needles = _mask_egress_needles(
        _sess_egress.get("fwd") or {}, _sess_egress.get("labels") or {},
        result.get("new_origs") or set(),
    )
    if _needles:
        try:
            _leaked = _mask_egress_verify(_masked_text, _needles, conn.conn_sid)
        except Exception:
            _leaked = False
        if _leaked:
            _blocking = bool(_MASK_EGRESS_BLOCK)
            _leaked_items = _leaked_values(_masked_text, _needles,
                                           _sess_egress.get("labels") or {})
            _new, _suppressed = _egress_flagged_dedup(conn.host, _leaked_items) \
                if not _blocking else (True, 0)
            if _new:
                _emit("BLOCK" if _blocking else "EGRESS_NOTE",
                      host=conn.host, method="WS",
                      path=(conn.path or "").split("?")[0], sid=conn.conn_sid,
                      reason="egress_verify", block_source="egress",
                      bytes=len(_masked_text),
                      decision="blocked" if _blocking else "flagged",
                      leaked=_leaked_items,
                      **(({"suppressed": _suppressed}) if _suppressed else {}),
                      msg=("脱敏后仍能匹配到本次登记的原文，该帧已丢弃（未上行）"
                           if _blocking else
                           "脱敏后仍能匹配到本次登记的原文（仅记录，帧照常上行）"),
                      upstream=conn.upstream, **((conn.source or {}) or {}))
            if _blocking:
                _ws_clear_channels(conn.conn_sid)
                # 事件已在上方带 leaked 明细记过，这里不再重复发一条 BLOCK。
                _ws_block_frame(flow, conn, message, "egress_verify", emit=False)
                return
    message.content = result["masked"]
    s = _session_get(conn.conn_sid) or {}
    if turn is not None:
        turn.mask_count = int(result["count"] or 0)
        turn.new_count = int(result["new_count"] or 0)
        turn.new_origs = result["new_origs"]
        s["role_texts"] = result.get("role_texts") or {}
    _touch(conn.conn_sid)
    _emit(
        "MASK", host=conn.host, method="WS", path=(conn.path or "").split("?")[0],
        sid=conn.conn_sid, count=int(result["count"] or 0),
        new_count=int(result["new_count"] or 0), masked_total=len(s.get("fwd") or {}),
        items=_ws_items(conn.conn_sid, result["hit_origs"], result.get("role_texts") or {}),
        upstream=conn.upstream, model=(turn.model if turn else ""),
        dialog=_redact_credentials(_extract_chat_dialog(raw, 4000)),
        req_preview=_redact_credentials(_body_preview(raw, 800)),
        scan_scope=result.get("scan_scope") or {},
        stream_mode="ws", ws_turn=(turn.index if turn else 0),
        mask_ms=round((time.time() - (turn.started_at if turn else time.time())) * 1000, 1),
        **({"ner_truncated": True, "ner_skip_reasons": result.get("ner_skips")}
           if inspection.degraded_reasons(result.get("ner_skips") or {}) else {}),
        **(result.get("ner_metrics") or {}),
        **(conn.source or {}),
    )


def _ws_on_server_message(flow, conn, message):
    raw = bytes(getattr(message, "content", b"") or b"")
    conn.note_server(len(raw))
    if conn.blocked:
        message.drop()
        return
    if len(raw) > _MAX_REQUEST_BODY:
        _ws_drop_server_frame(flow, conn, message, "ws_frame_too_large")
        return
    kind, payload, err = _wsproto.classify_server_frame(raw, getattr(message, "is_text", True))
    if kind in (_wsproto.SERVER_BINARY, _wsproto.SERVER_INVALID):
        # 服务端方向没有明文出网风险（丢一帧 = 这一帧没还原，占位符漏给客户端），
        # 所以只丢帧、不断连接 —— 见 `_ws_drop_server_frame` 的注释。
        _ws_drop_server_frame(flow, conn, message, "ws_bad_server_frame")
        return
    if payload is None:
        return
    etype = _wsproto.event_type(payload)
    with _WS_LOCK:
        turn = conn.active
    if turn is None and etype in _wsproto.RESPONSES_TEXT_EVENTS:
        # 服务端主动开始一条 response（或客户端帧未被观测到）时也要有轮次记账，
        # 否则 RESTORE 会丢，用户只看到 MASK 没有还原。
        turn = conn.begin_turn("")
        _ws_clear_channels(conn.conn_sid)
    if turn is not None:
        turn.frames += 1

    if _wsproto.should_reset_channels(payload):
        _ws_clear_channels(conn.conn_sid)

    before_snapshot = ""
    if etype in _wsproto.RESPONSES_TEXT_EVENTS:
        try:
            before_snapshot = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                         separators=(",", ":"))
        except Exception:
            before_snapshot = ""
    s = _session_get(conn.conn_sid) or {}
    before = (int(s.get("restored", 0) or 0),
              len(s.get("restored_tokens") or ()),
              int(s.get("degraded", 0) or 0),
              int(s.get("unresolved", 0) or 0))
    try:
        _restore_sse_data(payload, conn.conn_sid, final=False,
                          final_prefixes=_WS_NO_FINAL_PREFIXES)
    except Exception as exc:
        _log("[ws] restore failed: %s: %s" % (type(exc).__name__, exc))
        _ws_drop_server_frame(flow, conn, message, "ws_restore_failed")
        return
    s = _session_get(conn.conn_sid) or {}
    after = (int(s.get("restored", 0) or 0),
             len(s.get("restored_tokens") or ()),
             int(s.get("degraded", 0) or 0),
             int(s.get("unresolved", 0) or 0))
    changed = before != after
    if etype in _wsproto.RESPONSES_TEXT_EVENTS:
        try:
            after_snapshot = json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                        separators=(",", ":"))
        except Exception:
            after_snapshot = before_snapshot
        changed = changed or (before_snapshot != after_snapshot)
    if changed:
        try:
            message.content = json.dumps(
                payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        except Exception:
            _ws_drop_server_frame(flow, conn, message, "ws_reserialize_failed")
            return

    # ── 响应侧扫描（2026-12-16 补齐，与 HTTP 链路同口径）──────────────────
    # `_scan_response` 抓的是「还原后的内容里出现本会话没脱敏过的敏感值」——模型
    # 自己吐出来的 / 训练数据泄漏。WS 侧原先**完全没有这一层**：长连接上模型每帧
    # 吐一个手机号，日志里一条告警都没有。
    # · 逐帧扫一遍：覆盖「值完整落在这一帧里」的情形，连接中途断掉（没有终止
    #   事件）也能留下证据；
    # · 终止事件再扫一次**还原后的 delta 拼接文本**（`turn.text()`）：流式里手机号
    #   被切成两帧是常态，而逐帧 JSON 之间隔着帧壳，拼接后才连得起来。
    #   （HTTP 流式侧累积的是带 `data:` 帧壳的原文，跨事件拆开的值同样扫不到；
    #   WS 这里用还原后的 delta 拼接，是能拿到的更准口径。）
    # 只读不改帧、异常静默（见 `_scan_response` 自身约定）；重复值由
    # `_scan_warn_dedup` 降频，不会刷屏。
    try:
        _scan_frame_text = (json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                            if changed else raw.decode("utf-8", errors="replace"))
    except Exception:
        _scan_frame_text = ""
    if _scan_frame_text:
        _scan_response(flow, conn.conn_sid, conn.host, "WS",
                       (conn.path or "").split("?")[0],
                       dict((conn.source or {}) or {}), streamed_text=_scan_frame_text)

    if turn is not None and etype == "response.output_text.delta":
        delta = payload.get("delta")
        if isinstance(delta, str):
            turn.add_restored_text(delta)
    if turn is not None and etype == "response.refusal.delta":
        delta = payload.get("delta")
        if isinstance(delta, str):
            turn.add_restored_text(delta)
    if turn is not None and etype == "response.reasoning_text.delta":
        delta = payload.get("delta")
        if isinstance(delta, str):
            turn.add_reasoning_text(delta)
    if turn is not None and etype == "response.reasoning_summary_text.delta":
        delta = payload.get("delta")
        if isinstance(delta, str):
            turn.add_reasoning_text(delta, summary=True)
    if turn is not None and etype == "response.created":
        rid = payload.get("response_id") or (payload.get("response") or {}).get("id")
        if isinstance(rid, str):
            turn.response_id = rid
    if _wsproto.is_terminal_event(payload):
        # 终态清空通道前先 flush 滞留的半截 pending 缓冲，防止以 `{` / `{{` / 截断占位符
        # 结尾的尾部字符永久吞失。
        _ws_flush_pending(flow, conn)
        status = {"response.completed": "completed",
                  "response.failed": "failed",
                  "response.incomplete": "incomplete"}.get(etype, etype)
        usage = _wsproto._usage_of(payload)
        if turn is not None:
            _turn_text = turn.text()
            if _turn_text:
                _scan_response(flow, conn.conn_sid, conn.host, "WS",
                               (conn.path or "").split("?")[0],
                               dict((conn.source or {}) or {}), streamed_text=_turn_text)
            conn.finish_turn(status, usage)
            _ws_emit_restore(flow, conn, turn)
        _ws_clear_channels(conn.conn_sid)
    _touch(conn.conn_sid)


def websocket_start(flow):
    conn = _ws_ensure_conn(flow)
    if conn is None:
        return
    conn.started = True
    _touch(conn.conn_sid)


async def websocket_message(flow):
    conn = _ws_ensure_conn(flow)
    ws = getattr(flow, "websocket", None)
    messages = getattr(ws, "messages", None) if ws is not None else None
    if not messages:
        return
    message = messages[-1]
    if conn is None:
        # 连接登记已被回收、但 TCP 仍活着：这是 fail-closed 的边界。
        # 不能因为“没有 conn”就把帧原样放过去（那等于明文出网）。
        if getattr(flow, "metadata", None) and flow.metadata.get("shield_ws"):
            try:
                message.drop()
            except Exception:
                pass
        return
    if getattr(message, "injected", False):
        return
    if getattr(message, "from_client", False):
        await _ws_on_client_message(flow, conn, message)
    else:
        _ws_on_server_message(flow, conn, message)


def websocket_end(flow):
    key = _ws_flow_key(flow)
    with _WS_LOCK:
        conn = _WS_CONNS.pop(key, None)
    if conn is None:
        return
    turn = conn.finish("client_closed")
    if turn is not None:
        _ws_emit_restore(flow, conn, turn)
    _drop(conn.conn_sid)


def _ws_cleanup(flow, reason="error", drop_session=True):
    key = _ws_flow_key(flow)
    with _WS_LOCK:
        conn = _WS_CONNS.pop(key, None)
    if conn is None:
        return
    turn = conn.finish(reason)
    if turn is not None:
        _ws_emit_restore(flow, conn, turn)
    if drop_session:
        _drop(conn.conn_sid)


# ── GET 轮询资源映射 ────────────────────────────────────────────────────────
# Codex / OpenAI SDK 的 background 模式是 POST 创建 + GET /v1/responses/{id}
# 轮询。GET 没有请求体，原先被 _READONLY_METHODS 直接放行，响应没有被还原；
# 这里把创建响应里的资源 ID 记到同一 sid，GET 命中时复用映射。

def _is_pollable_path(path: str) -> bool:
    clean = (path or "").split("?", 1)[0].rstrip("/")
    return any(clean == p or clean.startswith(p + "/") for p in _POLL_PATH_PREFIXES)


def _poll_ids_of(body) -> set[str]:
    ids: set[str] = set()

    def add(value):
        if not isinstance(value, str):
            return
        value = value.strip()
        if not (4 <= len(value) <= 256):
            return
        # 资源 ID 是上游生成的不透明句柄；限定字符集，避免把正文/URL 误登记。
        if re.match(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$", value):
            ids.add(value)

    if not isinstance(body, dict):
        return ids
    add(body.get("id"))
    for key in ("response_id", "thread_id", "run_id", "batch_id",
                "file_id", "conversation_id", "vector_store_id"):
        add(body.get(key))
    for key in ("response", "batch", "file", "thread", "run",
                "conversation", "vector_store"):
        value = body.get(key)
        if isinstance(value, dict):
            add(value.get("id"))
    return ids


def _poll_client_ip(cc) -> str:
    """提取客户端 IP（去掉临时源端口）：mitmproxy 12 Client 没有 ipaddress 属性，只有 peername。"""
    if cc is None:
        return ""
    ip_attr = getattr(cc, "ipaddress", None)
    if isinstance(ip_attr, str) and ip_attr.strip():
        return ip_attr.strip()
    for attr in ("peername", "address"):
        val = getattr(cc, attr, None)
        if callable(val):
            try:
                val = val()
            except Exception:
                val = None
        if not val:
            continue
        if isinstance(val, (list, tuple)):
            return str(val[0] or "").strip()
        text = str(val).strip()
        if text.startswith("[") and "]" in text:
            return text[1:text.index("]")]
        if text.count(":") == 1:
            return text.rsplit(":", 1)[0].strip()
        return text
    return ""


def _poll_client_fp(flow) -> str:
    """轮询映射的「来源指纹」。

    为什么需要（2026-12-16 审计必修）：`_POLL_SESSIONS` 原先**只按资源 ID** 找会话，
    命中就把占位符还原成明文。同一台机器上共用同一把上游 key 的另一个应用只要
    GET 到这个资源 ID（共享账号下列表接口、抄到 ID、日志泄漏都够），就能拿回别人
    会话里的明文 —— 而它自己的请求根本没过脱敏。

    指纹 = sha256(客户端 IP ‖ 上游凭据 ‖ User-Agent) 前 24 位十六进制。三者取自
    连接与请求头，任一不同即判为不同来源，**不还原**（fail-safe：客户端拿到占位符
    而不是别人的明文）。本机场景下 IP 与凭据往往相同，UA 是唯一能区分「另一个应用」
    的维度，所以必须带上。

    凭据来源覆盖常见头与 Gemini 的查询串：`Authorization` / `x-api-key` / `api-key` /
    `x-goog-api-key` / `?key=`。只参与本地摘要，原文不落事件也不落日志。
    """
    try:
        meta = getattr(flow, "metadata", None)
        if isinstance(meta, dict):
            snap_fp = meta.get("shield_poll_fp")
            if isinstance(snap_fp, str) and snap_fp:
                return snap_fp
        ip = _poll_client_ip(getattr(flow, "client_conn", None))
        req = getattr(flow, "request", None)
        headers = getattr(req, "headers", None) or {}
        path = str(getattr(req, "path", "") or "")

        def _h(name):
            try:
                return (headers.get(name, "") or "").strip()
            except Exception:
                return ""

        auth = (_h("authorization") or _h("x-api-key") or _h("api-key")
                or _h("x-goog-api-key"))
        # Gemini 原生接口允许把 key 放在查询串（?key=...），拿不到头时退回它。
        if not auth and "?" in path:
            try:
                _qs = parse_qs(path.split("?", 1)[1])
                auth = str((_qs.get("key") or [""])[0] or "").strip()
            except Exception:
                auth = ""
        ua = _h("user-agent")
        raw = "\x00".join((ip, auth, ua))
        if not raw.strip("\x00"):
            return ""
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]
    except Exception:
        return ""


_POLL_DENY_SEEN: dict = {}
_POLL_DENY_WINDOW_S = 10.0


def _poll_fp_ok(reg_fp: str, client_fp: str, rid: str, path: str, host: str = "") -> bool:
    """资源 ID 命中之后还要过来源校验。

    任一侧指纹为空（拿不到来源）都按**不一致**处理：无法证明是同一个来源时，
    还原明文就是不可接受的猜测。`MASKIT_POLL_BIND=loose` 退回旧行为。
    """
    if _POLL_BIND == "loose":
        return True
    if reg_fp and client_fp and reg_fp == client_fp:
        return True
    # 轮询循环可能每秒打一次，不去重会把日志刷满；同一资源 10s 内只记一条。
    now = time.time()
    key = (rid, (path or "").split("?", 1)[0])
    if now - _POLL_DENY_SEEN.get(key, 0) >= _POLL_DENY_WINDOW_S:
        _POLL_DENY_SEEN[key] = now
        if len(_POLL_DENY_SEEN) > 512:
            for k in [k for k, ts in _POLL_DENY_SEEN.items()
                      if now - ts > _POLL_DENY_WINDOW_S * 6]:
                _POLL_DENY_SEEN.pop(k, None)
        _emit_skip(host=host, method="GET", path=path,
                   reason="poll_principal_mismatch", force=True)
    return False


def _register_poll_ids(body, sid: str, path: str, client_fp: str = "") -> None:
    if not sid or not _is_pollable_path(path):
        return
    ids = _poll_ids_of(body)
    if not ids:
        return
    now = time.time()
    s = _session_get(sid)
    status = body.get("status") if isinstance(body, dict) else None
    live_status = {"queued", "in_progress", "validating", "finalizing",
                   "cancelling", "requires_action"}
    live = bool(status in live_status
                or (isinstance(body, dict) and body.get("background") is True)
                or path.split("?", 1)[0].startswith(("/v1/batches", "/v1/files",
                                            "/v1/threads")))
    # 已 completed 的同步响应没有“还会变”的资源，不登记映射：否则 GET 会把
    # 一个已按 SESSION_TTL 回收的会话重新标成 poll_live，白留 24 小时 PII 映射。
    if not live and not (s and s.get("poll_live")):
        return
    with _POLL_LOCK:
        for rid in ids:
            _POLL_SESSIONS[rid] = (sid, now, client_fp or "")
            if hasattr(_POLL_SESSIONS, "move_to_end"):
                _POLL_SESSIONS.move_to_end(rid)
        while len(_POLL_SESSIONS) > _POLL_MAX:
            if hasattr(_POLL_SESSIONS, "popitem"):
                try:
                    _POLL_SESSIONS.popitem(last=False)
                except TypeError:
                    _POLL_SESSIONS.popitem()
            else:
                _POLL_SESSIONS.pop(next(iter(_POLL_SESSIONS)))
    # 只有“还会变”的资源才需要把会话留到轮询结束；已 completed 的普通响应
    # 仍按 SESSION_TTL 回收，避免把所有对话的 PII 映射无条件留 24 小时。
    if live and s is not None:
        s["poll_live"] = True
        s.setdefault("poll_created", now)


def _poll_sid_for_path(path: str, client_fp: str = "", host: str = ""):
    if not _is_pollable_path(path):
        return None
    clean = (path or "").split("?", 1)[0].rstrip("/")
    segments = [unquote(x) for x in clean.split("/") if x]
    candidates = []
    for seg in segments:
        candidates.append(seg)
        if ":" in seg:
            candidates.append(seg.split(":", 1)[0])
    now = time.time()
    with _POLL_LOCK:
        for rid in candidates:
            hit = _POLL_SESSIONS.get(rid)
            if not hit:
                continue
            # 兼容旧二元组（单测里手工塞进来的）：第三元缺失按「无来源」处理。
            sid, ts = hit[0], hit[1]
            reg_fp = hit[2] if len(hit) > 2 else ""
            if now - ts > _POLL_TTL:
                _POLL_SESSIONS.pop(rid, None)
                continue
            s = _session_get(sid)
            if s is None:
                _POLL_SESSIONS.pop(rid, None)
                continue
            if not _poll_fp_ok(reg_fp, client_fp, rid, path, host):
                continue
            s["poll_live"] = True
            s.setdefault("poll_created", now)
            if hasattr(_POLL_SESSIONS, "move_to_end"):
                _POLL_SESSIONS.move_to_end(rid)
            return sid
    return None


def _poll_sid_for_flow(flow):
    """在 GET 轮询响应阶段查找原会话 sid；同时兼容原路径与反代改写后路径。"""
    req = getattr(flow, "request", None)
    req_path = getattr(req, "path", "") or ""
    host = _upstream_host_of(flow)
    if not _is_flow_intercepted(flow, host, req_path):
        return None
    meta = getattr(flow, "metadata", None) or {}
    orig_path = meta.get("shield_orig_path") or ""
    fp = _poll_client_fp(flow)
    primary = orig_path if (orig_path and _is_pollable_path(orig_path)) else req_path
    sid = _poll_sid_for_path(primary, client_fp=fp, host=host)
    if not sid and orig_path and orig_path != primary:
        sid = _poll_sid_for_path(orig_path, client_fp=fp, host=host)
    if not sid and req_path and req_path != primary:
        sid = _poll_sid_for_path(req_path, client_fp=fp, host=host)
    return sid


def _poll_cleanup(now=None):
    now = time.time() if now is None else now
    with _POLL_LOCK:
        expired = [rid for rid, hit in _POLL_SESSIONS.items()
                   if now - (hit[1] if len(hit) > 1 else 0) > _POLL_TTL]
        for rid in expired:
            _POLL_SESSIONS.pop(rid, None)


_RUNTIME_METRICS_FILE = "engine-runtime.json"
_RUNTIME_METRICS_MIN_INTERVAL_S = 30.0
_RUNTIME_METRICS_LAST = [0.0]
_RUNTIME_METRICS_LOCK = threading.Lock()


def write_runtime_metrics(force=False):
    if not _RUNTIME_METRICS_LOCK.acquire(blocking=False):
        return False
    try:
        return _write_runtime_metrics(force)
    finally:
        _RUNTIME_METRICS_LOCK.release()


def _write_runtime_metrics(force=False):
    """把本进程的运行指标写进数据目录（面板的 /api/engine/metrics 与自检读它）。

    请求路径节流到 30s，独立心跳在无请求时也刷新。文件 I/O 只在线程中执行；
    写失败不影响转发，也不会把旧快照伪装成新数据。
    """
    now = time.time()
    if not force and now - _RUNTIME_METRICS_LAST[0] < _RUNTIME_METRICS_MIN_INTERVAL_S:
        return False
    _RUNTIME_METRICS_LAST[0] = now
    try:
        payload = {
            "schema": 1,
            "generated_at": int(now),
            "pid": os.getpid(),
            "mask_pool": mask_pool_stats(),
            "aux_pool": aux_pool_stats(),
            "audit": audit_runtime_stats(),
            "engine_deadline_s": _ENGINE_DEADLINE_S,
            "connect": dict(_CONNECT_STALL, stall_after_s=_CONNECT_STALL_S,
                            actuating=_CONNECT_KILL, kills=dict(_CONNECT_KILL_TOTAL),
                            retry=_upstream_retry.stats()),
            # 上游响应流空闲闸：预算、是否落刀、累计计数，以及**本机实测的最大块间隔**
            # ——最后这个数是下次调 `_SSE_IDLE_S` 的依据（没有它，N 只能一直靠猜）。
            "stream_idle": {"budget_s": _SSE_IDLE_S, "actuating": _SSE_IDLE_KILL,
                            "kills": dict(_STREAM_IDLE_TOTAL),
                            "max_gap_s": round(_STREAM_GAP_MAX["s"], 2),
                            "watching": len(_STREAM_WATCH)},
            "transport": dict(_CONNECTION_STATS),
            "heartbeat": dict(_HEARTBEAT),
            # 接管开着但 sidecar 没起来时，只报 `enabled:false` 等于什么都没解释
            # （用户视角就是「开关没生效」）。把「配了/起没起/起失败过」分开暴露。
            "c1_sidecar": (_C1_SIDECAR.metrics() if _C1_SIDECAR is not None
                           else {"enabled": False,
                                 "takeover_configured": _c1_any_takeover_enabled(),
                                 "start_failed": _C1_SIDECAR_FAILED}),
        }

        # 敏感词表：**引擎里真正生效的词数**与**问题清单**（词 -> 原因）。
        # 必须由引擎进程产生：panel 是另一个进程，它只能看到配置里"写了多少词"，
        # 看不到引擎里"真正生效了几个词"。2026-09-30 那次「整表静默失效」正是因为
        # 这个差异没有任何出口 —— 面板显示一切正常，用户却什么都脱敏不了。
        payload["word_table"] = {
            "count": len(CUSTOM_WORDS),
            "issues": word_table_issues(),
        }
        # 内存映射规模（§D3.3「清空内存映射」按钮旁边要显示“现在有多少东西可清”）。
        # 引擎是代理链路的真值源，面板只能看到它自己那份（扩展桥接）。
        payload["mappings"] = mapping_stats()
        # 叶子结果缓存：跨请求复用的真值。命中率掉下去就等于「每轮整段重算」，
        # 是长会话变慢的第一个可观测信号（见 `_leaf_cache_stats` 的注释）。
        payload["leaf_cache"] = _leaf_cache_stats()
        # 还原侧诊断（2026-11-12）：无槽位帧走了多少次整树兜底、p/o/v 增量帧有多少、
        # 其中多少帧真的扣住了半截占位符。issue #50 之所以只能靠翻前端 bundle 才定位，
        # 就是因为这条路径以前一个计数都没有——面板与自检从此能直接看到。
        payload["restore"] = restore_runtime_stats()
        try:
            import ner_engine
            payload["ner"] = {
                "enabled": bool(NER_ENABLED),
                # 当前生效的单请求预算上限（秒）：面板与自检不再需要猜它到底是 10s 还是
                # 环境变量硬覆盖成了别的值。
                "req_budget_s": float(_NER_REQ_BUDGET_MAX_S),
                "budget_env_override": _NER_REQ_BUDGET_MAX_ENV is not None,
                "available": bool(ner_engine.is_ner_available()),
                "backend": getattr(ner_engine, "_ACTIVE_BACKEND", "builtin"),
                "requested_backend": getattr(ner_engine, "_REQUESTED_BACKEND", "builtin"),
                "backend_fallback": str(getattr(ner_engine, "_BACKEND_FALLBACK", "") or ""),
                "initialized": bool(getattr(ner_engine, "_INITIALIZED", False)),
                "failed": bool(getattr(ner_engine, "_INIT_FAILED", False)),
                "last_error": str(getattr(ner_engine, "_LAST_ERROR", "") or "")[:300],
                "governor": ner_engine.governor_status(),
                # C-2：缓存命中/未命中（含超长文本分段次数）。冷热差实测 138 倍，
                # 没有这组计数就只能靠人肉翻事件库对比两条 mask_ms。
                "cache": ner_engine.cache_stats(),
            }
        except Exception as e:
            payload["ner_error"] = "%s: %s" % (type(e).__name__, e)
        metrics_file = (
            "engine-runtime-subscription.json"
            if _SUBSCRIPTION_SIDECAR and _RUNTIME_METRICS_FILE == "engine-runtime.json"
            else _RUNTIME_METRICS_FILE
        )
        tmp = _DATA_ROOT / (metrics_file + ".tmp")
        dst = _DATA_ROOT / metrics_file
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        os.replace(str(tmp), str(dst))     # 原子替换：读者不会看到半截 JSON
        return True
    except Exception as e:
        _audit_warn_once("runtime_metrics_write",
                         f"运行指标写入失败（面板的引擎指标会显示为过期）：{type(e).__name__}: {e}")
        return False


def _retry_after_seconds():
    """busy 时的 Retry-After：**带抖动**，不能固定 1s。

    固定值会让所有被拒客户端在同一时刻一起重试（正是本次故障里"503 重试风暴"
    的形态）；抖动把重试摊开，指数上限避免无限等待。1~3s。
    """
    return round(1.0 + random.random() * 2.0, 2)

# A-3：响应侧重活在独立池执行，准入覆盖等待上游、排队和运行全生命周期。
# worker 数限制 CPU 并发，条数/字节预算限制保留的任务输入。
def _aux_pool_width():
    """保守的启动宽度；运行时不替换执行器。

    同样按**实际可用**核数判（见 `_available_cpu_count`）：aux 池与脱敏池会同时
    干活，两个池各自按宿主核数开 4，在 2 核容器上就是 8 个线程抢 2 个核。
    """
    cores = _available_cpu_count()
    default = 1 if cores <= 2 else max(2, min(4, cores // 2))
    try:
        override = int(os.environ.get("MASKIT_AUX_WORKERS", "0"))
        return max(1, min(4, override)) if override else default
    except (TypeError, ValueError):
        return default


_AUX_MAX_INFLIGHT = _aux_pool_width()
# Reservations cover upstream-inflight, queued AND running jobs. 1 MiB is the
# worst-case UTF-8 retained SSE window, not a speculative 32 MiB per response.
# Queued jobs charge actual wire bytes; the worker atomically charges decoded
# bytes before retaining them. A separate SINGLE decode workspace permits bounded
# expansion before that charge: <=2 * admitted request/response ceiling + 32 MiB
# codec window + 64 KiB Brotli chunk slack. Request ceiling is its already-charged
# masked size (which may exceed the 32 MiB incoming/response cap).
# Parse-tree expansion and session/reuse tables have separate limits.
_AUX_MAX_JOBS = 64
_AUX_MAX_BYTES = 128 * 1024 * 1024
_AUX_RESPONSE_MAX = 32 * 1024 * 1024
_AUX_BASE_BYTES = 4 * _SSE_KEEP_MAX
# Allocations inside admission may run cyclic finalizers that release an older
# token. Reentrancy is required even though ordinary callers are serialized.
_AUX_BUDGET_LOCK = threading.RLock()
_AUX_DECODE_LOCK = threading.Lock()
_AUX_JOBS = 0
_AUX_BYTES = 0
_AUX_SESSION = threading.local()


def _session_get(sid, default=None):
    owned = getattr(_AUX_SESSION, "owned", None)
    if owned is not None and owned[0] == sid:
        return owned[1] if owned[1] is not None else default
    return sessions.get(sid, default)


@contextlib.contextmanager
def _aux_session(sid, session_ref):
    old = getattr(_AUX_SESSION, "owned", None)
    _AUX_SESSION.owned = (sid, session_ref)
    try:
        yield
    finally:
        _AUX_SESSION.owned = old


class _AuxReservation:
    def __init__(self, size, owner_id=None):
        self.size = size
        self.owner_id = owner_id
        self.request_size = 0
        self.submitted = False
        # Uncharged construction is safe even if GC runs or allocation fails.
        self.released = True
        self.future = None
        self.abandoned = False
        self.session_ref = None

    def __deepcopy__(self, memo):
        # A generic Python copy may copy runtime attrs too. _aux_token's owner
        # check prevents that copy from consuming or releasing this owner's quota.
        return self

    def __del__(self):
        # Submitted jobs retain their owner until actual completion. Avoid even
        # acquiring the lock for the common already-released finalizer case.
        if not self.released and not self.submitted:
            self.release()

    def release(self):
        global _AUX_JOBS, _AUX_BYTES
        with _AUX_BUDGET_LOCK:
            if self.released:
                return
            self.released = True
            _AUX_JOBS -= 1
            _AUX_BYTES -= self.size
            self.future = None
            self.session_ref = None

    def retain_response(self, size):
        """Charge actual wire + decoded bytes before they leave decode workspace."""
        global _AUX_BYTES
        with _AUX_BUDGET_LOCK:
            desired = self.request_size + max(_AUX_BASE_BYTES, size)
            extra = max(0, desired - self.size)
            if self.released or _AUX_BYTES + extra > _AUX_MAX_BYTES:
                raise RuntimeError("aux decoded byte budget exceeded")
            _AUX_BYTES += extra
            self.size += extra


def _aux_token(flow):
    """Runtime-only ownership: never serialized by Flow.get_state/copy/FlowWriter."""
    token = getattr(flow, "_shield_aux_reservation", None)
    return token if token is not None and token.owner_id == id(flow) else None


def _message_bytes(message):
    if message is None:
        return b""
    raw = getattr(message, "raw_content", None)
    return raw if raw is not None else (getattr(message, "content", None) or b"")


class _AuxBody:
    """Immutable wire input; decode at most once, only after entering the worker."""
    def __init__(self, message, *, request=False, limit=None, token=None):
        self.raw_content = _message_bytes(message)
        headers = getattr(message, "headers", {})
        self.headers = ({"content-encoding": headers.get("content-encoding", "identity")}
                        if request else copy.deepcopy(headers))
        self.status_code = getattr(message, "status_code", 0)
        self._content = None
        self._decode_error = False
        self._limit = _AUX_RESPONSE_MAX if limit is None else limit
        self._token = token if not request else None

    @property
    def content(self):
        if self._content is None:
            if self._decode_error:
                raise ValueError("aux body decoding previously failed")
            # Only one bounded, not-yet-charged decoding workspace may exist.
            # No decompression or large body copying runs on the event loop.
            with _AUX_DECODE_LOCK:
                content = None
                try:
                    content = decode_body(self.raw_content,
                                          self.headers.get("content-encoding") or "identity",
                                          self._limit)
                    if self._token is not None:
                        retained = len(self.raw_content)
                        if content is not self.raw_content:
                            retained += len(content)
                        self._token.retain_response(retained)
                    self._content = content
                    self._token = None
                except Exception as exc:
                    # A failed Future retains exception tracebacks. Do not let
                    # them retain an uncharged decode workspace after this lock.
                    content = None
                    self._decode_error = True
                    self._token = None
                    exc.__traceback__ = exc.__cause__ = exc.__context__ = None
                    raise exc from None
        return self._content


def _aux_request_size(flow):
    request = getattr(flow, "request", None)
    wire = len(_message_bytes(request))
    decoded = flow.metadata.get("shield_request_decoded_bytes", wire)
    kind = ((getattr(request, "headers", {}).get("content-encoding") or "identity").lower())
    return (max(wire, decoded) if kind in ("identity", "none") else wire + decoded), decoded


def _aux_reserve(flow, response_bytes=None):
    global _AUX_JOBS, _AUX_BYTES
    token = _aux_token(flow)
    request_size, _ = _aux_request_size(flow)
    size = request_size + max(_AUX_BASE_BYTES, response_bytes or 0)
    with _AUX_BUDGET_LOCK:
        if token is not None and token.released:
            token = None  # A completed in-place replay obtains a fresh owner.
        if token is not None and token.submitted:
            return None  # Never steal capacity from a live job on replay/reset.
        extra = size - token.size if token else size
        rejected = ((not token and _AUX_JOBS >= _AUX_MAX_JOBS) or
                    _AUX_BYTES + extra > _AUX_MAX_BYTES or
                    (response_bytes or 0) > _AUX_RESPONSE_MAX)
        if not rejected:
            if token is None:
                token = _AuxReservation(size, id(flow))
                token.session_ref = _session_get(flow.metadata.get("session_id"))
                _AUX_JOBS += 1
                token.released = False
                flow._shield_aux_reservation = token
            else:
                token.size = size
            token.request_size = request_size
            _AUX_BYTES += extra
            return token
    # Never take the stats lock while holding the budget lock: a stats allocation
    # may run a cyclic finalizer that needs the budget lock on another thread.
    _aux_stat_add("rejected")
    return None


def _aux_abandon(flow):
    """Loop-owned abort: a running job retains its reservation until completion."""
    token = _aux_token(flow)
    if token is not None:
        if not token.submitted:
            token.release()
        else:
            # Future.cancel() leaves a WorkItem (and all args) in the executor
            # queue. Releasing here would allow an unbounded cancel/submit storm.
            # Skip queued work when dequeued; retain capacity until then.
            token.abandoned = True


def _aux_snapshot(flow):
    # No mutable live flow, response, headers or metadata reach a worker. Immutable
    # bytes are shared safely; metadata excludes the lifecycle token.
    resp = getattr(flow, "response", None)
    token = _aux_token(flow)
    _, request_limit = _aux_request_size(flow)
    snap_meta = copy.deepcopy({k: flow.metadata[k] for k in (
        "session_id", "shield_model", "shield_upstream", "probe_id",
        "audit_canaries", "shield_reasoning_effort", "shield_stream_degraded",
        "shield_stream_requested", "shield_streamed", "transport") if k in flow.metadata})
    # `_response_offload_locked` 在 aux 线程拿不到实时 `client_conn` 与剥除前的请求头，
    # 在进入工作线程前先计算不可变的来源指纹（24 位摘要，不含明文）与路由后路径快照。
    poll_fp = _poll_client_fp(flow)
    if poll_fp:
        snap_meta["shield_poll_fp"] = poll_fp
    req_path = getattr(getattr(flow, "request", None), "path", "") or ""
    if req_path:
        snap_meta["shield_request_path"] = req_path
    return SimpleNamespace(
        request=_AuxBody(getattr(flow, "request", None), request=True,
                         limit=request_limit),
        response=_AuxBody(resp, token=token) if resp else None,
        metadata=snap_meta)


def _aux_submit(token, sid, session_ref, fn, *args):
    """Exactly one bounded submission and one actual-completion resource owner."""
    if token is None or token.released or token.submitted:
        raise RuntimeError("aux reservation unavailable")
    token.submitted = True
    with _AUX_PENDING_LOCK:
        _AUX_PENDING[0] += 1

    def run():
        if token.abandoned:
            _aux_stat_add("cancelled_queued")
            return None
        with _aux_session(sid, session_ref):
            return fn(*args)

    def done(future):
        nonlocal session_ref, args, fn
        try:
            if not future.cancelled():
                future.exception()
        finally:
            try:
                if session_ref is not None and not session_ref.get("poll_live"):
                    _drop(sid, expect=session_ref)
            finally:
                # Futures retain done callbacks after execution. Clear closure
                # cells too, not merely token fields; GC/refcount timing is irrelevant.
                session_ref, args, fn = None, (), None
                token.release()
                with _AUX_PENDING_LOCK:
                    _AUX_PENDING[0] -= 1

    try:
        future = _AUX_POOL.submit(run)
        token.future = future
    except BaseException:
        token.release()
        with _AUX_PENDING_LOCK:
            _AUX_PENDING[0] -= 1
        raise
    future.add_done_callback(done)
    return future


# 预览源的截断上限：预览 helper 只取前 800 字符，64KB 足够留余量。
# 对话抽取**不能**共用这个窗口：Responses API 的 SSE 首包（response.created 的
# tools 清单 + encrypted_content 思考块）实测可达数十 KB，64KB 窗口会在正文
# delta 到达前截断 → dialog 抽空 → 详情弹窗回退显示整包 SSE 原文。
_PREVIEW_SRC_MAX = 64 * 1024
# 对话抽取源文本上限：与流式文本留存上限（_SSE_KEEP_MAX=256KB）同量级，
# 足以越过超长 SSE 首包找到正文；解析本身有 limit 早退，不会扫完整份大文本。
_DIALOG_SRC_MAX = 256 * 1024
# 流式响应尾部窗口：超长流（> _SSE_KEEP_MAX）的正文可能整个落在前 256KB 之外
# （实测 Responses API 首包 tools + encrypted_content 思考块可占满 256KB）。
# 额外维护最后 64KB 文本，主窗口抽不到正文时用它兜底，否则详情弹窗仍回退原始 SSE。
_DIALOG_TAIL_MAX = 64 * 1024
# 审计文本探测的字节数上限：要覆盖 `AUDIT_SCAN_MAX` 个**字符**的最坏情况（UTF-8 最长
# 4 字节/字），多留 4 字节让"被截断的那个字"落在窗口之外（否则窗口末尾会出现替换符）。
#
# ⚠️ 必须是**函数**而不是模块级常量：`audit.scan_max` 运行时可改（`_maybe_reload`
# 会更新 `AUDIT_SCAN_MAX`），常量在 import 时就冻结了 —— 于是"把窗口调到 512KB"
# 只对扫描生效、对 decode 窗口不生效，设置页承诺的可检范围被悄悄腰斩（改了没反应）。
def _audit_text_probe_bytes():
    return AUDIT_SCAN_MAX * 4 + 4
# "流式收尾已投递但可能还没跑完"的计数：流式回调是同步的，投递后不等待，
# 所以"流结束了"不再等于"审计已经落库"。测试/诊断/关卡用 aux_drain() 对齐。
_AUX_PENDING_LOCK = threading.Lock()
_AUX_PENDING = [0]
_AUX_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=_AUX_MAX_INFLIGHT,
                                                 thread_name_prefix="maskit-aux")
# ⚠️ `_AUX_STATS` 的写入发生在 aux 线程（池里）与事件循环线程两处，而读取
# （`aux_pool_stats` → /api/engine/metrics 与一键自检）在第三个线程。
# 此前“峰值 / 等待累计 / stream_finish”这些键是**首次插入**（会改 size），与读取侧的
# `dict(_AUX_STATS)` 快照并发就撞出 `RuntimeError: dictionary changed size during
# iteration`；异常被 write_runtime_metrics 的宽 except 吞掉 → engine-runtime.json
# 静默停更（面板与自检读到的都是旧值）。统一走这两个带锁的写入口。
_AUX_STATS_LOCK = threading.Lock()
_AUX_STATS = {"submitted": 0, "completed": 0, "failed": 0}


def _aux_stat_add(key, delta=1):
    """`_AUX_STATS` 的原子累加（含首次插入新键）。"""
    with _AUX_STATS_LOCK:
        _AUX_STATS[key] = _AUX_STATS.get(key, 0) + delta


def _aux_stat_max(key, value):
    """`_AUX_STATS` 的原子取大（峰值类指标）。"""
    with _AUX_STATS_LOCK:
        if value > _AUX_STATS.get(key, 0):
            _AUX_STATS[key] = value
# 响应侧等待 aux 池多久才值得留痕。为什么是"留痕"而不是"超时放弃"：
# 这条 await 之后就是"把还原结果写回 flow.response"，一旦超时放弃，客户端拿到的就是
# **带占位符（或未还原明文）的响应** —— 那是本产品的核心承诺（本地还原后再出网/交付），
# 比"慢"严重得多；改回 503 又会把一条已经成功的上游响应判死。
# 但"短超时后放弃"与"等到永远"都错：
#   · 短超时放弃 → 客户端拿到带占位符（或未还原明文）的响应，违反核心承诺；
#   · 等到永远   → 客户端自己的超时先到，真实结果是连接被挂到断开（用户侧即
#                  502 / connection closed），比明确回 503 更差，而且不可诊断。
# 因此分两层：超过 `_AUX_WAIT_TRACE_S` 留痕；超过 `_AUX_WAIT_HARD_S` 不再等，
# 回本地失败（上游可能已执行），绝不建议自动重发。
# 硬上限只对**尚未向客户端写出任何字节**的整包路径生效；流式已边下边发，只能留痕。
_AUX_WAIT_TRACE_S = 2.0
_AUX_WAIT_HARD_S = 120.0          # 响应侧等待脱敏线程池的硬上限（秒）：超时回 503
_AUX_WAIT_TRACE_MS = [0.0]        # 本进程见过的最长等待（写进运行指标供自检读）


def aux_pool_stats():
    """aux 池的运行指标（C-1 的 /api/engine/metrics 用）。"""
    depth = None
    try:
        depth = int(_AUX_POOL._work_queue.qsize())     # 私有 API，取不到就算了
    except Exception:
        depth = None
    with _AUX_STATS_LOCK:
        out = dict(_AUX_STATS)
    with _AUX_BUDGET_LOCK:
        out.update(reserved_jobs=_AUX_JOBS, reserved_bytes=_AUX_BYTES,
                   max_jobs=_AUX_MAX_JOBS, max_bytes=_AUX_MAX_BYTES,
                   workers=_AUX_MAX_INFLIGHT)
    out["queue_depth"] = depth
    # 最长等待（ms）：0 = 从未超过留痕阈值
    out["max_wait_ms"] = round(float(_AUX_WAIT_TRACE_MS[0]), 1)
    return out


class _MaskResult(NamedTuple):
    """脱敏管线在专职线程里的产出（只带纯数据回事件循环线程）。

    回写 `flow.request.content` 必须在事件循环线程做：那是 mitmproxy 的对象，
    在线程里碰它会让「钩子跑在循环上」这条隐含前提失效。
    """
    masked_bytes: bytes | None   # None = 零改写，客户端字节一个都不动
    first_diff_byte: int
    scan_scope: dict
    role_texts: dict
    ner_skips: dict              # 本轮语义识别降级原因计数（空 = 全程生效）
    ner_metrics: dict            # 本轮 NER 治理器指标（等待/限流），空 = 无异常
    queue_wait_ms: float = 0.0   # 脱敏池排队时长（提交 → 开跑），A-6/B-5


def _ner_skips_of_this_round():
    """本轮脱敏里语义识别的降级记账（空 dict = 全程生效）。

    `_note_skip` 写的是当前**线程**的记账，本函数在 worker 线程里调用，取完即清，
    所以拿到的一定是本次请求这一轮的结果。
    """
    try:
        import ner_engine
        return ner_engine.request_skips(reset=True)
    except Exception:
        return {}


def _ner_metrics_of_this_round():
    """本轮语义识别的运行指标（信号量等待 / 限流次数），取完即清。

    `ner_sem_wait_ms` 与 `ner_global_throttled` 必须进事件：用户看到"开了 NER 但
    这条没识别"时，第一个要回答的问题就是"是排队等不到，还是被限流了"。
    与 `_ner_skips_of_this_round` 同源：都在本轮结束时取一次、清一次。
    """
    try:
        import ner_engine
        return ner_engine.request_metrics(reset=True)
    except Exception:
        return {}


_NER_METRIC_MAP = {
    "init_ms": "ner_init_ms", "infer_ms": "ner_infer_ms",
    "budget_wait_ms": "ner_budget_wait_ms", "sem_wait_ms": "ner_sem_wait_ms",
    "calls": "ner_calls", "cache_hit": "ner_cache_hits", "cache_miss": "ner_cache_misses",
    "windows": "ner_windows", "global_throttled": "ner_global_throttled",
    # 批推理回退次数（2026-12-15）：非零说明这一次批推理失败、逐窗重跑了。
    # 它不影响结果正确性，但会让耗时回到老口径——用户问"这轮为什么慢"时要有数据。
    "batch_fallback": "ner_batch_fallback",
}
_NER_EVENT_METRICS = frozenset(_NER_METRIC_MAP.values())


def _ner_metric_fields():
    """Request-local numeric evidence; decode wall time is not CPU time."""
    metrics = _ner_metrics_of_this_round() or {}
    if not any(metrics.values()):
        return {}
    return {target: (round(float(metrics.get(key) or 0), 2) if key.endswith("_ms")
                     else int(metrics.get(key) or 0))
            for key, target in _NER_METRIC_MAP.items()}


def _check_mask_work(deadline, cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise _ClientFlowCancelled()
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("mask processing deadline exhausted")


# ── NER 预取：最新消息优先（批次 8 / P0-2）───────────────────────────────────
# 为什么需要：`_mask_tree` 按文档序走（system → 最老的消息 → … → 最新一条），而 NER
# 的单请求预算是先到先得。长会话里预算总是先被最老的历史吃光，**用户刚发的那条**
# （或刚拿到的 tool_result）反而整段不做语义识别 —— 恰恰是最该扫的部分。
# 更糟的是它会自我维持：被跳过的叶子因为「不完整」不会进叶子结果缓存，下一轮仍然
# 从头开始吃预算，最新那条永远轮不到。
#
# 做法：先把 body 里的字符串叶子按文档序收集起来，再**逆序**预热 `extract_entities`
# （只填 NER 结果缓存，不改任何映射、不产生任何副作用），随后 `_mask_tree` 按正常
# 顺序走到它们时直接命中缓存。
# 预算只花掉一部分（`_NER_PREFETCH_SHARE`）：留一些给正常遍历，否则老历史永远
# 拿不到识别，只是把「最新的漏」换成「最老的漏」。
# 可用 `MASKIT_NER_PREFETCH_SHARE=0` 整个关掉（回退到旧行为）。
_NER_PREFETCH_SHARE = min(0.9, max(0.0, _env_float("MASKIT_NER_PREFETCH_SHARE", 0.5)))
_NER_PREFETCH_LEAVES = max(0, _env_int("MASKIT_NER_PREFETCH_LEAVES", 512))
# 单条预取上限：预取只为了「让最新的那条排到前面」，不是把整包大附件搬去跑 NER。
# 太大的叶子即使排前面也会自己撞 `CALL_BUDGET_S`（单次调用 10s 上限）并触发降级，
# 白白把后续叶子的预算一起搭进去；超过这个量级的交给正常遍历按同一套降级路径处理。
_NER_PREFETCH_MAX_CHARS = max(256, _env_int("MASKIT_NER_PREFETCH_MAX_CHARS", 32768))
_NER_PREFETCH_WARNED = [False]


def _collect_leaf_texts(obj, out, limit, depth=0):
    """按文档序收集 body 里的字符串叶子（预取专用）。

    不做路径判定（豁免/扫描范围）—— 那是 `_mask_tree` 的职责，这里复刻一份迟早会漂。
    多抽到的叶子只浪费一点预算，不会漏扫也不会改变结果：预取只写 NER 结果缓存。
    无汉字/纯符号的叶子由 `extract_entities` 的早返回免费跳过，不用在这里判。

    深度与 `_mask_tree` **同上限**（`_MASK_MAX_DEPTH`）：超深的 body 随后会被
    `_mask_tree` 抛异常 fail-closed 阻断，预取没必要先在它上面把递归跑到 Python
    栈底再去撞同一个墙（那是纯浪费，还会在日志里多一条无关告警）。
    """
    if depth > _MASK_MAX_DEPTH:
        return
    if len(out) >= limit:
        return
    if isinstance(obj, str):
        if 3 < len(obj) <= _NER_PREFETCH_MAX_CHARS:
            out.append(obj)
        return
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_leaf_texts(v, out, limit, depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        for v in obj:
            _collect_leaf_texts(v, out, limit, depth + 1)


def _ner_prefetch_newest_first(body, budget_s):
    """逆序预热 NER 结果缓存，返回实际预取的叶子数。

    失败一律吞掉：预取是优化而不是正确性路径，它报错绝不能把请求打死。
    降级（预算耗尽/槽位超时/推理失败）一开始就停：再往下只是白烧时间，
    剩下的交给正常遍历按既有降级路径处理并如实记账。

    吞异常 ≠ 无声无息：真出了意外（如超深嵌套 body 把 `_collect_leaf_texts`
    递归到爆）会首次告警一行。

    降级记账必须包在 `prefetch_scope()` 里：预取的降级是**推测性**的（可能只是撞上
    瞬时额度不足），而正常遍历随后会对同一段文本重新裁定；写进请求级跳过记录会在
    严格模式下把「其实完整扫完」的请求判成未完成而 503。
    """
    if not (NER_ENABLED and _NER_PREFETCH_LEAVES and _NER_PREFETCH_SHARE > 0):
        return 0
    try:
        import ner_engine
        if not ner_engine.is_ner_available():
            return 0
        texts = []
        _collect_leaf_texts(body, texts, _NER_PREFETCH_LEAVES)
        if not texts:
            return 0
        deadline = time.monotonic() + max(0.0, float(budget_s)) * _NER_PREFETCH_SHARE
        epoch0 = ner_engine.skip_epoch()
        done = 0
        with ner_engine.prefetch_scope():
            for text in reversed(texts):
                if time.monotonic() >= deadline or ner_engine.skip_epoch() != epoch0:
                    break
                ner_engine.extract_entities(text)
                done += 1
        return done
    except Exception as e:
        if not _NER_PREFETCH_WARNED[0]:
            _NER_PREFETCH_WARNED[0] = True
            _log("[transparent] NER 最新消息优先预取失败，已跳过（不影响脱敏）: %s: %s"
                 % (type(e).__name__, e))
        return 0


def _mask_pipeline_worker(body, sid, raw_content, enum_changed, has_dup_keys,
                          root_is_object, t_submit=0.0, deadline=None, cancel_event=None):
    """在 `_MASK_POOL` 线程里跑脱敏重活（纯计算 + 本模块全局态，不碰 mitmproxy 对象）。

    `body` 由调用方解析好传入，就地改写（原实现即如此，调用方后续还要用）。
    异常一律向上抛：由调用方的 fail-closed 分支决定阻断还是记录，绝不在这里静默放行。
    """
    # C-1：顺手刷新运行指标（内部节流 30s，绝大多数请求是一次 time() 判断）。
    # 放在**worker 线程**里而不是事件循环上：它要 write_text + os.replace，属阻塞 syscall，
    # 而 A-3 的前提就是"循环上不做这类事"（节流只是让它变稀，不是让它变对）。
    write_runtime_metrics()
    # A-6：真正开跑 = 从"排队字节"里出列（在跑的数量由 workers 数量天然有界）。
    # B-5：排队时长在这里记账（提交 → 开跑），用户与自检都靠它区分
    # "是我算得慢"还是"是在排队等前面的请求"。
    _mask_dequeued(len(raw_content))
    queue_wait_ms = (time.perf_counter() - t_submit) * 1000 if t_submit else 0.0
    # 读-改-写必须持锁：≤4 个 worker 会并发走到这里，无锁时峰值会被彼此覆盖（少记）
    with _MASK_ADMISSION_LOCK:
        if queue_wait_ms > _MASK_TIMEOUTS["peak_wait_ms"]:
            _MASK_TIMEOUTS["peak_wait_ms"] = queue_wait_ms
    # A-6：名额必须在 worker 自己结束（含异常）时归还——超时返回给客户端后
    # 孤儿 worker 仍在跑，若由调用方归还，B-4 的并发上界就成了事后失真的数字。
    old_control = getattr(_MASK_WORK_CONTEXT, "control", None)
    _MASK_WORK_CONTEXT.control = (deadline, cancel_event)
    # @guard G612 请求级保护名单的生命周期：进入清空（上一个请求的残留不能保护本轮），
    # finally 释放（否则 worker 线程上的集合跨请求累积，等于永不淘汰）。
    _recent_in_use_clear()
    try:
        masked_bytes = None
        first_diff_byte = -1
        _check_mask_work(deadline, cancel_event)
        _ner_budget_s = _ner_req_budget(len(raw_content))
        with _ner_doc_budget(_ner_budget_s, deadline=deadline, cancel_event=cancel_event):
            # 脱敏前记录扫描范围 + 各角色文本（仅内存，归因用，不落原文）
            scan_scope = _request_scope(body)
            role_texts = _collect_role_texts(body)
            # P0-2：语义识别预算按「最新消息优先」花（详见 _ner_prefetch_newest_first）。
            # 必须在本上下文管理器之内，与正常遍历共用同一份单请求预算。
            _ner_prefetch_newest_first(body, _ner_budget_s)
            # 递归脱敏所有承载正文的顶层字段。逐格式硬编码会漏掉工具调用参数等嵌套位置，
            # 这里统一走 _mask_tree（内部路径感知：协议位置跳过、业务区强制扫描）。
            # 注意：必须遍历 body 全部顶层 key——曾只处理白名单 key，顶层自定义业务对象
            # （customer 等）整体绕过脱敏（审计验收点"任意 customer.id"实测漏检）。
            # 非字符串/列表/字典（数字/bool/null）_mask_tree 原样返回，无副作用。
            # body_changed 是单元素 list（可变），由 _mask_hit 在真的替换过时置 True。
            body_changed = [False]
            # 顶层**键名**也要过一遍（审计 B2 的「敏感值作键名」）。
            #
            # 为什么之前漏了：这里按顶层 key 逐个取值送进 `_mask_tree`，于是键名本身
            # 一次都没经过 `mask()`。而扩展链路的 `mask_body` 是把整个 body 交给
            # `_mask_tree`（其 dict 分支会脱敏键名）——**同一个 body 走两条链路结果不同**，
            # `{"手机号": "safe"}` 在扩展链路已打码、在代理链路仍原样上行。
            #
            # 判据与 `_mask_tree` 的 dict 分支**完全一致**（同一个白名单、同一个 `mask()`），
            # 不另立一套，否则两边迟早再漂一次。
            # ⚠️ `_ROOT_WRAP_KEY` 必须原样保留：非对象根（列表根）会被包成
            # `{__shield_root__: [...]}`，键名一旦被改写，下面 `body[_ROOT_WRAP_KEY]`
            # 直接 KeyError → 整个脱敏管线抛异常 → fail-closed 503，所有列表根请求全挂。
            renamed = {}
            ccpa_envelope = _is_ccpa_request_envelope(body)
            for key in list(body.keys()):
                _check_mask_work(deadline, cancel_event)
                new_key = key
                if (isinstance(key, str) and key != _ROOT_WRAP_KEY
                        and key not in _MASK_PROTECTED_KEY_NAMES):
                    masked_key = mask(key, sid)
                    if masked_key != key:
                        new_key = masked_key
                        body_changed[0] = True
                # 传进去的仍是**原键**：`_leaf_exempt` 的协议位置判定必须看客户端真实的键名
                # （同 `_mask_tree` dict 分支的注释）。
                renamed[new_key] = _mask_tree(body[key], sid, key, path=(key,), flag=body_changed, ccpa=ccpa_envelope)
            # 就地替换内容而非给 body 重新绑定：body 是调用方持有的对象，
            # 下面 enum 清洗 / splice / `masked_root` 都还在用它，且要保持键的插入顺序。
            body.clear()
            body.update(renamed)

            # has_dup_keys 必须一起算进脏标记：树里丢了被覆盖的值，判定「没改过」是假的。
            if body_changed[0] or enum_changed or has_dup_keys:
                # 只有真的改过才回写请求体。回写方式分三级，目标都是别把「前缀」整体挪位 ——
                # 上游按前缀做 Prompt Cache，前缀字节一变就整段 miss：
                #   1) 首选**字节级文本替换**（`_splice_mask`）：直接在客户端原始 JSON 文本上
                #      做敏感值占位符替换，客户端 body 的排版（空格、缩进、数字写法、转义风格）
                #      全部原样保留。实测一条带空格 + `\u` 转义的请求：敏感值在 byte 74，
                #      整棵重序列化的差异位却在 byte 9 —— 中间 65 字节的前缀被白白改掉。
                #      由等价校验确保结构正确。见 `_splice_mask`。
                #   2) 替换结果必须通过 `json.loads(结果) == 脱敏后的树` 等价校验才采用；
                #      不过（含 enum 清洗这类结构性改动，splice 表达不了）就退回下一级。
                #   3) 退路是整棵重序列化，两个细节同样为了保前缀：
                #      · separators 用紧凑形态：json.dumps 默认 (", ", ": ") 会在每个
                #        逗号/冒号后插空格，把 SDK 普遍发的紧凑体整体改写（实测 113→123 字节）。
                #      · ensure_ascii 跟随客户端已表现出的策略：正文里出现过 `\u` 转义，
                #        说明客户端用 ensure_ascii=True，我们回写时也转义；否则这次重序列化
                #        会把 `\u5f20\u4e09` 展开成「张三」，凭空扩大与客户端前缀的字节差异。
                # 三级回写的都是**同一棵已经脱敏的树**，所以不存在放行原文的路径。
                masked_root = body if root_is_object else body[_ROOT_WRAP_KEY]
                masked_raw = None
                # has_dup_keys 时禁用 splice：丢掉的重复键不在替换表里，而等价校验
                # （json.loads(spliced) == masked_root）会因为「解析回来仍是那棵折叠后的树」
                # 而误判通过，于是原文里的敏感值被原样带出去。直接重序列化脱敏树。
                if BYTE_SPLICE and not enum_changed and not has_dup_keys:
                    try:
                        spliced = _splice_mask(
                            raw_content, masked_root,
                            {o: t for o, t in (_session_get(sid, {}).get("fwd") or {}).items() if t},
                        )
                    except Exception:
                        spliced = None
                    if spliced is not None:
                        try:
                            if json.loads(spliced) == masked_root:
                                masked_raw = spliced.decode("utf-8")
                        except Exception:
                            masked_raw = None
                if masked_raw is None:
                    masked_raw = json.dumps(
                        masked_root,
                        ensure_ascii=(b"\\u" in raw_content),
                        separators=(",", ":"),
                    )
                # 历史里带上来的、上一轮遗留的占位符：登记进本会话，响应侧仍能还原（自愈）
                _seed_known(masked_raw, sid)
                # 回写由事件循环侧完成（见 _MaskResult）；这里只算出最终字节与差异位。
                masked_bytes = masked_raw.encode("utf-8")
                first_diff_byte = _first_diff_byte(raw_content, masked_bytes)
            else:
                # 零改写透传：一个敏感词都没命中，就**一个字都不动** flow.request.content。
                # 除了省一次序列化，更重要的是保证上游收到的字节与客户端发出的完全一致
                # （含分隔符、键序、\u 转义、数字字面量写法），这是 Prompt Cache 命中的前提。
                # _seed_known 照常跑：客户端历史里带来的占位符本轮响应若被模型复述仍要能还原。
                _seed_known(raw_content.decode("utf-8", "replace"), sid)
        _check_mask_work(deadline, cancel_event)
        return _MaskResult(
            masked_bytes, first_diff_byte, scan_scope, role_texts,
            _ner_skips_of_this_round(), _ner_metric_fields(),
            round(queue_wait_ms, 1),
        )
    finally:
        _MASK_WORK_CONTEXT.control = old_control
        _recent_in_use_clear()
        _mask_release(len(raw_content))


async def request(flow: http.HTTPFlow):
    # Native replay/copy must start a new attempt, not inherit terminal lifecycle flags.
    for key in tuple(flow.metadata):
        if key.startswith("shield_") or key in ("session_id", "transport", "_maskit_transport", "_maskit_cancel_observers"):
            flow.metadata.pop(key, None)
    if getattr(flow, "_shield_request_seen", False):
        for name in ("_shield_cancel_wakeup", "_shield_cancel_reason", "_shield_cancel_recorded"):
            if hasattr(flow, name):
                delattr(flow, name)
    flow._shield_request_seen = True
    completed = False
    cancel_event = threading.Event()
    client_id = str(getattr(getattr(flow, "client_conn", None), "id", ""))
    _MASK_CANCEL_BY_CLIENT.setdefault(client_id, set()).add(cancel_event)
    flow._shield_mask_cancel = cancel_event
    _transport_event("request_started", flow)
    try:
        if _cancel_signal(flow).is_set():
            raise _ClientFlowCancelled()
        await _request_impl(flow)
        if cancel_event.is_set() and getattr(flow, "response", None) is None:
            raise _ClientFlowCancelled()
        if (getattr(flow, "response", None) is None and _aux_token(flow) is not None
                and _aux_reserve(flow) is None):
            # Masking can expand the request body. Account for the actual retained
            # bytes before upstream send, without reserving 32 MiB for every job.
            flow.response = http.Response.make(
                503, b'{"error":{"code":"shield_aux_busy","upstream_sent":false}}',
                {"content-type": "application/json"})
            _emit("BLOCK", sid=flow.metadata.get("session_id"), reason="aux_busy",
                  block_source="engine")
        completed = True
    except _ClientFlowCancelled:
        # Returning from the hook is essential: mitmproxy must issue HookCompleted
        # and drain its already-queued protocol error for this stream.
        cancel_event.set()
        _aux_abandon(flow)
        _record_client_cancel(flow, "local_request")
        flow.response = http.Response.make(
            503, b'{"error":{"code":"shield_request_cancelled"}}',
            {"content-type": "application/json", "x-should-retry": "false"})
    finally:
        cancel_event.set()
        if hasattr(flow, "_shield_mask_cancel"):
            delattr(flow, "_shield_mask_cancel")
        pending = _MASK_CANCEL_BY_CLIENT.get(client_id)
        if pending is not None:
            pending.discard(cancel_event)
            if not pending:
                _MASK_CANCEL_BY_CLIENT.pop(client_id, None)
        if not completed or getattr(flow, "response", None) is not None:
            token = _aux_token(flow)
            owned_session = token.session_ref if token is not None else None
            if getattr(flow, "response", None) is not None:
                flow.metadata["shield_local_response"] = True
            _aux_abandon(flow)
            if (not flow.metadata.get("shield_mask_pending") and token is not None
                    and not token.submitted and owned_session is not None):
                _drop(flow.metadata.get("session_id"), expect=owned_session)
            _transport_event("error", flow)
        flow.metadata["transport"] = _safe_transport_snapshot(flow)
        if completed and getattr(flow, "response", None) is None and not _cancel_signal(flow).is_set():
            # Request waiters are gone; response owns a fresh wake signal. This also
            # keeps recorded/test flows usable when hooks are driven on separate loops.
            flow._shield_cancel_wakeup = asyncio.Event()


async def _request_impl(flow: http.HTTPFlow):
    _maybe_reload()  # 热重载：加词即时生效
    method = getattr(flow.request, "method", "") or ""
    source = _client_source(flow)
    orig_host = flow.request.pretty_host
    orig_path = flow.request.path

    # 按入站端口彻底隔离官方订阅显式通道（如 5802）与既有反向代理通道（18701..N）
    matched_up = None
    matched_sub_profile = None
    is_sub_flow = _is_subscription_flow(flow)
    if is_sub_flow:
        host = orig_host
        path = orig_path
        if not SUBSCRIPTION_PROXY.get("enabled"):
            flow.response = http.Response.make(
                503, b'{"error":"subscription_proxy_stopped","blocking":true}',
                {"content-type": "application/json"})
            return
        profile = match_subscription_profile(SUBSCRIPTION_PROXY, host, path)
        if not profile:
            _emit_skip(host, method, path, "not_target", source=source)
            return
        else:
            matched_sub_profile = profile
            up_name = profile["id"]
            flow.metadata["shield_upstream"] = up_name
            flow.metadata["shield_subscription_profile"] = up_name
            path_kind = classify_subscription_path(profile, path)
            # WebSocket 握手是 GET，必须在控制面放行 / 只读早退之前拦下：这些路径
            # 若提前 return 就绕过了下方 _ws_handle_handshake 的 403 裁决，形成明文
            # WS 隧道。非 WS 请求维持原有放行语义。
            if not _is_websocket_upgrade(flow):
                if path_kind == "control" and method in ("POST", "GET", "HEAD"):
                    flow.metadata["shield_subscription_bypass"] = True
                    _emit("BYPASS", host=host, method=method, path=path.split("?")[0],
                          reason="subscription_control_plane", upstream=up_name, **source)
                    return
                if path_kind != "inference" and method in _READONLY_METHODS:
                    _emit_skip(host, method, path, "passthrough_unlisted_path", source=source, upstream=up_name)
                    return
    elif CAPTURE_MODE == "reverse":
        flow.metadata["shield_orig_path"] = orig_path
        await _c1_ensure_started()  # C1 sidecar 惰性启动（takeover=true 时）
        matched_up, final_path = apply_reverse_routing(flow)
        if not matched_up:
            _emit_skip(orig_host, method, orig_path, "no_reverse_route", source=source)
            flow.response = http.Response.make(404, b'{"error":"no_reverse_route"}', {"content-type": "application/json"})
            return
        # 路由后用最终路径和真实上游 host 判断是否为目标 LLM API
        host = _upstream_host_of(flow)
        path = flow.request.path
        # 非白名单路径不再 404 拦下：/v1/models、/v1/embeddings、健康检查等是客户端
        # 初始化必打的接口，直接拒绝会让人以为代理坏了。这里只决定"是否脱敏"，转发照旧。
        up_name = matched_up.get("name") or ""
        flow.metadata["shield_upstream"] = up_name
        # 客户端级注入请求头（extra_headers）：只注入与凭据无关的协议头
        # （凭据头与占位符/空值都会被 _apply_extra_headers 跳过）。
        # 必须在转发前设置（客户端请求头在 request() 阶段可改）。
        _apply_extra_headers(flow, matched_up)
        # 出口代理必须在任何 return 之前挂上（含下面的 passthrough_unlisted_path 分支）
        _apply_egress_proxy(flow, matched_up)
        try:
            validate_connection_policy(matched_up.get("connection_policy"), http2=False)
        except ValueError:
            flow.response = http.Response.make(
                503, b'{"error":{"code":"unsupported_connection_policy"}}',
                {"content-type": "application/json"})
            _emit("BLOCK", host=host, method=method, path=path.split("?")[0],
                  reason="unsupported_connection_policy", block_source="engine", **source)
            return
        if not _upstream_path_ok(matched_up, path):
            # WS 握手是 GET，必须在只读放行**之前**判掉：路径没配进该上游时
            # 不能以“无请求体”为由把整条 WS 明文送出去。
            if _is_websocket_upgrade(flow) and FILTER_ENABLED and FAIL_CLOSED:
                _ws_block_handshake(flow, host, path, up_name, source,
                                    "ws_path_not_configured")
                return
            if method in _READONLY_METHODS:
                _emit_skip(host, method, path, "passthrough_unlisted_path", source=source, upstream=up_name)
                return
            # 无论是否在白名单，非只读请求只要像 LLM 请求就继续进入脱敏流程；
            # 但若未在白名单路径且并非标准 LLM 文本补全请求：
            # 若是声明非 JSON（如 multipart/form-data 音频上传、二进制流），在 FAIL_CLOSED 下绝不能静默透传，必须阻断；
            # 若是 JSON，FAIL_CLOSED 下**同样不能按 passthrough 放行** —— 见下面 fail_closed 分支的说明。
            if not _looks_like_llm_request(flow):
                ct_unlisted = (flow.request.headers.get("content-type", "") or "").lower()
                # FILTER_ENABLED=False（用户承诺「透明转发」）时不阻断：开关语义
                # 必须完整——关了脱敏还 503 拦 multipart/二进制，等于没关（审计 P2）。
                if "json" not in ct_unlisted and FAIL_CLOSED and FILTER_ENABLED:
                    _emit("BLOCK", host=host, method=method, path=path.split("?")[0],
                          reason="unlisted_non_json_blocked", block_source="engine", upstream=up_name, **source)
                    flow.response = http.Response.make(
                        503,
                        json.dumps({"error": "shield_mask_failed", "reason": "unlisted_non_json_blocked"},
                                   ensure_ascii=False).encode("utf-8"),
                        {"content-type": "application/json"},
                    )
                    return
                # 请求已经落在用户配置的上游路由上（matched_up 为真），此时
                # 「形态不认识」在 FAIL_CLOSED 下必须交给主管线按 unknown_shape
                # 脱敏，不能凭「路径不在白名单」就把原文放出去。
                #
                # 原因（外部审计 SHIELD-UNLISTED-PASSTHROUGH-001）：放行判据是
                # _LLM_BODY_KEYS，而它是**白名单**，永远追不上新协议（实测 Cohere
                # v1 chat / Bedrock Titan / 讯飞星火 都曾整包透传原文）。主管线
                # L3080 对同样的形态是「配置路由 + fail_closed → 一律脱敏」；这里若
                # 放行，fail_closed 的承诺就取决于**路径在不在白名单**，而不取决于
                # fail_closed 本身。实测可达：未配 paths 时白名单只有 7 条默认路径，
                # POST /v1/vector_stores、/v1/fine_tuning/jobs、/v2/chat、以及任意
                # 厂商新端点 {"text":"张三 手机号 …"} 都会明文上行。
                #
                # 走主管线还顺带消掉一个倒挂：_looks_like_llm_request 对「声明 JSON
                # 但解析失败」返回 True（交 fail_closed 脱敏），对「解析成功但键不
                # 认识」返回 False（放行） —— 原本解析失败反而比解析成功更安全。
                if not FAIL_CLOSED:
                    _emit_skip(host, method, path, "passthrough_unlisted_path", source=source, upstream=up_name)
                    return
    else:
        host = orig_host
        path = orig_path
        if is_target(host, path):
            up_name = ""
        else:
            _emit_skip(host, method, path, _target_miss_reason(host, path) or "not_target", source=source)
            return

    up_name = (matched_up or {}).get("name") or flow.metadata.get("shield_upstream") or ""

    # WebSocket 握手是 GET，绝不能被下面的只读分支当“无请求体”直接放行；
    # Responses 的每一帧都要走脱敏/还原，否则 Codex 开启 supports_websockets
    # 后就是整条明文通道（issue #57）。
    if _is_websocket_upgrade(flow):
        # 过滤关闭必须是完整语义：不能握手时放行、开帧后又偷偷脱敏/还原。
        if not FILTER_ENABLED:
            flow.metadata["shield_filter_off"] = True
            _emit("BYPASS", host=host, method="WS",
                  path=(orig_path or path).split("?")[0],
                  reason="filter_disabled", upstream=up_name, **source)
            return
        _ws_handle_handshake(flow, host, path, orig_path, up_name, source,
                             profile=matched_sub_profile)
        return

    # 只读方法没有请求体，无需脱敏，直接转发 —— 仍记 PASS（过网关必有日志）
    if method in _READONLY_METHODS:
        _emit_skip(host, method, path, "readonly_method", source=source, upstream=up_name)
        return

    # 过滤开关关闭：路由已生效（reverse 模式已改写 host），但不脱敏，透明转发到上游
    if not FILTER_ENABLED:
        flow.metadata["shield_filter_off"] = True
        # 声明 identity：否则上游对 SSE 压缩后，responseheaders 的流式接管只能
        # 退回整包路径，客户端失去打字机效果（与脱敏路径 3592 的处理一致；
        # 代价是过滤关闭期间非流式 JSON 响应也不压缩，PT 兜底层同样如此）。
        # 订阅 profile 显式保留 Accept-Encoding 时跳过改写，保持客户端原始请求头指纹。
        if (STREAM_RESPONSE
                and "json" in (flow.request.headers.get("content-type", "") or "").lower()
                and not (matched_sub_profile and matched_sub_profile.get("preserve_accept_encoding"))):
            flow.request.headers["accept-encoding"] = "identity"
        _emit(
            "BYPASS",
            host=host, method=method,
            path=orig_path.split("?")[0] if (CAPTURE_MODE == "reverse" and not is_sub_flow) else path.split("?")[0],
            reason="filter_disabled",
            upstream=up_name, **source,
        )
        return

    ct = (flow.request.headers.get("content-type", "") or "").lower()
    if "json" not in ct:
        # 声明非 JSON（multipart 上传、二进制等）：脱敏管线处理不了。
        # fail_closed 下阻断（无法确认里面没有原文）；仅排查问题时
        # 可关 fail_closed 放行，此时记 BYPASS 让用户在日志里看得见。
        if FAIL_CLOSED:
            _emit("BLOCK", host=host, method=method, path=path.split("?")[0],
                  reason="non_json_body", block_source="engine", content_type=str(ct or "")[:80],
                  upstream=up_name, **source)
            flow.response = http.Response.make(
                503,
                json.dumps({"error": "shield_mask_failed", "reason": "non_json_body"},
                           ensure_ascii=False).encode("utf-8"),
                {"content-type": "application/json"},
            )
            return
        _emit(
            "BYPASS", host=host, method=method, path=path.split("?")[0],
            reason="non_json_body", content_type=str(ct or "")[:80],
            upstream=up_name, **source,
        )
        return
    try:
        raw_content = flow.request.content or b""
    except Exception:
        raw_content = b""
    # 体积闸门放在 json.loads 之前：解析本身对超大 body 同样昂贵，且一样阻塞
    # event loop。超限一律拒绝（不看 fail_closed）——放行等于把原文原样上行，
    # 正是脱敏代理绝不能做的事。
    if len(raw_content) > _MAX_REQUEST_BODY:
        # §H4(b)：超限必须能归因。错误体只写 `shield_request_too_large` 时，用户
        # 不知道该删什么（实测：带大附件的合法请求被整条拒掉且无法自查）。
        # 注意：闸门是**内容盲**的（在 json.loads 之前），看不到"大在正文还是大在媒体"，
        # 所以措辞只能到"缩小附件或上下文"，不能声称"附件过大"。
        _too_large_hint = (
            "请求体 %d 字节，超过单条上限 %d 字节（≈%.1f MiB），已在本机阻断、未上行。"
            "请缩小附件或上下文后重试。"
            % (len(raw_content), _MAX_REQUEST_BODY, _MAX_REQUEST_BODY / 1048576.0)
        )
        _emit("BLOCK", host=host, method=method, path=path.split("?")[0],
              reason="request_too_large", block_source="engine", bytes=len(raw_content),
              msg=_too_large_hint,
              upstream=up_name, **source)
        flow.response = http.Response.make(
            413,
            json.dumps({"error": "shield_request_too_large",
                        "reason": "request_too_large",
                        "blocking": True,
                        "limit_bytes": _MAX_REQUEST_BODY,
                        "hint": _too_large_hint,
                        **inspection.report_for_skip(reason="request_too_large", blocked=True)},
                       ensure_ascii=False).encode("utf-8"),
            {"content-type": "application/json"},
        )
        return
    # 重复键（{"a":"手机号","a":"safe"}）：json.loads 取后者覆盖前者，树里
    # 已经丢了被覆盖的值，扫不到 → 零改写分支会放行原始字节（审计 B2 实测）。
    # 检出后强制走重序列化，并禁用 splice（见下方回写分支）。
    body, has_dup_keys = _load_json_pairs(raw_content)
    if body is None:
        # 声明了 JSON 却解析不了：无法确认里面没有原文。fail_closed 下必须拦。
        if FAIL_CLOSED:
            _emit("BLOCK", host=host, method=method, path=path.split("?")[0], reason="invalid_json", block_source="engine", upstream=up_name, **source)
            flow.response = http.Response.make(
                400,
                json.dumps({"error": "shield_invalid_json", "reason": "invalid_json"}, ensure_ascii=False).encode("utf-8"),
                {"content-type": "application/json"},
            )
            return
        _emit_skip(host, method, path, "invalid_json", ct, source=source, upstream=up_name)
        return
    if has_dup_keys and not _DUP_KEY_WARNED[0]:
        _DUP_KEY_WARNED[0] = True
        try:
            _log("[mask] 请求体存在重复键：该请求已改为整棵重序列化，"
                 "被覆盖的字段值不会明文上行（首次告警，后续静默）")
        except Exception:
            pass
    # 顶层不是对象（JSON 数组/字符串/数字）。没有任何主流 LLM API 用这种形态，
    # 但它完全可能载有原文——["手机号 手机号"] 就是一次完整的泄漏。
    # 曾在这里直接 _emit_skip 放行，与相邻两个分支（non_json_body / invalid_json
    # 在 fail_closed 下都阻断）不一致，也与 fail_closed「绝不放行原文上行」的承诺
    # 冲突（SHIELD-NONOBJECT-BYPASS-001）。
    # 这里不阻断而是照常脱敏：_mask_tree 对 list/str/标量一样有效，脱敏比 400 更不
    # 容易误伤用户自建的非标准接口。做法是套一层合成根键让下游的 dict 逻辑照常跑，
    # 发往上游前再拆掉，上游看到的仍是原来的形态。
    root_is_object = isinstance(body, dict)
    if not root_is_object:
        body = {_ROOT_WRAP_KEY: body}
    unknown_shape = False
    _path_low = (orig_path or path or "").lower()
    _is_stream_req = (
        (body.get("stream") is True)
        or (":streamgeneratecontent" in _path_low)
        or ("alt=sse" in _path_low)
    )
    stream_mode = "stream" if _is_stream_req else "non_stream"
    # 非 LLM 形态 JSON（无 messages/prompt 等特征键）。
    # 形态不认识 ≠ 没有原文：_LLM_BODY_KEYS 是白名单，而白名单永远追不上新协议
    # （实测 Cohere v1 chat / Bedrock Titan / 讯飞星火 都曾整包透传原文）。
    # 所以这里按「请求有没有落在用户显式配置的上游路由上」分流：
    #   - 在配置好的路由上 + fail_closed：一律脱敏，只把「形态不认识」记进事件供排查。
    #     用户把 /v1 路由到某个模型服务商，本来就意味着这条链路上的请求体要当正文对待。
    #   - 用户主动关了 fail_closed：保持原行为，记 PASS 不脱敏。
    #
    # 判据用 CAPTURE 模式各自的「已配置」证据，不用 up_name（2026-08-17 外部审计）：
    # up_name 只在 reverse 模式有值，explicit/local 恒为 ""，于是
    # `FAIL_CLOSED and up_name` 必然 falsy —— **那两个模式无论 fail_closed 开没开
    # 都直接放行原文上行**，与「fail-closed 绝不放行原文」的承诺直接冲突。
    # 顺带修掉第二个隐患：reverse 模式下 upstream 名字留空时 up_name 也是 ""，同样绕过。
    #
    # 走到这一行时两种模式都已经证明在配置好的路由上：
    #   reverse       —— matched_up 为真，否则前面已 404 返回
    #   explicit/local —— is_target(host, path) 为真（域名与路径都命中用户配置），
    #                     否则前面已 _emit_skip("not_target") 返回
    # 所以这里只需要看 fail_closed 本身。
    if root_is_object and not _looks_like_llm_request(flow, body) and not _has_llm_body_keys(body):
        if not FAIL_CLOSED:
            _emit_skip(host, method, path, "non_llm_json", ct, source=source, upstream=up_name)
            return
        unknown_shape = True
    # 流式请求禁止上游压缩：压缩后的 SSE 在 responseheaders 阶段仍是压缩字节，
    # 无法按事件切分，只能退回整包路径 —— 客户端就此失去流式效果（首字延迟=整段
    # 生成时长）。这里主动声明 identity，把「能不能流式」从上游的压缩策略里解耦。
    # 非流式请求不动，保留压缩节省带宽。置于 LLM 形态判断之后：非 LLM 请求不白改。
    # 订阅 profile 显式保留 Accept-Encoding 时跳过改写，避免改变官方订阅请求头指纹。
    if (stream_mode == "stream" and STREAM_RESPONSE and host not in STREAM_EXCLUDE_HOSTS
            and not (matched_sub_profile and matched_sub_profile.get("preserve_accept_encoding"))):
        flow.request.headers["accept-encoding"] = "identity"
    if stream_mode == "stream":
        # 请求侧要了流式：响应侧据此判断"没走流式"到底算不算降级（C-2）。
        # 不设这个标记的话，普通非流式请求（绝大多数）也会被记成 non_sse 降级。
        flow.metadata["shield_stream_requested"] = True

    # 清洗 tools schema 的 enum 非字符串值（Gemini function_declarations 兼容）。
    # 仅限已知中转渠道（实测其 tools 转换器拒绝非字符串 enum）
    # 且模型为 gemini 系列（Google API 校验 enum 类型，其他模型原生 API 不校验）；
    # 其余渠道/模型不做改动，保持原生 schema。
    # enum 清洗对任何上游都是无损操作（enum 仅取值提示），官方三渠道原生 API
    # 校验宽松可不改；中转渠道的 tools 转换器拒绝非字符串 enum（实测），
    # 故对所有非官方渠道 + gemini 模型启用。
    enum_changed = False
    if (not (matched_sub_profile and matched_sub_profile.get("skip_enum_clean"))
            and up_name not in ("openai", "deepseek", "anthropic")
            and str(body.get("model", "")).startswith("gemini")):
        enum_changed = _clean_tool_enums(body)
    # 标记 reasoning_effort 可疑值（不修改请求）：上游 400 时在事件里提示
    # 下游排查模型配置（pi 的 thinkingLevelMap off→"none" 曾导致识图 400）
    flow.metadata["shield_reasoning_effort"] = _clean_reasoning_effort(body, up_name)
    _sweep()
    # 16 位十六进制 = 64 bit。原来取 8 位（32 bit），生日碰撞在实测里 1 万请求还是
    # 0 次、2 万就到约 4.6%、10 万约 69%——重度用户一天就能跑到那个量级，
    # 而 sid 碰撞意味着两个会话的占位符映射串到一起，会把别人的原文还原给你，
    # 属于最严重的一类故障。加宽到 64 bit 后同样 10 万请求碰撞概率约 2.7e-10。
    # sid 只在进程内内存表和事件库里做关联键，加长不影响任何对外协议。
    sid = uuid.uuid4().hex[:16]
    _new_session(sid, source=source)
    flow.metadata["session_id"] = sid
    # 命令拦截的回声抑制基线（W2-1）：请求体里已经出现的危险命令说明是用户自己
    # 问的（或上下文带进来的），上游没凭空多给东西 → 既不记录也不改写。
    # 必须在**脱敏之前**算（raw_content 还是客户端原文）：脱敏后路径/域名都变成
    # 占位符，判不准也没意义。注意 `raw_content` 在命令拦截未启用时不会扫。
    _remember_request_cmd_snippets(sid, raw_content)
    # 2.0 审计：从请求 header 读 probe_id + canaries（panel 主动探针注入），读完即 strip 不转发上游
    probe_id = flow.request.headers.get("x-shield-probe-id", "") or ""
    if probe_id:
        flow.metadata["probe_id"] = probe_id
        flow.request.headers.pop("x-shield-probe-id", None)
    canary_hdr = flow.request.headers.get("x-shield-canaries", "") or ""
    if canary_hdr:
        nonces = [n for n in canary_hdr.split(",") if n]
        flow.metadata["audit_canaries"] = set(nonces)
        # 注意：**只记在 flow 上，先不写全局表** —— 注册是"脱敏副作用"，
        # 必须排在准入之后（见下方 _mask_admit 处的不变式 7）：被 busy/timeout 拒掉的
        # 请求从未上行，注册进去只会留下永远不会被匹配的僵尸 nonce（占 TTL 表）。
        # 头照旧立刻剥掉：无论本条最终走不走脱敏，它都不该转发给上游。
        flow.request.headers.pop("x-shield-canaries", None)

    if DEBUG:
        _raw = flow.request.content or b""
        _debug(f"REQUEST {host}{path.split('?')[0]} -- 原始(未脱敏)", sid,
               _raw.decode("utf-8", errors="replace"))

    # fail-closed：整个脱敏管线包一层，异常时阻断请求（503），绝不放行原文上行。
    # 关闭 fail-closed 仅用于排查问题：异常时记录 ERR 后继续转发（可能泄露原文）。
    # body_rewritten / first_diff_byte 只用于 MASK 事件的诊断，不参与脱敏决策：
    # 用户报「上游缓存命中率归零」时，这两个值能直接区分「我们改了字节」与
    # 「上游自己 miss」，也是决定要不要做字节级替换的唯一实测依据。
    body_rewritten = False
    first_diff_byte = -1
    ner_skips = {}          # 管线异常时下面的 MASK 事件仍会走到（fail-open 分支），需先有默认值
    ner_metrics = {}        # 同上：治理器指标也要有默认值，异常路径才不至于 NameError
    _mask_t0 = time.perf_counter()
    # ---- A-6 / B-4：准入判定 ----
    # 必须在**任何签发副作用之前**（§4.2 不变式 7）：队列满就干净利落地拒掉，
    # 不能"先签了占位符再拒"——那会把复用表和 `_RECENT_*` 污染成"存在但从未上行"的条目。
    # 判据是字节预算 + 条数上限（按条数算的最坏值会失控：16 条 × 32MB = 512MB）。
    flow.metadata["shield_request_decoded_bytes"] = len(raw_content)
    _mask_deadline = time.monotonic() + _ENGINE_DEADLINE_S
    _mask_cancel = getattr(flow, "_shield_mask_cancel", None)
    if _aux_reserve(flow) is None:
        _emit("BLOCK", host=host, method=method, path=path.split("?")[0], sid=sid,
              reason="aux_busy", block_source="engine", upstream=up_name, **source)
        flow.response = http.Response.make(
            503, b'{"error":{"code":"shield_aux_busy","upstream_sent":false}}',
            {"content-type": "application/json"})
        _drop(sid)
        return
    if not _mask_admit(len(raw_content)):
        _st = mask_pool_stats()
        _emit("BLOCK", host=host, method=method, path=path.split("?")[0], sid=sid,
              reason="engine_busy", block_source="engine", engine_busy=True,
              engine_queue_depth=_st.get("queue_depth"),
              engine_queue_bytes=_st.get("queued_bytes"),
              bytes=len(raw_content),
              msg="脱敏队列已满，请求未脱敏且未上行（客户端应退避重试）",
              upstream=up_name, **source)
        flow.response = http.Response.make(
            503,
            json.dumps({"error": {"code": "shield_busy", "reason": "engine_busy"}},
                       ensure_ascii=False).encode("utf-8"),
            {"content-type": "application/json",
             # 抖动退避：固定 Retry-After 会让被拒客户端同一时刻一起回来，
             # 正是本次故障里"503 重试风暴"的形态。
             "Retry-After": str(_retry_after_seconds())},
        )
        _drop(sid)
        return
    # 准入通过才注册 canary（不变式 7：任何签发/登记副作用都排在准入之后）
    for _nonce in (flow.metadata.get("audit_canaries") or ()):
        with _AUDIT_CANARY_LOCK:
            _AUDIT_CANARY_REGISTRY[_nonce] = time.time()
    try:
        # 重活交给专职线程（见 _MASK_POOL）：本函数是 async 钩子，mitmproxy 会在
        # 事件循环里 await 它——等待期间其他连接的收发照常进行，一条慢会话不再冻住整机。
        _t_submit = time.perf_counter()
        try:
            _fut = asyncio.get_running_loop().run_in_executor(
                _MASK_POOL, _mask_pipeline_worker,
                body, sid, raw_content, enum_changed, has_dup_keys, root_is_object, _t_submit,
                _mask_deadline, _mask_cancel,
            )
        except Exception:
            # Submit failed: no worker will run its finally, so return admission here.
            _mask_abandon(len(raw_content))
            raise
        _mask_session = _session_get(sid)
        flow.metadata["shield_mask_pending"] = True

        def mask_finished(future):
            flow.metadata.pop("shield_mask_pending", None)
            if not future.cancelled():
                future.exception()
            if _mask_cancel is not None and _mask_cancel.is_set() and _mask_session is not None:
                _drop(sid, expect=_mask_session)

        _fut.add_done_callback(mask_finished)
        try:
            # ---- B-5：端到端 deadline ----
            _res = await _await_with_deadline(_fut, max(0.0, _mask_deadline - time.monotonic()),
                                               _cancel_signal(flow))
        except asyncio.TimeoutError:
            if _mask_cancel is not None:
                _mask_cancel.set()
            # 与 `peak_wait_ms` 同一把锁：`_MASK_TIMEOUTS` 是一个整体快照，
            # 两个字段分开加锁会让 `/api/engine/metrics` 读到“计数已增、峰值未更新”。
            with _MASK_ADMISSION_LOCK:
                _MASK_TIMEOUTS["count"] += 1
            _emit("BLOCK", host=host, method=method, path=path.split("?")[0], sid=sid,
                  reason="engine_timeout", block_source="engine",
                  bytes=len(raw_content),
                  msg=f"脱敏超过 {int(_ENGINE_DEADLINE_S)}s 未完成，请求已中止（未上行）",
                  upstream=up_name, **source)
            flow.response = http.Response.make(
                503,
                json.dumps({"error": {"code": "shield_timeout", "reason": "engine_timeout"}},
                           ensure_ascii=False).encode("utf-8"),
                {"content-type": "application/json", "Retry-After": "5"},
            )
            # 不 `_drop(sid)`：worker 还在跑（shield 没取消它），主协程 pop 掉同一个
            # dict 就是"一边删一边写"的竞态。会话此刻 `inflight=False`（那是在脱敏
            # 成功、请求出网前才设的），`_sweep` 会按 TTL 正常回收它，不会泄漏。
            # 超时这件事本身已经由 BLOCK 事件（reason=engine_timeout）与
            # `engine_timeouts` 指标留痕，不需要再往会话里塞一个没人读的标记。
            # 孤儿 future 的异常必须被取走：否则 asyncio 会在 GC 时打
            # "Future exception was never retrieved"，污染日志（而这条日志正是
            # 用户排查时最需要干净的地方）。
            try:
                _fut.add_done_callback(lambda f: f.cancelled() or f.exception())
            except Exception:
                pass
            return
        # scan_scope / role_texts 在脱敏前算好带回：后面的 MASK 事件与会话都要用。
        if _res.masked_bytes is not None:
            flow.metadata["shield_request_decoded_bytes"] = len(_res.masked_bytes)
        scan_scope = _res.scan_scope
        role_texts = _res.role_texts
        # 本轮语义识别有没有降级（空 dict = 全程生效）：MASK 事件如实上报，
        # 静默降级等于「以为开了、其实没脱」。
        ner_skips = _res.ner_skips
        ner_metrics = _res.ner_metrics or {}
        # ── 出口前复检（最后一道网）───────────────────────────────────────
        # 脱敏后的字节回头再扫一遍：仍能匹配到本次登记的原文就**记录**（默认）。
        # 抓的是「规则漏了 / 路径豁免错了 / 覆盖项算错了」这类已知会发生的
        # 缺陷（不是假想风险）。超预算时跳过并留痕。
        #
        # ⚠️ **默认不阻断**（用户第一准则，2026-10-26 定案，详见
        # `_MASK_EGRESS_BLOCK` 的注释）：Maskit 是本地透明代理，阻断请求等于
        # 让用户的整条业务链路不可用（微信机器人 / 编辑器助手 / CI 都会只看到
        # 「上游 503」）。漏一个值的代价可事后补救，断链不可。所以这里默认
        # 只记事件 + 取证，请求照常上行；需要旧行为（命中就拦）的用户显式设
        # `MASKIT_EGRESS_BLOCK=1`。
        #
        # ⚠️ 必须在 `masked_bytes is None` 时**也跑**（2026-10-25 复核发现）：
        # 原实现整块包在 `if _res.masked_bytes is not None:` 里，于是**零改写**
        # 的请求完全不复检 —— 而「零改写」恰恰可能是「本该遮但规则漏了」，
        # 那正是这道网存在的唯一理由。零改写时拿客户端原始字节复检（它就是要
        # 上行的那份字节），语义完全一致。
        _egress_body = (
            _res.masked_bytes.decode("utf-8", errors="replace")
            if _res.masked_bytes is not None
            else (flow.request.content or b"").decode("utf-8", errors="replace")
        )
        _sess_now = _session_get(sid, {})
        # needle 只取**本轮新增**（`new_orig`），不取会话累计 `fwd` ——
        # 否则长会话 needle 超过上限后复检永久失效（见 `_mask_egress_needles` 注释）。
        _needles = _mask_egress_needles(
            _sess_now.get("fwd") or {}, _sess_now.get("labels") or {},
            _sess_now.get("new_orig") or set(),
        )
        if _needles:
            try:
                _leaked = _mask_egress_verify(_egress_body, _needles, sid)
            except Exception:
                _leaked = False
            if _leaked:
                # 默认只记录；显式开启 `MASKIT_EGRESS_BLOCK=1` 才真的拦。
                # `decision` 字段必须如实区分两种形态 —— 前端与统计靠它归因，
                # 把「flagged」写成「blocked」会让用户以为请求被拦了（它明明上行成功）。
                _blocking = bool(_MASK_EGRESS_BLOCK)
                _leaked_items = _leaked_values(_egress_body, _needles,
                                               _sess_now.get("labels") or {})
                # 降频（仅 flagged 形态）：同一批值在长会话里每轮重发，不降频就会
                # 十几秒报一次完全相同的内容（2026-12-09 真机：930 条只有 10 个指纹）。
                # **`blocked` 形态不降频**：那是真拦了请求，每一次都必须留行。
                _new, _suppressed = _egress_flagged_dedup(host, _leaked_items) \
                    if not _blocking else (True, 0)
                if _new:
                    # 事件类型必须与处置形态一致（2026-12-14 用户反馈「告警太多」）：
                    # flagged = 复检看到残留、按「用户第一准则」照常放行，它**不是阻断**，
                    # 却一直记成 BLOCK —— 列表里整片红色「阻断」、`alerts` 也把它算进去，
                    # 用户以为请求都被拦了。真拦才用 BLOCK，只记录用 EGRESS_NOTE
                    # （同 `decision` 字段的口径，见上面 2026-10-26 的注释）。
                    _emit("BLOCK" if _blocking else "EGRESS_NOTE",
                          host=host, method=method,
                          path=path.split("?")[0], sid=sid,
                          reason="egress_verify", block_source="egress",
                          bytes=len(_egress_body),
                          decision="blocked" if _blocking else "flagged",
                          leaked=_leaked_items,
                          # 窗口内被抑制的同类事件数：0 时不带这个键（避免常态噪声）。
                          **(({"suppressed": _suppressed}) if _suppressed else {}),
                          msg=("脱敏后仍能匹配到本次登记的原文，请求已阻断（未上行）"
                               if _blocking else
                               "脱敏后仍能匹配到本次登记的原文（仅记录，请求照常上行）"),
                          upstream=up_name, **source)
                if _blocking:
                    flow.response = http.Response.make(
                        503,
                        json.dumps(
                            {"error": {"code": "shield_egress_unmasked",
                                       "reason": "egress_verify"}},
                            ensure_ascii=False,
                        ).encode("utf-8"),
                        {"content-type": "application/json", "x-should-retry": "false"},
                    )
                    return
        # 脱敏取证（C-2）：记一条「厂商实际收到的 body」（内存、有界、不含凭据原文）。
        # 用户想核对「发出去的是不是占位符」只能抓包，这条缓冲是唯一的本地证据。
        #
        # ⚠️ 必须在 `masked_bytes is None`（**零改写**）时也记：零改写的请求同样
        # 上行，用户同样想核对「它是不是真的没被遮」——而那正是最需要证据的场景。
        # 原实现整块包在 `if ... is not None:` 里，零改写请求在取证缓冲里查不到
        # （2026-10-25 复核）。
        _egress_preview_add(sid, host, path, _egress_body, (_sess_now.get("labels") or {}))
        if _res.masked_bytes is not None:
            # ── per-kind `block` 三态（B-4）──────────────────────────────
            # 命中类型被设为 block 时：已遮（占位符替换完成）但**不放行**——
            # 返回 503 让用户知道「这类值按你的设置不该出网」。
            # 与 `egress_verify` 的区别：那是引擎自己发现漏了，这是**用户配置**的
            # 主动拦截，所以 block_source 仍是 engine（归因不同）。
            _blk, _blocked_labels = _take_rule_block(sid)
            if _blk:
                _emit("BLOCK", host=host, method=method, path=path.split("?")[0],
                      sid=sid, reason="rule_action_block", block_source="engine",
                      bytes=len(_res.masked_bytes),
                      msg="按规则三态设置阻断（命中类型：%s）" % ",".join(_blocked_labels[:6]),
                      upstream=up_name, **source)
                flow.response = http.Response.make(
                    503,
                    json.dumps(
                        {"error": {"code": "shield_rule_blocked",
                                   "reason": "rule_action_block",
                                   "labels": _blocked_labels}},
                        ensure_ascii=False,
                    ).encode("utf-8"),
                    {"content-type": "application/json", "x-should-retry": "false"},
                )
                return
            # 回写必须在事件循环线程里做（flow 是 mitmproxy 的对象）。
            # （取证已在上面统一记过，见 `_egress_preview_add` 那条注释）
            flow.request.content = _res.masked_bytes
            body_rewritten = True
            first_diff_byte = _res.first_diff_byte
    except Exception as e:
        _drop(sid)
        emit_path_err = orig_path if (CAPTURE_MODE == "reverse" and not is_sub_flow) else path
        if FAIL_CLOSED:
            _emit("BLOCK", host=host, method=method, path=emit_path_err.split("?")[0], reason="mask_pipeline_failed", block_source="engine", msg=str(e)[:200], upstream=up_name, **source)
            flow.response = http.Response.make(
                503,
                json.dumps({"error": "shield_mask_failed", "reason": "mask_pipeline_failed"}, ensure_ascii=False).encode("utf-8"),
                {"content-type": "application/json"},
            )
            return
        _emit("ERR", host=host, method=method, path=emit_path_err.split("?")[0], sid=sid, msg="mask:" + str(e)[:200], upstream=up_name, **source)
        return

    if DEBUG:
        _raw2 = flow.request.content or b""
        _debug(f"REQUEST {host}{path.split('?')[0]} -- 脱敏后(发往上游)", sid,
               _raw2.decode("utf-8", errors="replace"))

    fwd = _session_get(sid, {}).get("fwd", {})
    labels = _session_get(sid, {}).get("labels", {})
    # 本次实际命中的唯一原文（mask 里累积，跨字符串叶子不覆盖）。
    # hit_count=本次命中数；new_count=其中本次新增的（_hit 在 _remember 前记录）
    last_hits = _session_get(sid, {}).get("last_hits") or set()
    new_orig = _session_get(sid, {}).get("new_orig") or set()
    hit_count = len(last_hits)
    new_count = len(last_hits & new_orig)
    items = []
    # 明细上限提到 30：OpenCode 长会话常 >10 命中，截断后无法定位误伤词
    # 优先展示本次命中的项，让 count 与明细对得上
    shown = set()
    hit_items = [o for o in last_hits if o in fwd]
    ordered = list(hit_items) + [o for o in fwd if o not in last_hits]
    for orig in ordered[:30]:
        tok = fwd.get(orig, "")
        if not tok:
            continue
        m = _PLACEHOLDER_PARTS_RX.match(tok)
        label = labels.get(orig, "")
        roles = _hit_roles_for(orig, role_texts)
        # 凭据类标签（CREDENTIAL_LABELS：API_KEY/TOKEN/SECRET/ACCESS_KEY/JWT/CONNSTR/PRIVATE_KEY）永不明文落库：
        # 只存类型 + 打码 preview + 长度 + sha256 摘要（审计要求，v1.5.19 起）。
        # 非凭据 PII 保留 original（项目约定：明文只进详情弹窗，导出/列表用 preview）。
        is_cred = is_credential(label)
        item = {
            "tok": tok,
            "label": label,
            "hash": m.group(2) if m else "",
            "length": len(orig),
            "preview": _preview(orig, label),
        }
        if is_cred:
            item["cred"] = True
            item["digest"] = _cred_digest(orig)
        else:
            item["original"] = orig
        if roles:
            item["roles"] = roles[:6]
        if len(orig) <= 2:
            item["short"] = True
        items.append(item)
        shown.add(orig)
    emit_path = orig_path if (CAPTURE_MODE == "reverse" and not is_sub_flow) else path
    # 对话摘要：只保留 user/assistant 文本，便于日志阅读（不是整包 JSON）
    try:
        dialog = _extract_chat_dialog(flow.request.content, 4000)
    except Exception:
        dialog = ""
    try:
        raw_preview = _body_preview(flow.request.content, 800)
    except Exception:
        raw_preview = ""
    # 落库前凭据清洗：dialog/preview 即使残留凭据形态（SECRET 规则外的变体）也不留明文
    dialog = _redact_credentials(dialog)
    raw_preview = _redact_credentials(raw_preview)
    # 短词命中计数：便于界面提示「过短词误伤」
    short_hits = sum(1 for it in items if it.get("short"))
    model = _extract_model(body)
    try:
        flow.metadata["shield_model"] = model
    except Exception:
        pass
    # model 存入会话：RESTORE 事件（含流式接管路径）从会话读取，避免响应阶段再解析请求体
    try:
        s_sess = _session_get(sid)
        if s_sess is not None:
            s_sess["model"] = model
            # 标记 in-flight：请求已发出、响应未到，_sweep 不得按 TTL 删本会话
            s_sess["inflight"] = True
            # scan_scope 存入会话：RESTORE 事件要复用（前端归因展示），
            # 避免硬编码猜测「命中来自 system/历史」
            s_sess["scan_scope"] = scan_scope
            # role_texts 供 RESTORE items 归因（_hit_roles_for 需要）
            s_sess["role_texts"] = role_texts
            # 请求对话摘要存入会话：RESTORE 事件带 dialog_req（用户消息），
            # 回复日志弹窗才能显示用户发送的内容（曾 100% 缺失，SHIELD-DIALOG-002）
            s_sess["req_dialog"] = dialog
            s_sess["stream_mode"] = stream_mode
            # 客户端名存入会话：RESTORE 事件复用（曾缺 upstream 字段，
            # 日志列表「客户端」列 MASK 行有值、RESTORE 行空白，显示不统一）
            s_sess["upstream_name"] = up_name
            # 脱敏管线耗时（毫秒）：MASK 事件展示，用户可看到代理增加的开销
            s_sess["mask_ms"] = (time.perf_counter() - _mask_t0) * 1000
            if ner_skips:
                # 降级明细存会话：详情弹窗按 `_detailSeq` 回源的是 **RESTORE** 事件，
                # 只挂在 MASK 上的话列表合并行看得到、弹窗看不到（半可见）。
                s_sess["ner_skips"] = ner_skips
            if ner_metrics:
                # 同一条坑的第三次（前两次：degraded / block_source）：治理器指标
                # （等待时长、全局限流次数）原先只挂 MASK，配对的 RESTORE 行没有，
                # 于是"降级可见"在弹窗里等于没做。
                s_sess["ner_metrics"] = ner_metrics
    except Exception:
        pass
    # P0-b：脱敏耗时与完成时刻写进 flow.metadata，供 `error()` 在 resp=0 的 ERR
    # 事件里归因（「卡在脱敏」vs「卡在上游」）。放在 emit 之前、且不依赖会话是否
    # 存在 —— 会话被 `_sweep` 回收后 metadata 仍在，而归因靠的正是它。
    try:
        flow.metadata["shield_mask_ms"] = round((time.perf_counter() - _mask_t0) * 1000, 1)
        flow.metadata["shield_mask_done_at"] = time.time()
    except Exception:
        pass
    _s_signed = _take_signed_skips(sid)
    _media_skipped = _take_media_skips(sid)
    _vision_masked, _vision_verified, _vision_lines, _vision_covered, _vision_ms, \
        _vision_tiles_deg, _vision_placeholder = _take_vision_masks(sid)
    # @guard G503 图片张数/遮盖数/耗时写回会话：详情弹窗回源的是 RESTORE
    # （见前端 `_detailSeq`），只挂 MASK 等于弹窗里永远看不到这张图发生了什么。
    _vsess = _session_get(sid)
    if isinstance(_vsess, dict) and _vision_masked:
        _vsess["vision_masked"] = _vision_masked
        if _vision_covered:
            _vsess["vision_covered"] = _vision_covered
        if _vision_ms:
            _vsess["vision_ms"] = _vision_ms
        if _vision_tiles_deg:
            _vsess["vision_degraded_tiles"] = _vision_tiles_deg
        if _vision_placeholder:
            _vsess["vision_placeholder"] = _vision_placeholder
    # 严格模式闸门（§B3）必须在**请求出网前**生效：此时脱敏已完成（命中/占位符已定），
    # 只差回写与放行。判据用 inspection 的类别表：exempt（签名块按契约不扫）与 info
    # （取消/直通）不阻断，只有「检测没跑完」类降级才阻断。
    # 代价（如实声明）：占位符已签发，会留在跨请求复用表里（同值复用，不新增泄漏面）；
    # 本条请求本身未上行、也未回写 flow。
    if NER_REQUIRE_COMPLETE and inspection.has_blocking_reason(ner_skips):
        _strict_codes = sorted(c for c in ner_skips if ner_skips.get(c))
        _strict_report = inspection.build_report(
            decision=inspection.DECISION_BLOCKED,
            reasons=dict(ner_skips, semantic_incomplete=1),
            failed=True,
        )
        _emit("BLOCK", host=host, method=method, path=path.split("?")[0], sid=sid,
              reason="semantic_incomplete", block_source="engine",
              bytes=len(raw_content),
              msg=("严格模式：本次语义检测未完整执行（%s），已阻断，未上行"
                   % ", ".join(_strict_codes)),
              upstream=up_name, **source, **_strict_report)
        flow.response = http.Response.make(
            503,
            json.dumps({"error": {"code": "shield_semantic_incomplete",
                                  "reason": "semantic_incomplete",
                                  "hint": "已开启「语义检测必须完整」，本条未上行。请稍后重试，或在面板关掉该开关。"},
                        **_strict_report},
                       ensure_ascii=False).encode("utf-8"),
            {"content-type": "application/json", "Retry-After": "5"},
        )
        _drop(sid)
        return
    _warned_n, _warned_labels = _take_warned(sid)
    _known_n = _take_known_hits(sid)
    _egress_skipped, _egress_skip_reason = _take_egress_skip(sid)
    _egress_passed = _take_egress_pass(sid)
    _emit(
        "MASK",
        host=host,
        method=method,
        path=emit_path.split("?")[0],
        sid=sid,
        count=hit_count,          # 本次实际命中的唯一原文数（含历史复用）
        new_count=new_count,      # 其中本次新增的
        # warn 三态（B-4）：本轮被「只提醒」放行的值与类型。取走即清（请求级）。
        # 不发出去等于用户设了 warn 却什么都看不到——那和关掉规则没区别。
        **(({"warned": _warned_n, "warned_labels": _warned_labels}
            if _warned_n else {})),
        # known 正向打码命中数（B-1）：让「无锚点却被遮」可归因，不必怀疑规则误报。
        **({"known_hits": _known_n} if _known_n else {}),
        # 出口复检被跳过（B-2）：「超预算跳过必须留痕」这条承诺的唯一落点。
        **({"egress_skipped": True, "egress_skip_reason": _egress_skip_reason}
            if _egress_skipped else {}),
        # 出口复检「命中了但按规则同口径判定不该遮」的条数：豁免不能静默
        # （AGENTS.md §3.8）。用户看到它就能区分「复检没跑」与「跑了但全放行」。
        **({"egress_passed": _egress_passed} if _egress_passed else {}),
        masked_total=len(fwd),    # 会话累计脱敏的唯一值总数（历史会增长）
        items=items,
        upstream=up_name,
        model=model,
        dialog=dialog,
        req_preview=raw_preview,
        scan_scope=scan_scope,
        short_hits=short_hits,
        stream_mode=stream_mode,
        mask_ms=round((time.perf_counter() - _mask_t0) * 1000, 1),
        # 语义识别降级审计：本轮是否有叶子没走 NER（预算耗尽 / 单条过长 / 单次超时 /
        # 模型不可用），以及各原因各几条。非空时事件行会标出来，用户不必再去翻日志。
        #
        # ⚠️ 置位判据是 `degraded_reasons`（只认 degraded 类），**不是**「ner_skips 非空」：
        # `partial_scope`（短名降噪 / 启发层截断）与 `exempt`（签名块按契约不扫）按设计
        # 不降级，混进来会让详情弹窗每行都弹黄框（2026-12-09 真机 64/65）。它们仍完整
        # 出现在 `reason_codes` 里，可见性不受影响。
        **({"ner_truncated": True, "ner_skip_reasons": ner_skips}
           if inspection.degraded_reasons(ner_skips) else {}),
        # A-6/C-1：排队时长单列（它与 mask_ms 是两回事：一个在等前面的请求，
        # 一个是自己在算），排障时"慢"的归因靠它。
        **({"queue_wait_ms": _res.queue_wait_ms} if _res.queue_wait_ms >= 1.0 else {}),
        # B-2：治理器指标（信号量等待 / 全局限流次数）。缺省不加字段，避免噪声。
        **(ner_metrics or {}),
        # 请求体形态：标准 LLM 形态不带该字段；非对象根 / 白名单外形态各记一种，
        # 便于用户在日志里发现「这条是靠兜底脱敏的」并反馈新协议形态。
        **({"body_shape": "non_object_root"} if not root_is_object
           else {"body_shape": "unknown_shape"} if unknown_shape else {}),
        # 前缀诊断（均不含原文）：本次是否回写了请求体、回写后与客户端原始字节的
        # 首个差异位置、命中的占位符是否为复用。用户报「上游缓存命中率归零」时，
        # 这三项能直接区分「我们改了字节」与「上游自己 miss」。
        body_rewritten=body_rewritten,
        first_diff_byte=first_diff_byte,
        suffix_reused=bool(_session_get(sid, {}).get("suffix_reused")),
        # 签名思考块整块豁免计数（本轮）：静默豁免必须可见，否则用户会以为全扫过了。
        # 缺省不加字段，避免常态噪声（与 ner_truncated 同一做法）。
        **({"signed_blocks_skipped": _s_signed} if _s_signed else {}),
        # 媒体/内联二进制整块豁免计数（本轮）：同上，静默豁免不可接受。
        **({"media_skipped": _media_skipped} if _media_skipped else {}),
        # 图片像素已被打码的张数（本轮）：它不是占位符命中，但同样是“真的改过内容”，
        # 不暴露的话用户在统计里看到 hits=0，会以为这张图没被处理。
        **({"vision_masked": _vision_masked} if _vision_masked else {}),
        # 自校验通过数应等于打码数；不等 = 定位退回了整行（用户能在日志里看到）
        **({"vision_verified": _vision_verified} if _vision_masked else {}),
        **({"vision_lines_masked": _vision_lines} if _vision_lines else {}),
        # 其中整图遮盖的张数 + 图片总耗时：前者区分“精确打码”与“涂成灰块”，
        # 后者是「请求为什么慢/为什么 503」的唯一直接证据（旧版只能拿 mask_ms 倒推）。
        **({"vision_covered": _vision_covered} if _vision_covered else {}),
        # 按片降级：有几条带**没扫成**、只做了条带遮盖（tile 模式）。这个数字非零
        # 说明"这张图有内容没经过 OCR"，必须让用户看得见，不能只体现在图变灰上。
        **({"vision_degraded_tiles": _vision_tiles_deg} if _vision_tiles_deg else {}),
        # 彻底失败被换成"图片已省略"说明图的张数。
        **({"vision_placeholder": _vision_placeholder} if _vision_placeholder else {}),
        **({"vision_ms": _vision_ms} if _vision_ms else {}),
        # 统一检测口径（§B1）：处置结论 + 完整度 + 原因码，与扩展桥接同源。
        **inspection.report_for_mask(changed=bool(hit_count), ner_skips=ner_skips,
                                     signed_skipped=_s_signed,
                                     media_skipped=_media_skipped),
        **source,
    )


class _ResponseResult(NamedTuple):
    content: bytes | None  # already encoded wire bytes; no loop-side compression
    ok: bool
    error: str | None
    block: http.Response | None
    debug_text: str | None
    summary: dict | None  # worker-prepared event, published only by the result owner


def _response_offload(flow, sid, host, method, emit_path, source, ct):
    """整包响应侧的重活（A-3），跑在 `_AUX_POOL` 线程里。

    只**读** flow，不改它的任何字段；需要正文的三处一律显式传 `streamed_text`
    （restore 后的文本），回写统一交给调用它的协程（§4.2 不变式 3）。

    返回 `_ResponseResult`，包含编码后的正文和已准备的 RESTORE 事件：
      new_content  None = 未还原（体积超限或非结构化 ct），事件循环保持原文；
      err          非空 = 还原阶段抛异常（调用方记 ERR）；**审计与响应扫描照常执行**
                   —— 它们是安全层，不能因为"还原没做"就整段跳过（见下方注释）；
      block        非空 = 要把响应换成这个 503（命令拦截或审计熔断）。
    """
    _aux_stat_add("submitted")
    return _response_offload_locked(flow, sid, host, method, emit_path, ct, source)


def _stream_finish_offload(flow, sid, host, method, emit_path, source, restored_text,
                          session_ref=None, enqueued_at=None):
    """流式收尾的审计 + 响应扫描（0.6.0：从事件循环搬到 `_AUX_POOL`）。

    为什么**可以**搬：整包路径的 `_response_offload` 早就在 aux 线程里调用同样的
    `_audit_response` / `_scan_response`（含只读访问 flow.metadata）—— "审计/扫描在
    非循环线程上跑"已是本仓库的既有事实，这里只是把同款模式用到流式路径上。

    与整包路径唯一的差别：流式回调是**同步**的（mitmproxy 的 stream 回调没有 await
    点），所以投递后不等待。由此带来一个必须一起处理的事：`_drop(sid)` 也放到这里，
    否则会话可能在扫描读会话态之前就被丢掉（会静默少一次响应扫描）。

    实测收尾成本（事件循环原被占住的时间）：64KB ≈ 15ms、1MB ≈ 127ms、4MB ≈ 216ms。
    """
    _waited0 = time.perf_counter()
    # 流式收尾是"投递即返回"，事件循环侧看不到任何等待 —— 这里是唯一能证明
    # "响应慢在池排队"的位置：排队时长 = 投递时刻 → 真正开跑的时刻。
    _queued_ms = 0.0
    if enqueued_at:
        _queued_ms = (_waited0 - enqueued_at) * 1000.0
        if _queued_ms >= _AUX_WAIT_TRACE_MS[0]:
            _AUX_WAIT_TRACE_MS[0] = _queued_ms
        if _queued_ms >= _AUX_WAIT_TRACE_S * 1000.0:
            _emit("ERR", host=host, method=method, path=emit_path.split("?")[0], sid=sid,
                  msg="流式收尾在脱敏线程池排队 %.0fms（池宽 %d，见 aux_pool_stats）" % (
                      _queued_ms, _AUX_POOL._max_workers),
                  reason="stream_finish_wait", aux_wait_ms=round(_queued_ms, 1), **source)
    try:
        _aux_stat_add("wait_ms_total", _queued_ms)
        _aux_stat_add("stream_finish")
        # `apply_block=False`：流式响应此刻已逐块下发到客户端，**再写 flow.response
        # 既拦不住也已经晚了**；而且这里是 aux 线程，`flow.response = ...` 是 mitmproxy
        # 状态，按本模块不变式 3 只能在事件循环线程碰（整包路径同样显式传 False）。
        # 熔断的**记录**不受影响：`_audit_response` 先 `_emit("BLOCK", ...)` 再判断是否回写，
        # 所以流式路径上的语义是"审计熔断：只记录、不回写"，且如实写在这里。
        _audit_response(flow, sid, host, method, emit_path, source,
                        streamed_text=restored_text, apply_block=False)
        _scan_response(flow, sid, host, method, emit_path, source,
                       streamed_text=restored_text)
    except Exception as e:
        # 与整包路径同口径：失败必须留痕（审计是安全层，不能因为搬了线程就静默丢）
        _aux_stat_add("failed")
        _log("[stream] 收尾审计/扫描失败：%s: %s" % (type(e).__name__, str(e)[:120]))


def aux_drain(timeout=10.0):
    """等"已投递但未完成"的 aux 任务收尾（测试 / 诊断 / 冒烟脚本用）。

    流式收尾是投递即返回的，所以断言审计结果前必须先过这个闸口。
    返回 True = 已排空；False = 超时（并留一行日志，不静默）。
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    while time.monotonic() < deadline:
        with _AUX_PENDING_LOCK:
            if _AUX_PENDING[0] <= 0:
                return True
        time.sleep(0.005)
    with _AUX_PENDING_LOCK:
        left = _AUX_PENDING[0]
    _log("[aux] drain 超时：仍有 %d 项未完成" % left)
    return False


def _response_offload_locked(flow, sid, host, method, emit_path, ct, source):
    """Response computation under the submission's count/byte reservation."""
    raw = flow.response.content or b""
    new_content = None
    err = None
    # 登记轮询映射要带来源指纹（见 `_poll_client_fp`）：同一台机器上共用同一把
    # 上游 key 的另一个应用，不能只凭资源 ID 命中就把别人的占位符还原成明文。
    _poll_fp = _poll_client_fp(flow)
    _req_path = ((getattr(flow, "metadata", None) or {}).get("shield_request_path")
                 or getattr(getattr(flow, "request", None), "path", "") or "")
    _poll_reg_path = emit_path if _is_pollable_path(emit_path) else (_req_path or emit_path)
    try:
        if "text/event-stream" in ct:
            if raw.lstrip().startswith((b"{", b"[")):
                try:
                    new_content = _restore_json_body(
                        raw, sid, host, method, emit_path,
                        flow.response.headers.get("content-type", "") or "",
                        client_fp=_poll_fp, poll_path=_poll_reg_path)
                except Exception:
                    new_content = _restore_sse_body(raw, sid)
            else:
                new_content = _restore_sse_body(raw, sid)
        elif _is_ndjson_ct(ct):
            new_content = _restore_ndjson_body(raw, sid)
        elif "json" in ct:
            new_content = _restore_json_body(
                raw, sid, host, method, emit_path,
                flow.response.headers.get("content-type", "") or "",
                client_fp=_poll_fp, poll_path=_poll_reg_path)
    except Exception as e:
        # ⚠️ 这里**不能 return**（0.6.0 修 A-3 重构引入的 fail-open 回归）：
        # 0.5.0 的等价分支只置 ok = False，紧接着的审计与响应扫描**无条件执行**；
        # 本函数一度在异常时直接 return，于是"body 形态能诱发还原异常"就等价于
        # "这条响应不做审计、不落响应扫描" —— 输入可控地关掉一层安全检测。
        # 还原失败时下游按**未还原原文**继续扫（审计口径照旧只扫前 128KB）。
        _aux_stat_add("failed")
        err = str(e)[:200]
    # 还原后的文本：审计与 S9 都必须扫**还原后**的文本（占位符状态下路径/主机名
    # 都是假的，判不准也没意义）；未还原时退回原文，与旧路径一致。
    text = new_content.decode("utf-8", errors="replace") if new_content is not None \
        else raw.decode("utf-8", errors="replace")

    block = None
    cmd_blocked = (_session_get(sid) or {}).get("cmd_blocked")
    if cmd_blocked:
        # W2-4：block 模式的**非流式**收敛——整包换成结构化错误。
        # 流式路径无法回收已下发的字节，那条路径靠槽位置空截断下发（见 _cmd_process）。
        block = http.Response.make(
            503,
            json.dumps({"error": {"code": "shield_command_blocked",
                                   "reason": "dangerous_command_in_response"}},
                       ensure_ascii=False).encode("utf-8"),
            {"content-type": "application/json"},
        )
    ok = not cmd_blocked and not err
    debug_text = text if DEBUG else None
    # 审计：apply_block=False —— 只构造熔断响应，回写由事件循环负责
    audit_block = _audit_response(flow, sid, host, method, emit_path, source,
                                  streamed_text=text, apply_block=False)
    if audit_block is not None:
        block = audit_block
    # 响应侧扫描：检测模型回复中不在本会话映射里的 PII（幻觉/训练数据泄漏）
    _scan_response(flow, sid, host, method, emit_path, source, streamed_text=text)
    summary = None
    if ok and block is None:
        summary = _emit_restore_summary(
            flow, sid, host, method, emit_path, source,
            ok=True, streamed_text=text, prepare_only=True)
    if new_content is not None:
        from mitmproxy.net import encoding
        new_content = encoding.encode(new_content, flow.response.headers.get("content-encoding") or "identity")
    _aux_stat_add("completed")
    return _ResponseResult(new_content, ok, err, block, debug_text, summary)


async def response(flow: http.HTTPFlow):
    """整包响应处理（A-3：重活下池，回写留在事件循环）。

    mitmproxy 12 的 `addonmanager.invoke_addon` 对协程钩子会 `await`
    （实测 `inspect.isawaitable(res) -> await res`），所以这里可以安全地
    `await run_in_executor`。**注意**：`invoke_addon_sync` 遇到协程钩子会直接
    抛 AddonManagerError，而它只用于 Load/Running/Configure 这类生命周期事件，
    不涉及 response。
    """
    if flow.metadata.get("shield_local_response"):
        return
    # 101 是 WS 升级，不是“无 body 的错误响应”：这里若按空 body 丢弃会话，
    # websocket_start 之后的所有帧都会失去映射。WS 生命周期由
    # websocket_start / websocket_message / websocket_end 负责。
    if (flow.metadata.get("shield_ws")
            and getattr(getattr(flow, "response", None), "status_code", None) == 101):
        return
    if flow.metadata.get("shield_ws"):
        # 上游拒绝升级（401/403/404…）：没有 websocket_start，也就不会有
        # websocket_end 来收尾；这里必须主动摘掉连接与会话，否则会一直占着
        # `MASKIT_WS_MAX_CONNECTIONS` 名额直到 12 小时硬上限。拒绝响应本身
        # 没有可还原的 WS 帧，直接原样放行，不再按普通 LLM 响应处理。
        _ws_cleanup(flow, "handshake_rejected", drop_session=True)
        flow.metadata["shield_ws"] = False
        flow.metadata["shield_ws_rejected"] = True
        return
    if _cancel_signal(flow).is_set():
        _aux_abandon(flow)
        _record_client_cancel(flow, "local_response")
        return
    _transport_complete(flow)
    sid = flow.metadata.get("session_id")
    if not sid:
        # GET 轮询没有请求体，但创建响应登记过资源 ID；命中后沿用同一个会话，
        # 这样 /v1/responses/{id} 这类轮询结果里的占位符也能还原。
        method0 = getattr(flow.request, "method", "") or ""
        if method0 == "GET":
            sid = _poll_sid_for_flow(flow)
            if sid:
                flow.metadata["session_id"] = sid
                flow.metadata["shield_poll_response"] = True
    if not sid:
        return
    # 流式响应已在 stream 回调里逐块还原并收尾，这里不再重复处理
    if flow.metadata.get("shield_streamed"):
        return
    # 真实上游 host 走 `_upstream_host_of`：takeover 下 `request.host` 是环回 sidecar，
    # 照它读会让「排除某域名不流式」这类按域名的判据整个失效（见该函数注释）。
    host = _upstream_host_of(flow)
    path = flow.request.path
    emit_path = flow.metadata.get("shield_orig_path") or path
    method = getattr(flow.request, "method", "") or ""
    # 请求与响应共用拦截判据：避免 explicit+订阅并存模式下把订阅会话提前丢弃
    if not _is_flow_intercepted(flow, host, path):
        _aux_abandon(flow)
        _drop(sid)
        return
    if not flow.response or not _message_bytes(flow.response):
        _aux_abandon(flow)
        _drop(sid)
        return

    ct = (flow.response.headers.get("content-type", "") or "").lower().strip()
    _touch(sid)
    _sweep()
    admission = _aux_token(flow)
    s_cur = admission.session_ref if admission is not None and not admission.released else _session_get(sid)
    source = (s_cur or {}).get("source", {})
    # 响应到达时间：整包路径在此刻记（首字节=响应完成）；流式在 _stream 首 chunk 记
    if s_cur is not None and s_cur.get("resp_ts") is None:
        s_cur["resp_ts"] = time.time()
    # A-3：解析/还原/序列化 + RESTORE 摘要 + 审计 + 响应扫描全部下池。
    # 事件循环在这里只是 `await`，不再被 O(body) 的 CPU 活占住。
    _aux_t0 = time.perf_counter()
    future = None
    try:
        raw_size = len(_message_bytes(flow.response))
        # Queue only immutable wire inputs. Output-limited decoding and the
        # atomic actual-retained-byte upgrade happen inside the worker.
        token = _aux_reserve(flow, raw_size)
        if token is None:
            raise RuntimeError("aux response byte budget exceeded")
        snapshot = _aux_snapshot(flow)
        future = _aux_submit(token, sid, s_cur, _response_offload,
                             snapshot, sid, host, method, emit_path.split("?")[0],
                             dict(source), ct)
        wrapped = asyncio.wrap_future(future)
        wrapped.add_done_callback(lambda f: None if f.cancelled() else f.exception())
        result = await _await_with_deadline(wrapped, _AUX_WAIT_HARD_S, _cancel_signal(flow))
        if token.abandoned:
            # error() may terminate a flow while its response hook is awaiting.
            # The worker still audits, but only the existing terminal outcome wins.
            _aux_stat_add("late_completed")
            return
        new_content, ok, err, block, debug_text, summary = result
    except _ClientFlowCancelled:
        _aux_abandon(flow)
        _aux_stat_add("cancelled")
        _record_client_cancel(flow, "local_response")
        return
    except asyncio.CancelledError:
        _aux_abandon(flow)
        _aux_stat_add("cancelled")
        raise
    except Exception as exc:
        _aux_abandon(flow)
        reason = ("response_offload_timeout" if isinstance(exc, asyncio.TimeoutError)
                  else "response_offload_failed")
        _aux_stat_add("timeout" if isinstance(exc, asyncio.TimeoutError) else "failed")
        _emit("ERR", host=host, method=method, path=emit_path.split("?")[0], sid=sid,
              reason=reason, failure_phase="local_response", upstream_may_have_executed=True,
              msg="Local response processing failed; upstream may have executed.", **source)
        flow.response = http.Response.make(
            503, json.dumps({"error": {"code": "shield_offload_timeout" if
                isinstance(exc, asyncio.TimeoutError) else "shield_offload_failed",
                "upstream_may_have_executed": True}}).encode(),
            {"Content-Type": "application/json", "x-should-retry": "false"})
        if (future is None and s_cur is not None
                and not flow.metadata.get("shield_poll_response")
                and not s_cur.get("poll_live")):
            _drop(sid, expect=s_cur)
        return
    # 等待留痕（阈值与硬上限的分工见 _AUX_WAIT_TRACE_S 的注释）
    _aux_wait_ms = (time.perf_counter() - _aux_t0) * 1000.0
    if _aux_wait_ms >= _AUX_WAIT_TRACE_MS[0]:
        _AUX_WAIT_TRACE_MS[0] = _aux_wait_ms
    _aux_wait_kw = {}
    if _aux_wait_ms >= _AUX_WAIT_TRACE_S * 1000.0:
        _aux_wait_kw["aux_wait_ms"] = round(_aux_wait_ms, 1)
    if _aux_wait_kw:
        # 慢在哪要给得出证据：这条事件让"响应很慢"从主观感受变成可导出的时间戳
        _emit("ERR", host=host, method=method, path=emit_path.split("?")[0], sid=sid,
              msg="响应侧等待脱敏线程池 %.0fms（池宽 %d，见 aux_pool_stats）" % (
                  _aux_wait_ms, _AUX_POOL._max_workers),
              reason="response_offload_wait", **_aux_wait_kw, **source)
    if err:
        s_err = _session_get(sid, {}) if sid else {}
        _emit("ERR", host=host, method=method, path=emit_path.split("?")[0], sid=sid,
              msg=err,
              upstream=s_err.get("upstream_name") or flow.metadata.get("shield_upstream") or "",
              model=s_err.get("model") or flow.metadata.get("shield_model") or "",
              **source)
    # ---- 回写（只在事件循环线程碰 flow）----
    if new_content is not None:
        if isinstance(flow.response, http.Response):
            flow.response.raw_content = new_content
            if "transfer-encoding" not in flow.response.headers:
                flow.response.headers["content-length"] = str(len(new_content))
        else:
            flow.response.content = new_content
    if ok and block is None and summary is not None:
        _emit("RESTORE", **summary)
    if DEBUG and debug_text is not None:
        _debug(f"RESPONSE {host}{path.split('?')[0]} -- 还原后(返回客户端)", sid, debug_text)
    if block is not None:
        flow.response = block
    # 只丢“自己那条”会话：上面那次 await 期间，同一 sid 可能已经建了新会话
    # （同一会话的连续两轮请求），无条件 pop 会把新会话连同 rev 表一起抹掉 ——
    # 表现为“占位符还原不回来”。流式侧已按 expect 加固，整包路径原先漏了。
    if (s_cur is not None and not flow.metadata.get("shield_poll_response")
            and not s_cur.get("poll_live")):
        _drop(sid, expect=s_cur)



def _scan_response(flow, sid, host, method, path, source, streamed_text=None):
    """响应侧扫描：还原后的 body 里出现本会话未脱敏过的 PII = 模型自己生成的（幻觉/训练数据泄漏）。

    只读不改 body，异常静默，仅在 RESPONSE_SCAN 开启时执行。
    """
    if not RESPONSE_SCAN:
        return
    try:
        resp = flow.response
        if resp is None:
            return
        s = _session_get(sid) or {}
        fwd = s.get("fwd", {})
        restored_origs = s.get("restored_origs") or set()
        now = time.time()
        recent_ttl = _recent_ttl()

        def _is_known_orig(val):
            if val in fwd or val in restored_origs:
                return True
            rec = _tables().fwd.get(val)
            if rec and (now - rec[2] <= recent_ttl):
                return True
            return False
        # 流式接管时 flow.response.content 不可用，用回调累积文本
        if streamed_text is not None:
            body = streamed_text
        elif resp.content:
            body = resp.content.decode("utf-8", errors="replace")
        else:
            return
        # 响应 JSON 可能带 \uXXXX 转义（部分 SDK 默认 ensure_ascii）：直接扫原文时，
        # 转义序列的十六进制尾巴（如 \u8bdd 末位 d）会粘住数字边界导致漏检。
        # 先解析重排为非转义文本再扫（解析失败保持原文，SSE 场景走这里）。
        # ⚠️ 解析本身是 O(body)：A-1 给审计加了 `AUDIT_PARSE_MAX`，这里曾漏掉同形态的一处
        # —— 一个 30MB 的响应会在事件循环上白付一次全量 `json.loads`，而下面只扫前
        # `_SCAN_BODY_MAX`。超过解析预算就**跳过解析**（与审计 parse_skipped 同口径），
        # 直接扫原文：宁可少一层"转义归一"，也不在循环上做整份解析。
        # ⚠️ 单位说明：这里是**字符数**与字节预算比较。对中文（UTF-8 3 字节/字）
        # 等于放行约 3 倍字节量 —— 属刻意的近似（对 body 再 encode 一次反而更贵），
        # 但确实意味着 CJK 大响应的解析开销比英文高 3 倍，故记在这里而非留给读者猜。
        if len(body) <= AUDIT_PARSE_MAX:
            try:
                parsed = json.loads(body)
                if isinstance(parsed, (dict, list)):
                    body = json.dumps(parsed, ensure_ascii=False)
            except Exception:
                pass
        # 超长 body 全量正则扫描会霸占事件循环（几 MB 文本 × N 条规则）：只扫前段。
        # 响应侧扫描是防御性功能，前段命中已覆盖大部分幻觉/泄漏场景，代价是可控的。
        if len(body) > _SCAN_BODY_MAX:
            body = body[:_SCAN_BODY_MAX]
        found = {}
        # 与 mask() 同款避让：被豁免的连接串区间不许 EMAIL 规则二次命中，
        # 否则模型复述的模板会被误报成「发现邮箱」（此处只影响告警，不改文本）。
        exempt_conn = []
        _pf_bmap = _native_prefilter_label_map_safe(body)
        for rx, label, gidx in RULES:
            if not _rule_enabled(label):
                continue
            _pf_bok = _pf_bmap.get(label) if _pf_bmap is not None else None
            if _pf_bok is False:
                continue
            if _pf_bok is None and not _rule_may_hit(body, label):
                continue  # 特征预检：不含必含特征，跳过整条规则扫描（与脱敏路径同款）
            for m in rx.finditer(body):
                orig = m.group(gidx)
                if label == "ORG_NAME" and not _org_name_rule_ok(orig):
                    continue
                if label == "CARD" and not _card_ok(orig):
                    continue
                if label == "IDCARD" and not _idcard_ok(orig):
                    continue
                if label == "PHONE" and not _phone_ok(orig):
                    continue
                if label == "LANDLINE" and not _landline_ok(orig):
                    continue
                if label == "EMAIL" and not _email_ok(orig):
                    continue
                if label == "IBAN" and not _iban_ok(orig):
                    continue
                if label == "JWT" and not _jwt_ok(orig):
                    continue
                if label == "IP_PUBLIC" and not _ip_public_ok(orig):
                    continue
                if label == "IPV6_PRIVATE" and not _ipv6_private_ok(orig):
                    continue
                if label == "USCC" and not _uscc_ok(orig):
                    continue
                # SECRET 的值语义校验：**复检路径必须与脱敏路径同口径**（2026-11-02 修）。
                #
                # 背景：脱敏路径（`_mask_text`）对 SECRET 有 `_secret_value_ok`
                # 收窄（挡掉 `password=1234`、`token=your-token-here` 这类示例/低熵值），
                # 而响应侧复检当初漏了这一条。后果是真机实测的 347 条误报：
                # 代码助手回复里讲解 `.env` 配置时写 `password=xxx` 示例，
                # 复检把它当“上游泄漏了凭据”报 MEDIUM 告警——而它根本不是凭据。
                #
                # `key_name` 的取法必须与脱敏路径**逐字一致**：两边都走
                # `_secret_key_context(text, m.start(), m.start(gidx))`（关键词前紧邻的
                # 前缀 + 命中段到值捕获组起点）。`gidx` 是规则表里登记的值组号，
                # SECRET 规则的值组是 1。
                # 曾经写错过一次：把 `m.start(gidx)` 当成「组号」而写成
                # `m.start() + gidx`，结果 key_name 只拿到 1 个字符，
                # `_secret_value_ok` 因 key 名不完整把所有真凭据判成“不是凭据”（实测）。
                # 2026-12-21：只取 `body[m.start():m.start(gidx)]` 仍会丢关键词前的前缀
                # （`input_tokens` 只看到 `tokens": `），响应 SSE 里每个 6 位的
                # input_tokens 计数都会报 SCAN_WARN；改走 `_secret_key_context` 补齐。
                if label == "SECRET" and not _secret_value_ok(
                        orig, _secret_key_context(body, m.start(), m.start(gidx))):
                    continue
                if label == "CONNSTR" and not _connstr_ok(orig, m, body):
                    if len(exempt_conn) < _CONNSTR_EXEMPT_MAX:
                        exempt_conn.append((m.start(), m.end()))
                    continue
                if label == "EMAIL" and _overlaps_exempt_conn(m.start(), m.end(), exempt_conn):
                    continue
                if _is_known_orig(orig):
                    continue  # 本会话/跨轮次脱敏或本次还原回来的值，跳过
                found.setdefault(label, {})[orig] = None
        # 用户配置的前缀规则（sk-/ah- 等）不在 RULES 里，响应侧同样要扫
        if _rule_enabled("API_KEY"):
            prefix_rx = _prefix_secret_regex()
            if prefix_rx:
                for m in prefix_rx.finditer(body):
                    orig = m.group()
                    if _is_known_orig(orig):
                        continue
                    found.setdefault("API_KEY", {})[orig] = None
        if found:
            items = []
            # found[label] 用 dict 当有序集合去重：曾用 list 直接 append 每次命中，
            # 同一个手机号在长回复里出现上万次就攒上万个重复项，SCAN_WARN 的
            # count 与明细全是同一个值刷屏（「发现 10 项」实为 1 个值重复 10 次），
            # 且白白占内存。去重后 count 才是「发现几个不同的 PII」。
            for label, vals in found.items():
                for v in list(vals)[:10]:
                    # 凭据类响应 PII 同样不明文落库（与 MASK 口径一致）
                    if is_credential(label):
                        items.append({"label": label, "cred": True,
                                      "digest": _cred_digest(v),
                                      "preview": _preview(v, label),
                                      "length": len(v)})
                    else:
                        items.append({"label": label, "original": v, "preview": _preview(v, label)})
            s_scan = _session_get(sid, {}) if sid else {}
            up_name = s_scan.get("upstream_name") or (flow.metadata.get("shield_upstream") if hasattr(flow, "metadata") else "") or ""
            model_name = s_scan.get("model") or (flow.metadata.get("shield_model") if hasattr(flow, "metadata") else "") or ""
            # 降频（仅告警噪声治理，**不改判定**）：同一 (host, 值指纹) 在窗口内只记一条。
            #
            # 为什么必须做（2026-12-09 真机）：切到 astrlink 后端后，SCAN_WARN 里
            # 的 SECRET 从当天 3 条涨到 216 条，而 511 次命中里全是同一个 6 位值形态
            # —— 模型在讨论脱敏代码，回复里反复写 `token=xxx` / `password=xxx` 示例。
            # 这些确实是「响应里出现了未脱敏过的凭据形态」（判定没错），但同一个值
            # 每轮都报一次，告警页被刷满后用户不再看任何告警。
            #
            # 与 `egress_verify` 降频同一套做法：只抑制**重复行**，被抑制的条数
            # 累加到下一条的 `suppressed` 字段，所以「一共发生了几次」仍可查。
            _scan_new, _scan_suppressed = _scan_warn_dedup(host, items)
            if _scan_new:
                _emit("SCAN_WARN", host=host, method=method, path=path, sid=sid,
                      count=len(items), items=items[:10],
                      **(({"suppressed": _scan_suppressed}) if _scan_suppressed else {}),
                      upstream=up_name, model=model_name, **source)
    except Exception as e:
        s_scan = _session_get(sid, {}) if sid else {}
        _emit("ERR", host=host, method=method, path=path, sid=sid, msg="scan:" + str(e)[:120],
              upstream=s_scan.get("upstream_name", ""), model=s_scan.get("model", ""), **source)


def _setter(obj, key):
    def _set(value):
        obj[key] = value
    return _set


def _sse_choice_index(choice, position):
    index = choice.get("index")
    return index if type(index) is int and index >= 0 else position


def _sse_response_channel(data, kind):
    """Responses API 的通道键：同一 output item 的多个 content part 必须分开。

    规范允许一个 message item 的 `content` 是数组（多个 output_text part），
    delta / .done 事件都带 `content_index`。只按 output_index 建通道会让同一 item
    下所有 part 共用一个跨 chunk 缓冲，实测两个后果：
      - part 0 的 `.done` 会 flush/pop 掉整个 item 的通道，part 1 的半截占位符
        被当成 part 0 的尾巴吐出、或被直接丢掉；
      - 两个 part 的增量交错时，半截占位符会串到另一个 part 的文本里。

    `content_index` 缺失或为 0 时**省略该段**，键形与改动前完全一致
    （`r0.text`）—— 官方目前每个 message 只发一个 part，存量单 part 流的行为
    零变化。这个改动只影响真的下发多 part 的自建/中转实现。

    刻意**不引入 item_id**：它在部分中转实现里会缺失，一旦 delta 与 .done 的
    item_id 不齐，就会让「.done 清理该通道」失配（缓冲残留被重复吐出），比只用
    output_index 更糟；而 output_index 已足以区分不同 item。
    """
    ci = data.get("content_index")
    if type(ci) is int and ci > 0:
        return "r%s.%d.%s" % (data.get("output_index", 0), ci, kind)
    return "r%s.%s" % (data.get("output_index", 0), kind)


def _choices_of(data):
    """取 SSE/JSON 负载里的 `choices` 列表；值不是 list 时返回空列表。

    为什么必须收窄（2026-10-25 真机事故）：原写法 `data.get("choices", []) or []`
    只挡了「假值」，而 `choices: true` / `choices: 1` / `choices: {...}` 都是**真值**，
    直接 `enumerate()` 会抛 `TypeError: 'bool' object is not iterable`。
    异常冒泡到 `_stream_owned` 的 except，整条流式还原降级为原样透传 —— 真机事件
    库里就是 11 条 `sse_stream:unhashable type: 'list'` 那一批的兄弟形态。

    上游发这种畸形负载本身不合协议，我们的责任是「不被它带崩」，不是纠正它。
    """
    v = data.get("choices")
    if isinstance(v, list):
        return v
    # 阿里云 DashScope 原生流：{"output":{"choices":[...]}}
    output = data.get("output")
    if isinstance(output, dict):
        v = output.get("choices")
        if isinstance(v, list):
            return v
    # 少数中转把 choices 包在 payload 里；Spark 的 payload.choices 是 dict，
    # 这里只认 list，Spark 在 _sse_text_slots 里单独按 text[] 处理。
    payload = data.get("payload")
    if isinstance(payload, dict):
        v = payload.get("choices")
        if isinstance(v, list):
            return v
    return []


def _sse_text_slots(data):
    """列出 SSE 事件里的增量文本槽位：[(channel, text, setter, escape)]。

    只有"增量"字段才需要跨 chunk 缓冲半截占位符，且每个字段必须用独立通道 ——
    正文 delta 与 tool 参数 delta 共用缓冲会把上一个字段的尾巴吐进下一个字段，
    表现为字段被清空、内容错位。
    """
    slots = []
    if not isinstance(data, dict):
        return slots
    # OpenAI Chat Completions / Completions 流
    for position, c in enumerate(_choices_of(data)):
        if not isinstance(c, dict):
            continue
        # Sparse chunks may each contain only one of several completion choices.
        idx = _sse_choice_index(c, position)
        d = c.get("delta")
        if isinstance(d, dict):
            if isinstance(d.get("content"), str):
                slots.append((f"c{idx}.content", d["content"], _setter(d, "content"), False))
            if isinstance(d.get("reasoning_content"), str):
                slots.append((f"c{idx}.reason", d["reasoning_content"], _setter(d, "reasoning_content"), False))
            # 部分上游同时下发 reasoning_content 与 reasoning 两份同内容
            # 增量，各自独立切分——必须单独槽位独立缓冲，否则半截占位符原样透传
            # （探针实测：{{TESTNAME 残片直接出现在 SSE 里），且与 reason 通道共用
            # 会把两份文本互相串字。
            if isinstance(d.get("reasoning"), str):
                slots.append((f"c{idx}.reason2", d["reasoning"], _setter(d, "reasoning"), False))
            for tidx, tc in enumerate(d.get("tool_calls", []) or []):
                fn = tc.get("function") if isinstance(tc, dict) else None
                # 槽位键必须用 tool_calls[].index（协议里标明这段增量属于第几个工具），
                # 不能用数组下标：并行工具调用时每个 chunk 通常只带一个元素，
                # index=0 和 index=1 的增量都会拿到下标 0，两个工具的跨包缓冲直接串在
                # 一起——表现为参数互相污染、JSON 解析失败（SHIELD-TOOLIDX-001）。
                # index 缺失时才回落数组下标（少数上游不下发该字段）。
                slot_no = tc.get("index") if isinstance(tc, dict) and isinstance(tc.get("index"), int) else tidx
                # arguments 是 JSON 文本，还原值要按 JSON 转义，否则客户端解析工具参数直接报错
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    slots.append((f"c{idx}.tool{slot_no}", fn["arguments"], _setter(fn, "arguments"), True))
            # 旧式 function_call（OpenAI 2023 协议，部分中转与本地推理框架仍在用）：
            # 参数同样按增量下发，没有槽位就完全不还原，客户端拿占位符去执行工具。
            fc = d.get("function_call")
            if isinstance(fc, dict) and isinstance(fc.get("arguments"), str):
                slots.append((f"c{idx}.fcall", fc["arguments"], _setter(fc, "arguments"), True))
        if isinstance(c.get("text"), str):
            slots.append((f"c{idx}.text", c["text"], _setter(c, "text"), False))
    etype = data.get("type") if isinstance(data.get("type"), str) else ""
    # Anthropic Messages 流
    if etype == "content_block_delta":
        d = data.get("delta")
        if isinstance(d, dict):
            blk = data.get("index", 0)
            if isinstance(d.get("text"), str):
                slots.append((f"a{blk}.text", d["text"], _setter(d, "text"), False))
            # Anthropic 思考增量**不建还原槽位**（2026-10-02 定案，D6-B）。
            # 思考块带 `signature`、上游校验「签名 = 被签正文」；还原会把正文改成明文，
            # 而签名覆盖的是占位符形态 → 下一轮历史回放必 400，而正文不可编辑，
            # 用户无法自救。不能改成「按块判断是否签名块」：签名在流末的
            # `signature_delta` 才到，delta 时点根本不知道——流式下只有"不还原"是安全的。
            # 未列入槽位的字段由 `_restore_sse_data` 原样透传（它只改槽位），故去掉槽位
            # 就是逐字节透传；但该事件会改走 `_restore_tree` 兜底，所以另一边必须同步
            # 挡 `thinking_delta`（见 `_RESTORE_SKIP_BLOCK_TYPES`）。
            # OpenAI `reasoning_content`/`reasoning`、Responses `reasoning_text`、
            # Gemini 无签名的思考文本都不受这条影响，继续还原（上下的其它槽位）。
            # tool_use 参数按 partial_json 增量下发，不还原客户端就拿占位符去执行工具
            if isinstance(d.get("partial_json"), str):
                slots.append((f"a{blk}.pj", d["partial_json"], _setter(d, "partial_json"), True))
    # OpenAI Responses API 流
    if etype == "response.output_text.delta" and isinstance(data.get("delta"), str):
        slots.append((_sse_response_channel(data, "text"), data["delta"], _setter(data, "delta"), False))
    elif etype == "response.reasoning_text.delta" and isinstance(data.get("delta"), str):
        # 思考文本独立通道（同 reasoning_content：跨 chunk 半截占位符必须缓冲还原，
        # 曾漏槽位导致 {{ 残片透传；与正文通道分开避免串字）
        slots.append((_sse_response_channel(data, "reason"), data["delta"], _setter(data, "delta"), False))
    elif etype == "response.function_call_arguments.delta" and isinstance(data.get("delta"), str):
        slots.append((_sse_response_channel(data, "args"), data["delta"], _setter(data, "delta"), True))
    elif etype == "response.custom_tool_call_input.delta" and isinstance(data.get("delta"), str):
        # Codex CLI apply_patch 自由文本工具输入流：跨 chunk 占位符必须缓冲还原。
        slots.append((_sse_response_channel(data, "custom_input"), data["delta"], _setter(data, "delta"), False))
    elif etype == "response.mcp_call_arguments.delta" and isinstance(data.get("delta"), str):
        # MCP 工具 JSON 参数增量：载荷键名为 delta，含引号/换行还原必须转义（escape=True）。
        slots.append((_sse_response_channel(data, "mcp_args"), data["delta"], _setter(data, "delta"), True))
    elif etype == "response.code_interpreter_call_code.delta" and isinstance(data.get("delta"), str):
        slots.append((_sse_response_channel(data, "ci_code"), data["delta"], _setter(data, "delta"), False))
    # Responses 的推理摘要 / 拒答也是**增量文本**，与正文一样可能跨 chunk 切开
    # 占位符。此前没有槽位，半截 {{... 会原样透传；.done 快照还会把全量文本
    # 走整树兜底，变成“前面漏、最后一次性出现”的错位。
    elif etype == "response.reasoning_summary_text.delta" and isinstance(data.get("delta"), str):
        slots.append((_sse_response_channel(data, "summary"), data["delta"], _setter(data, "delta"), False))
    elif etype == "response.refusal.delta" and isinstance(data.get("delta"), str):
        slots.append((_sse_response_channel(data, "refusal"), data["delta"], _setter(data, "delta"), False))
    # 阿里云 DashScope 原生流：顶层 output.choices[].delta，_choices_of 已经把它
    # 归一成 choices 列表；这里不需要额外分支（slot 名 c{idx}.content 与 OpenAI 同形）。
    # 讯飞星火：payload.choices.text[].content（choices 是 dict，不是 list）
    spark = data.get("payload")
    if isinstance(spark, dict):
        choices = spark.get("choices")
        texts = choices.get("text") if isinstance(choices, dict) else None
        if isinstance(texts, list):
            for i, item in enumerate(texts):
                if isinstance(item, dict) and isinstance(item.get("content"), str):
                    slots.append((f"spark.{i}.text", item["content"],
                                  _setter(item, "content"), False))
    # 百度 ERNIE 原生流：顶层 result + is_end。只用 result 会误伤普通 JSON
    # 响应里的业务字段，所以必须同时看到 is_end / is_truncated 才建槽位。
    if isinstance(data.get("result"), str) and ("is_end" in data or "is_truncated" in data):
        slots.append(("ernie.result", data["result"], _setter(data, "result"), False))
    # Cohere v2：content-delta.delta.message.content.text
    if etype == "content-delta":
        delta = data.get("delta")
        msg = delta.get("message") if isinstance(delta, dict) else None
        content = msg.get("content") if isinstance(msg, dict) else None
        if isinstance(content, dict) and isinstance(content.get("text"), str):
            slots.append(("cohere.text", content["text"], _setter(content, "text"), False))
    # OpenAI Assistants：thread.message.delta.data.delta.content[].text.value
    # 真实 SSE 的 `event:` 行不在 JSON body 里；data 对象只带 object 字段，
    # 所以 object / event / type 三种形态都要认，否则半截占位符不会进缓冲。
    assistant_delta = (
        (isinstance(data.get("object"), str) and data["object"].startswith("thread.message.delta"))
        or (isinstance(data.get("type"), str) and data["type"].startswith("thread.message.delta"))
        or (isinstance(data.get("event"), str) and data["event"].startswith("thread.message.delta"))
    )
    if assistant_delta:
        outer = data.get("data") if isinstance(data.get("data"), dict) else data
        delta = outer.get("delta") if isinstance(outer, dict) else None
        content = delta.get("content") if isinstance(delta, dict) else None
        if isinstance(content, list):
            for i, part in enumerate(content):
                text = part.get("text") if isinstance(part, dict) else None
                if isinstance(text, dict) and isinstance(text.get("value"), str):
                    slots.append((f"asst.{i}.text", text["value"],
                                  _setter(text, "value"), False))
    # Ollama NDJSON 增量。用 "done" 做判别（Ollama 每条记录都带它），避免把
    # OpenAI 非流式响应里的 choices[].message 误当增量槽位。
    if "done" in data:
        msg = data.get("message")
        if isinstance(msg, dict) and isinstance(msg.get("content"), str):
            slots.append(("o.message.content", msg["content"], _setter(msg, "content"), False))
        # /api/generate 的正文直接放在顶层 response 字段
        if isinstance(data.get("response"), str):
            slots.append(("o.response", data["response"], _setter(data, "response"), False))
    # Gemini / CCPA 流式 candidates（兼容顶层或 response 信封内）
    # 通道名采用 `g{c_idx}.{kind}`（不含 part 下标）：
    # 1) 多 part 切换时下标变化不会丢缓冲；2) `.reason` 切换为正文或工具调用时可精准用前缀 flush。
    for idx, c in enumerate(_candidates_of(data)):
        if not isinstance(c, dict):
            continue
        content = c.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            continue
        c_idx = c.get("index") if isinstance(c.get("index"), int) else idx
        ordinals = {"reason": 0, "text": 0}
        for part in parts:
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("text"), str):
                kind = "reason" if part.get("thought") is True else "text"
                ordinal = part.get("index") if isinstance(part.get("index"), int) else ordinals[kind]
                ordinals[kind] += 1
                slots.append((f"g{c_idx}.{kind}.{ordinal}", part["text"], _setter(part, "text"), False))
    return slots


def _sse_terminal_prefixes(data):
    """Channels ending in this event: None means all, () means none."""
    if not isinstance(data, dict):
        return ()
    if data.get("type") in ("message_stop", "message_delta", "response.completed",
                            "response.incomplete", "response.failed"):
        return None
    if data.get("type") == "content_block_stop":
        return (f"a{data.get('index', 0)}.",)
    # 收尾通道必须与 _sse_text_slots 的通道键同源（含 content_index），否则
    # part 0 的 .done 会把 part 1 的缓冲一起冲掉。
    if data.get("type") == "response.output_text.done":
        return (_sse_response_channel(data, "text"),)
    if data.get("type") == "response.reasoning_text.done":
        return (_sse_response_channel(data, "reason"),)
    if data.get("type") == "response.reasoning_summary_text.done":
        return (_sse_response_channel(data, "summary"),)
    if data.get("type") == "response.refusal.done":
        return (_sse_response_channel(data, "refusal"),)
    if data.get("type") == "response.function_call_arguments.done":
        return (_sse_response_channel(data, "args"),)
    if data.get("type") == "response.custom_tool_call_input.done":
        return (_sse_response_channel(data, "custom_input"),)
    if data.get("type") == "response.mcp_call_arguments.done":
        return (_sse_response_channel(data, "mcp_args"),)
    if data.get("type") == "response.code_interpreter_call_code.done":
        return (_sse_response_channel(data, "ci_code"),)
    # 国内原生流没有统一的 type 字段，用各自的结构判终点。
    spark = data.get("payload")
    if isinstance(spark, dict):
        choices = spark.get("choices")
        if isinstance(choices, dict) and (choices.get("status") in (2, "2")
                                          or choices.get("finish_reason")
                                          or choices.get("finishReason")):
            return ("spark.",)
    if "is_end" in data and data.get("is_end") in (True, 1, "true", "True"):
        return ("ernie.",)
    if (data.get("event") == "thread.message.completed"
            or data.get("object") == "thread.message.completed"
            or data.get("type") == "thread.message.completed"):
        return ("asst.",)
    prefixes = [
        f"c{_sse_choice_index(c, position)}."
        for position, c in enumerate(_choices_of(data))
        if isinstance(c, dict) and c.get("finish_reason")
    ]
    for idx, c in enumerate(_candidates_of(data)):
        if isinstance(c, dict) and c.get("finishReason"):
            c_idx = c.get("index") if isinstance(c.get("index"), int) else idx
            prefixes.append(f"g{c_idx}.")
    return tuple(prefixes)


def _sse_gemini_reason_flush_prefixes(data, sid):
    """思考切回正文/工具调用时，在当帧吐出之前先 flush 滞留的 `.reason` 缓冲。"""
    if not isinstance(data, dict):
        return ()
    cands = _candidates_of(data)
    if not cands:
        return ()
    s = _session_get(sid) or {}
    pend = s.get("pending") or {}
    cmdp = s.get("cmd_pend") or {}
    if not pend and not cmdp:
        return ()
    out = []
    for idx, c in enumerate(cands):
        if not isinstance(c, dict):
            continue
        content = c.get("content")
        parts = content.get("parts") if isinstance(content, dict) else None
        if not isinstance(parts, list):
            continue
        has_thought = any(
            isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("thought") is True
            for p in parts
        )
        has_non_thought = any(
            isinstance(p, dict) and (
                (isinstance(p.get("text"), str) and p.get("thought") is not True)
                or isinstance(p.get("functionCall"), dict)
            )
            for p in parts
        )
        if has_non_thought and not has_thought:
            c_idx = c.get("index") if isinstance(c.get("index"), int) else idx
            prefix = f"g{c_idx}.reason."
            out.extend(ch for ch in set(pend) | set(cmdp)
                       if ch.startswith(prefix) and (pend.get(ch) or cmdp.get(ch)))
    return tuple(out)


def _restore_gemini_args_value(obj, sid, channel, depth=0):
    """仅递归还原 Gemini `functionCall.args` 内部字符串叶子，触发 tool 通道命令审计。"""
    if depth > _RESTORE_MAX_DEPTH:
        _count_unresolved(sid, 1)
        return obj
    if isinstance(obj, str):
        restored = restore_final(obj, sid, escape=False)
        return _cmd_process(restored, channel, sid, escape=False, final=True)
    if isinstance(obj, list):
        return [_restore_gemini_args_value(v, sid, channel, depth + 1) for v in obj]
    if isinstance(obj, dict):
        return {k: _restore_gemini_args_value(v, sid, channel, depth + 1) for k, v in obj.items()}
    return obj


def _restore_gemini_function_calls(data, sid):
    """Restore candidate snapshots around incremental text, preserving opaque slots."""
    if not isinstance(data, dict):
        return False
    envelope = data.get("response") if isinstance(data.get("response"), dict) else data
    if not any(k in envelope for k in ("candidates", "usageMetadata", "modelVersion", "responseId")):
        return False
    prefix = ("response",) if envelope is not data else ()
    for idx, candidate in enumerate(_candidates_of(data)):
        if not isinstance(candidate, dict):
            continue
        cpath = prefix + ("candidates", idx)
        c_idx = candidate.get("index") if isinstance(candidate.get("index"), int) else idx
        content = candidate.get("content")
        if isinstance(content, dict):
            parts = content.get("parts")
            if isinstance(parts, list):
                for pidx, part in enumerate(parts):
                    if not isinstance(part, dict):
                        continue
                    ppath = cpath + ("content", "parts", pidx)
                    locked = _contracts.restorable_locked_keys(part, "parts", "content", ppath, "model")
                    for key, value in list(part.items()):
                        if key == "text" or key in locked:
                            continue  # text already uses its own incremental channel
                        if key == "functionCall" and isinstance(value, dict):
                            if "args" in value:
                                value["args"] = _restore_gemini_args_value(value["args"], sid, f"g{c_idx}.args")
                        else:
                            part[key] = _restore_tree(value, sid, key, parent="parts", path=ppath + (key,), role="model")
            for key, value in list(content.items()):
                if key not in ("parts", "role"):
                    content[key] = _restore_tree(value, sid, key, path=cpath + ("content", key), role="model")
        for key, value in list(candidate.items()):
            if key not in ("content", "index", "finishReason"):
                candidate[key] = _restore_tree(value, sid, key, path=cpath + (key,), role="model")
    for key, value in list(envelope.items()):
        if key not in ("candidates", "modelVersion", "responseId"):
            envelope[key] = _restore_tree(value, sid, key, path=prefix + (key,), role="model")
    return True


# ── p/o/v 私有信封（豆包 / DeepSeek 网页端）───────────────────────────────
#
# 事实来源（2026-11-12，取自 DeepSeek 前端 bundle `main.*.js`，端点 /api/v0/chat/completion）：
#     {"p": <路径字符串>, "o": "SET" | "BATCH" | "APPEND", "v": <值>}
# 客户端对 `o` 的处理是 `switch(op){case "SET": set(...); case "APPEND": append(...)}`，
# 且 `p` 可省略（省略时沿用上一个路径）。
#
# **为什么必须专门认它**：`_sse_text_slots` 只认 OpenAI / Anthropic / Responses 三种形状，
# 这种信封在它眼里是「无槽位」→ 走整树兜底 → `restore_final()`（final=True，不缓冲）→
# 被上游切成两段的占位符两半各自原样下发，而且 `restored/degraded/unresolved` 三个计数
# **全是 0**：事件库显示「已还原」，屏幕上却留着裸占位符（issue #50 的真机形态）。
_POV_OPS = frozenset({"SET", "BATCH", "APPEND"})
_POV_CHANNEL_PREFIX = "pov:"
# 纯诊断计数，进 `engine-runtime.json` 的 restore 段（`_write_runtime_metrics`）。
# 不进任何聚合、不触发告警：它只回答「这条流有多少帧走了整树兜底」。
_POV_STICKY_MAX = 8          # 同一会话最多记多少条「流」的粘性状态（stream_id 由页面可控，必须封顶）
_POV_BATCH_MAX_DEPTH = 4     # BATCH 嵌套上限：防畸形/恶意多层嵌套把递归打穿
# 客户端的流式事件名（class xJ）：delta / ready / finish / close / title / toast。
# 其中 finish / close 是**终态**：客户端在此收尾，之后追加的帧会被丢掉——
# 所以滞留的半个占位符必须在这两帧**写出之前**补发。
_POV_TERMINAL_EVENTS = frozenset({"finish", "close"})
_RESTORE_POV_STATS = {"pov_frames": 0, "pov_buffered": 0, "unknown_envelope_frames": 0}


def _pov_stat(key, n=1):
    with _STATE_LOCK:
        _RESTORE_POV_STATS[key] = int(_RESTORE_POV_STATS.get(key, 0)) + n


def restore_runtime_stats():
    """还原侧诊断计数快照（`engine-runtime.json` 的 `restore` 段；面板投影只透三个整数）。"""
    with _STATE_LOCK:
        return {k: int(v) for k, v in _RESTORE_POV_STATS.items()}


def _pov_sticky(s, stream_key):
    """取（必要时建）本**流**的粘性桶：`{"op": ..., "path": ...}`。

    为什么按 stream 而不是按会话：客户端解析器实例是**每条请求一个**
    （`deltaParser = new xY`），而扩展会按 tab+host 复用同一个 sid 长达 25 小时
    ——挂在会话上会让相邻两轮对话互相继承路径与操作，半截拼进别的路径。
    桶数有上限：`stream_id` 由页面可控，不封顶就能在 TTL 内把内存撑大。
    """
    buckets = s.get("pov_sticky")
    if not isinstance(buckets, dict):
        buckets = s["pov_sticky"] = {}
    key = stream_key or ""
    bucket = buckets.get(key)
    if not isinstance(bucket, dict):
        if len(buckets) >= _POV_STICKY_MAX:
            buckets.pop(next(iter(buckets)), None)
        bucket = buckets[key] = {}
    return bucket


def _pov_resolve(bucket, raw_op, raw_path):
    """解出 (op, path)：显式值优先，缺省沿用本流上一个值（客户端粘性语义）。

    `bucket` 是普通 dict（可能是本流的粘性桶，也可能是 BATCH 子解析器的临时桶）。
    """
    # @guard G617 op/path 缺省时只能沿用本流上一个值；都没有就交给调用方走兜底。
    has_op = isinstance(raw_op, str) and raw_op in _POV_OPS
    has_path = isinstance(raw_path, str) and bool(raw_path)
    op = raw_op if has_op else bucket.get("op")
    path = raw_path if has_path else bucket.get("path")
    if not isinstance(op, str) or not isinstance(path, str) or not path:
        return None, ""
    if has_op:
        bucket["op"] = raw_op
    if has_path:
        bucket["path"] = raw_path
    return op, path


def _pov_restore_value(item, sid, s, op, path, final):
    """按 op 还原一个操作项的 `v`（BATCH 子项也走这里）。"""
    channel = _POV_CHANNEL_PREFIX + path
    if op == "APPEND" and isinstance(item.get("v"), str):
        # @guard G614 增量：按路径分通道、非 final 缓冲，跨帧切半的占位符才能拼回。
        restored = restore(item["v"], sid, channel=channel, final=final)
        item["v"] = _cmd_process(restored, "v", sid, final=final)
        if (s.get("pending") or {}).get(channel):
            # @guard G615 收尾模板**规范化**成完整信封：不得克隆可能缺 p/o 的原始帧
            # （缺就把补发帧解析不出来，或被写到客户端当前所在的别的路径上）。
            s.setdefault("flush_tmpl", {})[channel] = json.dumps(
                {"p": path, "o": "APPEND", "v": ""}, ensure_ascii=False)
            _pov_stat("pov_buffered")
        return True
    # 快照（SET，或 final 语义下非字符串的 v）：先丢弃该路径滞留的半截（新值整体覆盖，
    # 留着只会把残片拼进新值），再整段还原。key 传 "v" 与旧整树兜底同口径
    # （命令拦截只对 tool/reason 通道生效，这里不受影响）。
    pend = s.get("pending")
    if isinstance(pend, dict):
        pend.pop(channel, None)
    tmpl = s.get("flush_tmpl")
    if isinstance(tmpl, dict):
        tmpl.pop(channel, None)
    item["v"] = _restore_tree(item.get("v"), sid, "v")
    return True


def _pov_expand_batch(ops, sid, s, base_path, final, depth):
    """展开 BATCH 子操作：每个 BATCH 用**全新**子解析器（粘性从空开始），
    子 path 拼成 `父path + "/" + 子path`（与客户端 `(s ? s + "/" : "") + e.path` 一致）。
    """
    if depth > _POV_BATCH_MAX_DEPTH:
        return False
    # @guard G615 BATCH 的子解析器粘性从空开始：相邻子项的 p/o 可互相沿用，但不得继承父层。
    sticky = {}
    handled = False
    for sub in ops:
        if not isinstance(sub, dict):
            continue
        sub_op, sub_path = _pov_resolve(sticky, sub.get("o"), sub.get("p"))
        if sub_op is None or not sub_path:
            _pov_stat("unknown_envelope_frames")
            continue
        full = (base_path + "/" + sub_path) if base_path else sub_path
        if sub_op == "BATCH":
            if not _pov_expand_batch(sub.get("v"), sid, s, full, final, depth + 1):
                _pov_stat("unknown_envelope_frames")
            handled = True
            continue
        _pov_restore_value(sub, sid, s, sub_op, full, final)
        handled = True
    return handled


def _restore_pov_envelope(data, sid, final=False, stream_key=""):
    """还原一个 p/o/v 私有信封帧；返回 True 表示已处理（调用方不要再走整树兜底）。

    协议事实见本段上方注释（`o`/`p` 皆 optional 且粘性；`BATCH` 的 `v` 是子操作数组）。
    三条边界与理由：
      · `APPEND` 是**增量**：按路径分通道、非 final 缓冲，否则跨帧切半的占位符拼不回；
      · `SET`/`BATCH` 里的 `SET` 是**快照**（整值覆盖）：该路径先前滞留的半截属于旧值，
        **必须先丢弃** —— 拼进新值会得到「半个占位符 + 新正文」的脏数据；
      · 解不出 `(op, path)` 时**不缓冲**（退回整树兜底）：宁可露出半截，
        也不能把 A 路径的半截拼进 B 路径（跨字段串字）。
    """
    if not isinstance(data, dict) or "v" not in data:
        return False
    s = _session_get(sid)
    if not isinstance(s, dict):
        return False          # 会话不存在：restore() 内部会按安全门原样返回并计数
    raw_op, raw_path = data.get("o"), data.get("p")
    buckets = s.get("pov_sticky")
    if not isinstance(buckets, dict):
        buckets = s["pov_sticky"] = {}
    key = stream_key or ""
    bucket = buckets.get(key)
    fresh = not isinstance(bucket, dict)
    if fresh:
        bucket = {}          # 判不出来就不落桶：缺 op/path 的帧不该占粘性名额
    op, path = _pov_resolve(bucket, raw_op, raw_path)
    if op is None or not path:
        # 不在这里计数：调用方的兜底分支每帧只计一次（两处都加会算成两个，Case G617 抓过）。
        return False
    if fresh:
        if len(buckets) >= _POV_STICKY_MAX:
            buckets.pop(next(iter(buckets)), None)
        buckets[key] = bucket
    _pov_stat("pov_frames")
    if op == "BATCH":
        v = data.get("v")
        if not isinstance(v, list):
            # 协议违例（客户端会抛 expect batch op with v array）：按快照处理，绝不抛异常。
            return _pov_restore_value(data, sid, s, "SET", path, final)
        if not _pov_expand_batch(v, sid, s, path, final, 1):
            _pov_stat("unknown_envelope_frames")
        return True
    return _pov_restore_value(data, sid, s, op, path, final)


def _restore_sse_data(data, sid, final=False, final_prefixes=(), stream_key=""):
    """就地还原单个 SSE 事件的 JSON 负载。非 dict 负载（null/[]/"x"/123）直接原样返回。

    stream_key 只用于 p/o/v 私有信封的粘性状态分桶（扩展链路传 stream_id，代理链路传空串）。
    """
    if not isinstance(data, dict):
        return data
    slots = _sse_text_slots(data)
    if slots:
        s = _session_get(sid) or {}
        for channel, text, setter, escape in slots:
            channel_final = final or final_prefixes is None or channel.startswith(final_prefixes)
            restored = restore(text, sid, channel=channel, escape=escape, final=channel_final)
            # 命令拦截（W2-1/2/4）挂在**还原后**的文本上：占位符状态下路径/主机名
            # 都是假的，判不准也没意义。observe 模式下它逐字节原样返回。
            restored = _cmd_process(restored, channel, sid, escape=escape, final=channel_final)
            setter(restored)
        # 只有真的留下半截占位符或命令前瞻缓冲时才记模板（收尾补发用），正常路径零额外序列化。
        # 命令缓冲也必须记：否则收尾补发无模板可克隆，只能退到 `_wrap_bare_flush` 的
        # 裸文本外壳——SSE 里那是一条**非法 JSON** 的 data 行，严格客户端（以及本仓库的
        # 冒烟脚本）整条丢弃，表现为「改写后正文凭空消失」（2026-09-22 冒烟实测）。
        pend = s.get("pending") or {}
        cmdp = s.get("cmd_pend") or {}
        for channel, _t, _s, escape in slots:
            if pend.get(channel) or cmdp.get(channel):
                s.setdefault("flush_tmpl", {})[channel] = json.dumps(data, ensure_ascii=False)
        # 同帧若同时携带 functionCall.args（与 text 并存于 parts[]），必须一并还原，否则会漏还原
        _restore_gemini_function_calls(data, sid)
        return
    if _restore_gemini_function_calls(data, sid):
        return
    if _restore_pov_envelope(data, sid, final=final, stream_key=stream_key):
        return
    # 无槽位且不是 p/o/v 增量信封：整树还原（快照语义）。
    # @guard G616 这条路径以前**一个计数都没有** —— issue #50 只能靠翻前端 bundle 才定位到，
    # 就是因为它既不还原也不留痕。计的是「走了整树兜底的帧数」：含 Anthropic / Responses
    # 的已知快照事件（它们本来就该走这里），所以它是「兜底流量」的度量，不是错误计数。
    _pov_stat("unknown_envelope_frames")
    for k, v in list(data.items()):
        data[k] = _restore_tree(v, sid, k)
    # Responses .done payloads replace the full value, rather than extending
    # its deltas. Discard that channel's stale tail after restoring the snapshot;
    # appending it would duplicate text or emit a delta after completion.
    # 与 `_restore_tree` 的块类型判据同源：`type` 的值可能是对象/数组
    # （JSON Schema 的 `properties.type`、`"type": ["string","null"]`），
    # 直接当字典键同样抛 unhashable type。非字符串一律视作「无匹配快照」。
    event_type = data.get("type")
    snapshot = {
        "response.output_text.done": ("text", "text"),
        "response.reasoning_text.done": ("text", "reason"),
        "response.reasoning_summary_text.done": ("text", "summary"),
        "response.refusal.done": ("refusal", "refusal"),
        "response.function_call_arguments.done": ("arguments", "args"),
        "response.custom_tool_call_input.done": ("input", "custom_input"),
        "response.mcp_call_arguments.done": ("arguments", "mcp_args"),
        "response.code_interpreter_call_code.done": ("code", "ci_code"),
    }.get(event_type) if isinstance(event_type, str) else None
    if snapshot is not None and isinstance(data.get(snapshot[0]), str):
        channel = _sse_response_channel(data, snapshot[1])
        s = _session_get(sid) or {}
        s.get("pending", {}).pop(channel, None)
        s.get("flush_tmpl", {}).pop(channel, None)


def _build_flush_event(tmpl_json, channel, leftover):
    """用最后一个同通道事件做模板，补发一条只含残留文本的事件。

    直接把残留文本裸拼在流末尾会破坏 SSE 结构，克隆真实事件才能保证
    客户端 SDK 的字段校验（id/model/created 等）通过。
    """
    try:
        data = json.loads(tmpl_json)
    except Exception:
        return ""
    hit = False
    if isinstance(data, dict) and channel.startswith("g") and _candidates_of(data):
        # Gemini / CCPA 补发帧必须剥离同帧原携带的 functionCall / thoughtSignature /
        # finishReason / usageMetadata，避免重复触发工具调用或重复计费，同时保留 thought:true 属性。
        c_part = channel.split(".", 1)[0][1:]
        try:
            target_cidx = int(c_part)
        except ValueError:
            target_cidx = 0
        is_reason = channel.split(".")[1] == "reason"
        cands = _candidates_of(data)
        orig_c = next(
            (c for i, c in enumerate(cands)
             if isinstance(c, dict) and ((c.get("index") if isinstance(c.get("index"), int) else i) == target_cidx)),
            cands[0] if cands and isinstance(cands[0], dict) else {},
        )
        clean_part = {"text": leftover}
        if is_reason:
            clean_part["thought"] = True
        clean_cand = {"content": {"role": "model", "parts": [clean_part]}}
        if isinstance(orig_c.get("index"), int):
            clean_cand["index"] = orig_c["index"]
        if isinstance(data.get("candidates"), list):
            data["candidates"] = [clean_cand]
        elif isinstance(data.get("response"), dict) and isinstance(data["response"].get("candidates"), list):
            data["response"]["candidates"] = [clean_cand]
            data["response"].pop("usageMetadata", None)
        data.pop("usageMetadata", None)
        hit = True
    if not hit:
        for ch, _text, setter, escape in _sse_text_slots(data):
            if ch == channel:
                setter(leftover)
                hit = True
            else:
                setter("")  # 其余槽位清空，避免重复下发同一段文本
    if not hit and channel.endswith(":db") and isinstance(data, dict):
        # 支持扩展豆包等私有信封模板回填，避免异常截断时收尾退化为裸文本
        cnt = data.get("content")
        if isinstance(cnt, str) and cnt.startswith("{") and "text" in cnt:
            try:
                inner = json.loads(cnt)
                if isinstance(inner, dict) and "text" in inner:
                    inner["text"] = leftover
                    data["content"] = json.dumps(inner, ensure_ascii=False)
                    hit = True
            except Exception:
                pass
        elif isinstance(cnt, dict) and "text" in cnt:
            cnt["text"] = leftover
            hit = True
    if not hit and isinstance(data, dict) and data.get("o") in _POV_OPS and "v" in data:
        # p/o/v 信封（豆包 / DeepSeek 网页端）：残留文本回填到 `v`，且**必须改写成 APPEND**。
        # 克隆原帧可能是 SET（整值覆盖），照抄会把客户端的整段正文换成这段残片。
        data["v"] = leftover
        data["o"] = "APPEND"
        hit = True
    if not hit:
        return ""
    for c in _choices_of(data):
        if isinstance(c, dict):
            c["finish_reason"] = None  # 补发事件不能带结束标记
    for c in _candidates_of(data):
        if isinstance(c, dict):
            c.pop("finishReason", None)
    prefix = ""
    if isinstance(data.get("type"), str):
        prefix = "event: %s\n" % data["type"]  # Anthropic / Responses 客户端依赖 event: 行
    return prefix + "data: " + json.dumps(data, ensure_ascii=False) + "\n\n"


def _wrap_bare_flush(text, framing):
    """无模板可克隆时的**最小合法外壳**（兜底，只为不丢字）。

    SSE：每行都要带 `data: ` 前缀，内部的换行必须拆成多条 data 行——直接拼裸文本
    会被符合规范的解析器丢掉。NDJSON：必须是一行合法 JSON，用 {"content": ...} 承接。
    两种外壳都不引入新语义，客户端读不到就忽略，但不会让补发的字连同整行一起消失。
    """
    if not text:
        return ""
    try:
        if framing == "ndjson":
            return json.dumps({"content": text}, ensure_ascii=False) + "\n"
        return "\n".join("data: " + ln for ln in str(text).split("\n")) + "\n\n"
    except Exception:
        return ""


def _cmd_flush_frames(sid, channel_prefixes, framing):
    """流末把命令拦截的前瞻缓冲补发出去（**不吞字**），返回已封装的帧列表。

    为什么必须补发：rewrite/block 模式会把每块末尾 hold 个字符暂留到下一块判命令，
    流结束时最后那一段从没被处理过——不补就是静默吞字。
    顺序：命令缓冲装的是本次流末尾**更靠前**的文本（占位符截留的尾巴在后），
    所以调用方必须先吐本函数的帧，再吐 `pending` 的帧。
    block 模式下已命中的会话不再补发（回复已阻断）。
    """
    s = _session_get(sid)
    if not isinstance(s, dict):
        return []
    pend = s.get("cmd_pend")
    if not isinstance(pend, dict) or not pend:
        return []
    if s.get("cmd_blocked"):
        pend.clear()
        return []
    tmpl_all = s.get("flush_tmpl") or {}
    builder = _build_flush_line if framing == "ndjson" else _build_flush_event
    out = []
    for channel in list(pend.keys()):
        if channel_prefixes is not None and not channel.startswith(channel_prefixes):
            continue
        leftover = pend.pop(channel, "") or ""
        if not leftover:
            continue
        # 走**统一入口**而不是直接 rewrite：缓冲里可能压着一条从没被扫过的命令，
        # 补发时必须一并做探测与留痕——rewrite 模式下槽位级命中是这条信号落库的
        # 唯一来源，漏在这里就是「改了但没记」。
        restored = _cmd_process(leftover, channel, sid, final=True)
        if not restored:
            continue
        tmpl_json = tmpl_all.get(channel, "")
        evt = builder(tmpl_json, channel, restored) if tmpl_json else ""
        # 无模板时不能裸拼文本（SSE 里裸文本没有 data: 前缀，严格解析器整行忽略），
        # 与 _flush_pending 同一口径：退到最小合法外壳。
        out.append(evt if evt else _wrap_bare_flush(restored, framing))
    return out


def _flush_pending(sid, channel_prefixes=None, framing="sse"):
    """把各通道滞留的半截占位符补发出去，返回待追加的流文本。

    补发前必须先把 leftover 还原成原文（final=True 清空通道缓冲），
    否则客户端收到的补发帧里是未还原的占位符。
    framing 决定补发帧的封装形态：SSE 要克隆完整事件（客户端 SDK 会校验字段），
    NDJSON 只要一行 JSON。

    先吐命令拦截的前瞻缓冲（本轮末尾更靠前的文本），再吐占位符截留的尾巴。
    """
    s = _session_get(sid)
    if not s:
        return ""
    out = _cmd_flush_frames(sid, channel_prefixes, framing)
    pend = s.get("pending")
    if not isinstance(pend, dict) or not pend:
        return "".join(out)
    if s.get("cmd_blocked"):
        # block 模式已命中的会话：回复已阻断，**连占位符半截缓冲也不再补发**。
        # 不拦这里就会出现「已停止下发」之后又补一帧残片 —— `_cmd_flush_frames`
        # 有同样的守卫，两条补发路径的口径必须一致。
        pend.clear()
        (s.get("flush_tmpl") or {}).clear()
        return ""
    tmpl = s.get("flush_tmpl") or {}
    for channel, leftover in list(pend.items()):
        if channel_prefixes is not None and not channel.startswith(channel_prefixes):
            continue
        pend.pop(channel, None)  # 先取出，避免 restore 内部把自身 pending 再拼一遍
        tmpl_json = tmpl.pop(channel, "")
        if not leftover:
            continue
        try:
            slots = _sse_text_slots(json.loads(tmpl_json)) if tmpl_json else []
            escape = next((slot[3] for slot in slots if slot[0] == channel), False)
            restored = restore(leftover, sid, channel=channel, escape=escape, final=True)
        except Exception:
            restored = leftover
        builder = _build_flush_line if framing == "ndjson" else _build_flush_event
        evt = builder(tmpl_json, channel, restored)
        if evt:
            out.append(evt)
        elif restored:
            # 没有可用模板时**不能裸拼文本**：SSE 里裸文本没有 `data:` 前缀，严格解析器
            # 整行忽略；NDJSON 里裸文本不是合法 JSON，整行同样被丢弃。两条路径都会把
            # 补发内容吃掉（channel="raw" 的非 JSON 载荷走的正是这条无模板路径）。
            out.append(_wrap_bare_flush(restored, framing))
    return "".join(out)


def _build_flush_line(tmpl_json, channel, leftover):
    """NDJSON 版的收尾补发：克隆最后一条同通道记录，只留残留文本。"""
    try:
        data = json.loads(tmpl_json)
    except Exception:
        return ""
    if not isinstance(data, dict):
        return ""
    hit = False
    for ch, _text, setter, _escape in _sse_text_slots(data):
        if ch == channel:
            setter(leftover)
            hit = True
        else:
            setter("")  # 其余槽位清空，避免重复下发同一段文本
    if not hit:
        return ""
    if "done" in data:
        data["done"] = False  # 补发帧不能带结束标记
    return json.dumps(data, ensure_ascii=False) + "\n"


def _restore_ndjson_line(line, sid, final=False):
    """还原 NDJSON 流中的单行 JSON（Ollama /api/chat 等）。

    整包 `json.loads` 对 NDJSON 必然失败，此前这条路径整个退化成「未还原透传」——
    用户在自己的客户端里看到 `{{PHONE_ab12cd}}` 原样留在回复中，而面板显示一切正常。

    与 SSE 同构：增量文本槽位走通道缓冲（半截占位符不原样透传），其余字段整树还原。
    解析失败的行原样返回：一行坏不能把整段输出吃掉。
    """
    stripped = line.strip()
    if not stripped:
        return line
    try:
        obj = json.loads(stripped)
    except Exception:
        # 调用方已保证只在「整行到齐」时进来（流式路径按 \n 切帧），
        # 走到这里说明上游本来就发了非 JSON 的行，吞掉它只会让客户端缺数据。
        return line
    if not isinstance(obj, dict):
        return line
    try:
        slots = _sse_text_slots(obj)
        if slots:
            s = _session_get(sid) or {}
            for channel, text, setter, escape in slots:
                restored = restore(text, sid, channel=channel, escape=escape, final=final)
                # 命令拦截：同 SSE 槽位路径（NDJSON 的增量文本也会被切成多块）
                restored = _cmd_process(restored, channel, sid, escape=escape, final=final)
                setter(restored)
            # 只有真的留下半截占位符或命令前瞻缓冲时才记模板（收尾补发用），正常路径零额外序列化
            pend = s.get("pending") or {}
            cmdp = s.get("cmd_pend") or {}
            for channel, _t, _s2, _e in slots:
                if pend.get(channel) or cmdp.get(channel):
                    s.setdefault("flush_tmpl", {})[channel] = json.dumps(obj, ensure_ascii=False)
            return json.dumps(obj, ensure_ascii=False)
        return json.dumps(_restore_tree(obj, sid), ensure_ascii=False)
    except Exception:
        return line


# NDJSON（换行分隔 JSON）内容类型。Ollama 用 application/x-ndjson，
# 部分网关用 application/jsonl / application/x-jsonlines。
_NDJSON_CONTENT_TYPES = ("application/x-ndjson", "application/ndjson",
                         "application/jsonl", "application/x-jsonlines")


def _is_ndjson_ct(content_type):
    ct = (content_type or "").lower()
    return any(t in ct for t in _NDJSON_CONTENT_TYPES)


def _handle_ndjson(flow, sid):
    """薄包装（保留给单测）：纯函数 + 回写。"""
    flow.response.content = _restore_ndjson_body(flow.response.content or b"", sid)


def _restore_ndjson_body(raw_bytes, sid):
    """整包 NDJSON 还原（纯函数，A-3：由 aux 线程调用）。"""
    raw = raw_bytes.decode("utf-8", errors="replace")
    lines = raw.split("\n")
    last = len(lines) - 1
    out = []
    for i, line in enumerate(lines):
        out.append(_restore_ndjson_line(line, sid, final=(i == last)))
    # 与 _handle_sse 对齐补收尾：最后一行以半截占位符结尾（模型被 max_tokens 截断在
    # 占位符中间）时，通道缓冲里的碎片不补发就被静默丢弃——回复少几个字，
    # 而 RESTORE 事件显示一切正常。
    tail = _flush_pending(sid, framing="ndjson")
    if tail:
        out.append(tail.rstrip("\n"))
    return "\n".join(out).encode("utf-8")


def _restore_sse_event(block, sid, final=False, terminal=None, stream_key=""):
    """还原一个 SSE 事件块（可能含多行）。返回还原后的文本块。

    按事件粒度处理是流式透传的前提：一个事件到手立刻还原、立刻下发，
    首字延迟才不会等于整段生成时长。

    `terminal` 非 None 时作为**出参**：本块宣告整条流结束就追加一项。判据只此一处
    ——上游发完终止事件就不再发正文，客户端常据此立刻关连接，所以收尾必须能在
    这里被认出来，而不是死等 body 结束（见 `_stream_owned` 的收尾分支）。
    """
    out_lines = []
    evt_name = ""          # 本块内的 `event:` 名（客户端按它分派：delta/ready/finish/close…）
    saw_sse_prefix = False
    for line in block.split("\n"):
        stripped = line.rstrip("\r")
        if stripped.startswith("event:"):
            saw_sse_prefix = True
            evt_name = stripped[6:].strip().lower()
            out_lines.append(line)
            continue
        # 兼容 `data:`（无空格）与 `data: ` 两种 SSE 写法
        if stripped.startswith("data:"):
            saw_sse_prefix = True
            payload = stripped[5:].lstrip(" ")
            if payload.strip() == "[DONE]":
                if terminal is not None:
                    terminal.append("done")
                tail = _flush_pending(sid)  # [DONE] 之前必须把缓冲吐净，客户端见到 DONE 就不再收了
                if tail:
                    # tail 是完整 SSE 事件块（自带 \n\n），作为独立段插入，
                    # 前后必须有空行分隔，否则与相邻 data 行粘连成一个事件
                    out_lines.append("")
                    out_lines.extend(tail.rstrip("\n").split("\n"))
                    out_lines.append("")
                out_lines.append(line)
                continue
            try:
                data = json.loads(payload)
            except json.JSONDecodeError:
                out_lines.append("data: " + restore(payload, sid, channel="raw", final=final))
                continue
            # 合法 JSON 但**不是对象**（null / [] / "x" / 123）：下面一律按 dict 用
            # （.get() / .items()），以前会抛 AttributeError，被 _handle_response 的
            # 外层 except 吞成一条 ERR 事件 —— 整条响应就此退化成「未还原透传」，
            # 用户看到的是占位符原样留在回复里。这类负载没有可还原的槽位，原样透传即可。
            if not isinstance(data, dict):
                out_lines.append(line)
                continue
            # 若同一 candidate 从 thought 切入正文或 functionCall，先独立 flush `.reason` 尾碎片再吐本帧，保持时序严格正确。
            reason_flush = _sse_gemini_reason_flush_prefixes(data, sid)
            if reason_flush:
                r_tail = _flush_pending(sid, channel_prefixes=reason_flush)
                if r_tail:
                    out_lines.append("")
                    out_lines.extend(r_tail.rstrip("\n").split("\n"))
                    out_lines.append("")
            ending = _sse_terminal_prefixes(data)
            # `None` = 该事件类型本身宣告**整条流**结束（message_stop / message_delta /
            # response.completed 等），可据此收尾；非空元组只宣告**部分通道**结束
            # （多 choice 时另一个 choice 可能还在吐），绝不能当流级终止——那会把还在
            # 生成的通道提前切断，比丢记录更严重。
            if ending is None and terminal is not None:
                terminal.append("event")
            # A terminal chunk can contain the final text fragment. Restore it
            # before flushing, and leave other choices' partial tokens buffered.
            _restore_sse_data(data, sid, final=final, final_prefixes=ending, stream_key=stream_key)
            if ending is None or ending:
                tail = _flush_pending(sid, channel_prefixes=ending)
                if tail:
                    out_lines.append("")
                    out_lines.extend(tail.rstrip("\n").split("\n"))
                    out_lines.append("")
            # @guard G614 终态帧写出**之前**必须先补发 p/o/v 通道的残留：客户端把
            # `finish` / `close` 当流结束，落到它们之后的补发帧会被直接丢掉（吞字）。
            if evt_name in _POV_TERMINAL_EVENTS:
                pov_tail = _flush_pending(sid, channel_prefixes=(_POV_CHANNEL_PREFIX,))
                if pov_tail:
                    out_lines.append("")
                    out_lines.extend(pov_tail.rstrip("\n").split("\n"))
                    out_lines.append("")
            out_lines.append("data: " + json.dumps(data, ensure_ascii=False))
            continue
        out_lines.append(line)
    if not saw_sse_prefix:
        raw_block = block.strip()
        if ((raw_block.startswith("{") and raw_block.endswith("}"))
                or (raw_block.startswith("[") and raw_block.endswith("]"))):
            try:
                raw_obj = json.loads(raw_block)
            except Exception:
                raw_obj = None
            if isinstance(raw_obj, (dict, list)):
                return json.dumps(_restore_tree(raw_obj, sid), ensure_ascii=False)
    return "\n".join(out_lines)


def _restore_ext_sse_event(block, sid, stream_id, final=False):
    """扩展链路专属 SSE 事件还原。优先解耦处理豆包等私有信封，其余走标准 SSE 管线。

    块内**逐行独立判定**：SSE 规范允许一个事件块里有多条 data: 行，而豆包信封与
    标准 OpenAI 行完全可能同块并存。旧实现一见豆包行就整块 early return，同块其余
    的 data: 行既不还原、也不再交给 `_restore_sse_event` —— 占位符原样漏到页面上，
    这是浏览器链路唯一的泄漏形态且极难复现（要上游正好把两种行合进同一个事件块）。
    未命中豆包信封的行按**连续段**交回标准管线，保住多行事件的原有语义。
    """
    out_lines = []
    rest = []          # 连续的非豆包行，攒成一段后整体走标准管线

    def flush_rest():
        if not rest:
            return
        out_lines.extend(_restore_sse_event("\n".join(rest), sid, final=final,
                                            stream_key=stream_id).split("\n"))
        rest.clear()

    for line in block.split("\n"):
        stripped = line.rstrip("\r")
        if stripped.startswith("data:"):
            payload = stripped[5:].lstrip(" ")
            if payload.strip() and payload.strip() != "[DONE]":
                try:
                    data = json.loads(payload)
                except Exception:
                    data = None
                if isinstance(data, dict) and "choices" not in data and "response" not in data:
                    cnt = data.get("content")
                    channel = f"ext:{stream_id}:db"
                    replaced = None
                    if isinstance(cnt, str) and cnt.startswith("{") and "text" in cnt:
                        try:
                            inner = json.loads(cnt)
                        except Exception:
                            inner = None
                        if isinstance(inner, dict) and isinstance(inner.get("text"), str):
                            inner["text"] = restore(inner["text"], sid, channel=channel,
                                                    escape=False, final=final)
                            data["content"] = json.dumps(inner, ensure_ascii=False)
                            replaced = data
                    elif isinstance(cnt, dict) and isinstance(cnt.get("text"), str):
                        cnt["text"] = restore(cnt["text"], sid, channel=channel,
                                              escape=False, final=final)
                        replaced = data
                    if replaced is not None:
                        flush_rest()
                        out_lines.append("data: " + json.dumps(replaced, ensure_ascii=False))
                        s_ = _session_get(sid) or {}
                        pend = s_.get("pending") or {}
                        if pend.get(channel):
                            s_.setdefault("flush_tmpl", {})[channel] = json.dumps(replaced, ensure_ascii=False)
                        continue
        rest.append(line)
    flush_rest()
    return "\n".join(out_lines)


def restore_stream_chunk(text, sid, stream_id, content_type="", escape=False, final=False):
    """扩展链路的**分帧**还原入口：按帧边界切开流文本，逐帧走与代理链路相同的管线。

    ── 为什么必须有这一层（2026-09-16 真机往返实测定位）──

    代理链路是**引擎自己解析 SSE**：`_sse_stream_factory` 按空行切事件 →
    `json.loads` 取出负载 → `_sse_text_slots` 抽出**增量文本槽位** → 把**槽位文本**
    交给 `restore()`。于是半截占位符天然落在缓冲区结尾，`_PARTIAL_RX` 的
    「半截正好在结尾」判据成立，跨事件拼接正常。

    扩展链路此前把**整段 SSE 原文**（含 `data: {...}` 外壳）直接喂给 `restore()`。
    模型逐 token 输出时占位符会被切成两个事件：

        event A  content = "{{EMAIL"
        event B  content = "_dsszcd}}"

    `restore()` 看到的缓冲区结尾是 `"}}]}\\n\\n` 而不是半截占位符，判据永不成立 →
    两半各自原样下发，页面上留下裸 `{{EMAIL_dsszcd}}`。实测 Qwen 真实往返即此现象，
    且引擎侧 RESTORE 事件是 `restored=0 unresolved=0`——因为 `{{{` 从没进过替换阶段。

    修法**不是**放宽 `restore()` 的半截判据：那是代理链路共用的核心，改它等于让
    两条链路的缓冲行为互相牵扯。正确做法是把扩展链路提升到与代理链路**同一粒度**，
    由引擎做分帧 + 槽位抽取。副作用是扩展链路顺带继承了代理链路的全部能力：

    - 每个槽位独立通道，正文 / reasoning / tool_calls.arguments 互不串字；
    - 按槽位判定 escape（工具参数需 JSON 转义、正文不需要），不再靠"整条流猜一个值"；
    - 终止事件与 `[DONE]` 前后的缓冲补发（`_flush_pending`），不吞最后几个字。

    `stream_id` 用于在当前会话中隔离半帧切片缓冲 `ext_frames[stream_id]`。
    当前扩展链路每次 mask 均签发唯一的独立 sid，单 sid 对应单条流；通道状态由 sid 隔离。
    """
    s = _session_get(sid)
    if not isinstance(text, str):
        return text
    if not s:
        # 同 restore()：会话不存在 → 原样返回（安全门，绝不借全局复用表还原），
        # 但要如实计数，否则整条流在统计里是 0、页面上却满是 `{{...}}`。
        _count_orphans_without_session(sid, text)
        return text
    frames = s.get("ext_frames")
    if not isinstance(frames, dict):
        frames = s["ext_frames"] = {}
    elif stream_id not in frames and len(frames) >= _EXT_FRAMES_MAX:
        # stream_id 由页面可控（审计 M2）：不设上限就能在会话 TTL 内把引擎内存撑大。
        # dict 保持插入序，淘汰最老的一条即可。
        frames.pop(next(iter(frames)), None)

    ct = (content_type or "").lower()
    if _is_ndjson_ct(ct):
        kind, sep = "ndjson", "\n"
    elif "text/event-stream" in ct:
        kind, sep = "sse", "\n\n"
    else:
        # 非流式整体：JSON 响应体里的占位符都落在字符串内部，必须按 JSON 转义。
        # 其它类型（text/plain 等）沿用调用方判定。
        # 透传 final 参数：扩展对大响应的每个 TCP chunk 都会调用本函数（final=False），
        # 只有在 flush 阶段才会发 final=True。若写死 final=True，跨分片的占位符
        # 会在第一片就被提前清空缓冲，导致第二片拼不回。
        if final:
            frames.pop(stream_id, None)
        return restore(text, sid, channel=f"ext:{stream_id}",
                       escape=("json" in ct) or escape, final=final)

    # SSE 允许 CRLF；统一成 LF 后再按空行切事件（与 _sse_stream_factory 同源）
    buf = (frames.get(stream_id, "") + text).replace("\r\n", "\n")
    out = []
    # 只处理**已完整到达**的帧，半帧留在缓冲里等下一次调用——
    # 这正是「占位符被切在两个事件之间」能拼回来的原因。
    # 游标下标切片代替「每帧复制一次剩余 buf」，多帧大块到达时从 O(帧数×长度) 降为 O(长度)。
    # 切出的 block 顺序/内容与余下 buf 完全不变。
    pos = 0
    sep_len = len(sep)
    while True:
        idx = buf.find(sep, pos)
        if idx < 0:
            break
        block = buf[pos:idx]
        pos = idx + sep_len
        if kind == "sse":
            out.append(_restore_ext_sse_event(block, sid, stream_id, final=False) + sep)
        else:
            out.append(_restore_ndjson_line(block, sid, final=False) + sep)
    if pos:
        buf = buf[pos:]
    # 异常上游防御：持续推送不含帧边界的数据会让缓冲无限增长（内存 + 首字延迟失控）。
    # 与代理链路同样优先在最后一个换行处切分，避免把合法 JSON 拦腰截断。
    if len(buf) > _SSE_BUF_MAX:
        if kind == "sse":
            idx = buf.rfind("\n")
            if idx >= 0:
                out.append(_restore_ext_sse_event(buf[:idx], sid, stream_id, final=True) + sep)
                buf = buf[idx + 1:]
            else:
                out.append(_restore_ext_sse_event(buf, sid, stream_id, final=True) + sep)
                buf = ""
        else:
            out.append(_restore_ndjson_line(buf, sid, final=True) + sep)
            buf = ""
    if final:
        if buf:
            out.append(_restore_ext_sse_event(buf, sid, stream_id, final=True) if kind == "sse"
                       else _restore_ndjson_line(buf, sid, final=True))
        tail = _flush_pending(sid, framing="ndjson") if kind == "ndjson" else _flush_pending(sid)
        if tail:
            out.append(tail)
        frames.pop(stream_id, None)
    else:
        frames[stream_id] = buf
    return "".join(out)


def _sse_stream_factory(flow, sid, host, method, emit_path, source, framing="sse"):
    """构造 mitmproxy 响应流回调：按帧边界增量还原并立即下发。

    mitmproxy 默认把响应整包收完才交给 response 钩子，流式因此完全失去效果
    （首字延迟 = 整段生成时长，长回答表现为卡死）。这里在 responseheaders 阶段
    接管流，逐块处理。

    framing 决定切帧方式：`sse`（空行分隔的事件块，OpenAI/Anthropic/Gemini alt=sse/
    Cohere v2）与 `ndjson`（换行分隔的 JSON 行，Ollama）。两种格式的占位符跨 TCP 块
    分裂问题靠同一套「只在帧完整时处理」解决。
    """
    admission = _aux_token(flow)
    session_ref = admission.session_ref if admission is not None and not admission.released else _session_get(sid)
    state = {
        "decoder": codecs.getincrementaldecoder("utf-8")(errors="replace"),
        "buf": "",
        "text": [],       # 还原后文本留存（供审计/扫描），有上限
        "text_len": 0,
        "truncated": False,  # 文本留存已达上限，后续块不再累积
        "dialog_tail": collections.deque(),  # 文本留存溢出后的尾部窗口（供对话抽取兜底）
        "dialog_tail_len": 0,
        "usage": {},      # 累计 token 用量，保留未再次上报的字段（与文本留存解耦）
        "done": False,
        "calls": 0,       # 诊断：stream 回调被调用次数
        "bytes_in": 0,    # 诊断：累计输入字节
    }

    def _keep(chunk):
        # usage 在流末最后几个 chunk 才出现，但文本留存有 256KB 上限：长回答
        # （实测单次 completion 达 1 万+ token）会把带 usage 的尾部整个丢掉，
        # 「今日 Token 用量」永久少计。因此 usage 每块单独扫，不受留存上限影响。
        try:
            u = _extract_usage(chunk, previous=state["usage"])
            if u:
                state["usage"] = u
        except Exception:
            pass
        if state["text_len"] < _SSE_KEEP_MAX:
            kept = chunk[:_SSE_KEEP_MAX - state["text_len"]]
            state["text"].append(kept)
            state["text_len"] += len(kept)
            if len(kept) < len(chunk):
                state["truncated"] = True
        elif not state["truncated"]:
            state["truncated"] = True
        # 尾部窗口不依赖 _SSE_KEEP_MAX 是否已满：即使测试把留存上限调得很小，
        # 也只保留最近 _DIALOG_TAIL_MAX 个字符，内存上界恒定。
        if chunk:
            tail = state["dialog_tail"]
            if len(chunk) >= _DIALOG_TAIL_MAX:
                tail.clear()
                tail.append(chunk[-_DIALOG_TAIL_MAX:])
                state["dialog_tail_len"] = _DIALOG_TAIL_MAX
            else:
                tail.append(chunk)
                n = state["dialog_tail_len"] + len(chunk)
                while tail and n - len(tail[0]) >= _DIALOG_TAIL_MAX:
                    n -= len(tail.popleft())
                if n > _DIALOG_TAIL_MAX:
                    drop = n - _DIALOG_TAIL_MAX
                    tail[0] = tail[0][drop:]
                    n = _DIALOG_TAIL_MAX
                state["dialog_tail_len"] = n
                if len(tail) > 1024:
                    # 逐字符/极小分片流下 deque 会攒出大量碎片对象：定期合并成一段，
                    # 避免每个活跃流多占几 MB。
                    merged = "".join(tail)
                    tail.clear()
                    tail.append(merged[-_DIALOG_TAIL_MAX:])
                    state["dialog_tail_len"] = len(tail[0])

    def _finish():
        if state["done"]:
            return
        state["done"] = True
        # 整条流已交付，空闲闸不必再盯着它（见 `_stream_watch`）
        _stream_watch_forget(flow)
        # 收尾：还原摘要留在循环上（微秒级），审计与响应扫描投递 `_AUX_POOL`
        # （实测原占住循环 64KB≈15ms / 1MB≈127ms / 4MB≈216ms）。
        # 注意本回调是**同步**的（mitmproxy 的 stream 回调无 await 点），投递后不等待，
        # 所以"流结束"≠"审计已落库" —— 需要对齐时用 `aux_drain()`。
        # 另一条硬约束仍在：流式接管下绝不能设置 flow.response.content（会被 mitmproxy
        # 标记成已改写 → 客户端收到连接重置），所以下池的活里也不许碰它。
        # 关键：流式接管下绝不能设置 flow.response.content —— mitmproxy 12 会把响应
        # 标记为已改写，导致客户端收到连接重置(0 字节)。还原后的完整文本已在
        # state["text"] 里，直接传给事件/审计/扫描，不再碰 flow.response.content。
        restored_text = "".join(state["text"])
        state["text"] = []          # 文本已转入局部变量，提前释放列表引用
        dialog_tail = "".join(state["dialog_tail"]) if state["truncated"] else None
        state["dialog_tail"].clear()
        state["dialog_tail_len"] = 0
        # 标记「整条流已交付」：客户端随后的关连接不再算取消（见 `_record_client_cancel`）。
        # 判据只此一处落点——本回调是唯一能证明「整条流转交给 mitmproxy」的时刻。
        flow.metadata["shield_response_concluded"] = _RESPONSE_CONCLUDED_STREAM_DONE
        # 还原摘要留在循环上发（它只是读几个计数 + 800B 预览，已成微秒级）：
        # 这样 RESTORE → AUDIT/SCAN 的事件顺序与搬走之前**完全一致**。
        _transport_complete(flow)
        _emit_restore_summary(flow, sid, host, method, emit_path, source, ok=True, streamed_text=restored_text, stream_actual="stream", stream_usage=state["usage"], dialog_tail=dialog_tail)
        # 审计与响应扫描是 O(body)（512KB 正则 + 摘要抽取），投递到 aux 池执行。
        # `_drop(sid)` 也交给它（见 _stream_finish_offload 的注释）。
        _session_ref = _session_get(sid)
        try:
            token = _aux_token(flow) or _aux_reserve(flow)
            snapshot = _aux_snapshot(flow)
            _aux_submit(token, sid, _session_ref, _stream_finish_offload,
                        snapshot, sid, host, method, emit_path, dict(source),
                        restored_text, _session_ref, time.perf_counter())
        except Exception:
            # Explicit failed audit, never unbudgeted synchronous work on the loop.
            _aux_abandon(flow)
            _aux_stat_add("stream_finish_failed")
            _emit("ERR", host=host, method=method, path=emit_path, sid=sid,
                  reason="stream_finish_failed", failure_phase="local_response", **source)
            if (_session_ref is not None
                    and not flow.metadata.get("shield_poll_response")
                    and not _session_ref.get("poll_live")):
                _drop(sid, expect=_session_ref)

    def _dispose():
        nonlocal session_ref
        state["done"] = True
        state["aborted"] = True
        _stream_watch_forget(flow)
        state["buf"] = ""
        state["text"] = []
        state["text_len"] = 0
        state["decoder"] = None
        session_ref = None

    def _stream(data: bytes):
        nonlocal session_ref
        if state.get("aborted"):
            return []
        try:
            with _aux_session(sid, session_ref):
                return _stream_owned(data)
        finally:
            if state["done"]:
                # mitmproxy may retain the stream callback on a completed flow.
                # The submitted job now owns its session, or failure retired it.
                session_ref = None
                state["text"] = []
                state["buf"] = ""

    def _stream_owned(data: bytes):
        if state["done"]:
            return data
        try:
            state["calls"] += 1
            state["bytes_in"] += len(data)
            # 计数同步到 flow.metadata：流被中途切断时 _finish() 不会执行，
            # 只有 error() 钩子能看到现场，靠这两个数区分「上游没吐完」与
            # 「我们处理到一半崩了」。
            flow.metadata["shield_stream_calls"] = state["calls"]
            flow.metadata["shield_stream_bytes"] = state["bytes_in"]
            _touch(sid)  # 长生成期间刷新会话 TTL，防止 _sweep 误删活动中的流式会话
            # 首字节计时：第一次收到非空数据块即记（含流式接管路径）
            if data:
                _now = time.time()
                # 「最后一次看到上游字节」的时刻：上游静默多久只能靠它算，
                # 用于区分真客户端断开与看门狗掐掉静默上游（见
                # `_upstream_idle_seconds`）。
                flow.metadata["shield_last_byte_at"] = _now
                # 相邻两块的间隔：既是空闲闸的判据（`_act_stream_idle`），也是
                # 下次调 `_SSE_IDLE_S` 唯一该向它要的那个数（`_STREAM_GAP_MAX`）。
                _watch = _stream_watch(flow)
                if _watch["chunks"]:
                    _gap = _now - _watch["last_byte"]
                    if _gap > _watch["max_gap_s"]:
                        _watch["max_gap_s"] = _gap
                    if _gap > _STREAM_GAP_MAX["s"]:
                        _STREAM_GAP_MAX["s"] = _gap
                _watch["last_byte"] = _now
                _watch["chunks"] += 1
                s_cur = _session_get(sid)
                if s_cur is not None:
                    if s_cur.get("resp_ts") is None:
                        s_cur["resp_ts"] = time.time()
                    if s_cur.get("first_byte_ms") is None:
                        s_cur["first_byte_ms"] = (time.perf_counter() - s_cur.get("req_t0", time.perf_counter())) * 1000
            last = not data
            # 只对新到达的数据块做 CRLF -> LF 标准化，避免每块重扫整段 state["buf"]。
            _new_text = state["decoder"].decode(data, final=last)
            if "\r" in _new_text:
                _new_text = _new_text.replace("\r\n", "\n")
            if state["buf"].endswith("\r") and _new_text.startswith("\n"):
                state["buf"] = state["buf"][:-1]
            state["buf"] += _new_text
            out = []
            if framing == "ndjson":
                # NDJSON：一行一个 JSON。只处理已带换行的完整行，半行留在缓冲里
                # （占位符被 TCP 边界切开时靠这条保证不会被当成坏 JSON 丢掉）。
                while True:
                    idx = state["buf"].find("\n")
                    if idx < 0:
                        break
                    line, state["buf"] = state["buf"][:idx], state["buf"][idx + 1:]
                    # 已出队的行不能再丢：单行还原失败只降级该行为原样透传，
                    # 不让异常冒泡到外层把整批已处理的行一起丢弃（同 SSE 分支）。
                    try:
                        out.append(_restore_ndjson_line(line, sid, final=False) + "\n")
                    except Exception as e:
                        _emit("ERR", host=host, method=method, path=emit_path, sid=sid,
                              msg="ndjson_line:" + str(e)[:160], **source)
                        out.append(line + "\n")
                # 异常上游防御：单个超长行无换行符，累积超过 _SSE_BUF_MAX 强制还原清空
                if len(state["buf"]) > _SSE_BUF_MAX:
                    out.append(_restore_ndjson_line(state["buf"], sid, final=True) + "\n")
                    state["buf"] = ""
                if last:
                    if state["buf"]:
                        out.append(_restore_ndjson_line(state["buf"], sid, final=True))
                        state["buf"] = ""
                    tail = _flush_pending(sid, framing="ndjson")
                    if tail:
                        out.append(tail)
                    _touch(sid)
            else:
                # SSE 事件以空行分隔；只处理已完整到达的事件，半个事件留在缓冲里
                terminal = []   # 出参：本块是否宣告整条流结束（见 `_restore_sse_event`）
                while True:
                    idx = state["buf"].find("\n\n")
                    if idx < 0:
                        break
                    block, state["buf"] = state["buf"][:idx], state["buf"][idx + 2:]
                    del terminal[:]
                    # 事件块已经出队：异常一旦冒泡到外层 except，这一块既发不出去、
                    # 也回不到 buf，客户端只会收到后续原始字节（无 event:/data: 前缀
                    # 的残帧），本回调里已处理的其余事件也全部丢失（issue #44 的实际
                    # 形态）。单块失败只把这一块降级为原样透传，其余事件不受影响。
                    try:
                        out.append(_restore_sse_event(block, sid, final=False,
                                                      terminal=terminal) + "\n\n")
                    except Exception as e:
                        del terminal[:]   # 半途置位的终止标记不可信，清掉以免误收尾
                        _emit("ERR", host=host, method=method, path=emit_path, sid=sid,
                              msg="sse_event:" + str(e)[:160], **source)
                        out.append(block + "\n\n")
                        # 本块失败后同通道的缓冲再也等不到后续块：不补发就是静默丢字
                        # （与外层 except 的 `_flush_pending` 同义，见 test_shield 的
                        #  error-path 用例）。补发块自带 \n\n，不会与残块粘连。
                        try:
                            tail = _flush_pending(sid)
                        except Exception:
                            tail = ""
                        if tail:
                            out.append(tail)
                    if terminal:
                        state["stream_terminal"] = True
                # 异常上游防御：上游持续推送只有单换行（无 \n\n 双空行）或无换行的巨型数据，
                # 导致 buf 无限累积超过 _SSE_BUF_MAX。优先在最后一个换行符切分以保留完整
                # data: 行（避免破坏合法 JSON），无换行时整段强制还原清空。
                if len(state["buf"]) > _SSE_BUF_MAX:
                    idx = state["buf"].rfind("\n")
                    if idx >= 0:
                        block, state["buf"] = state["buf"][:idx], state["buf"][idx + 1:]
                        out.append(_restore_sse_event(block, sid, final=True) + "\n\n")
                    else:
                        out.append(_restore_sse_event(state["buf"], sid, final=True) + "\n\n")
                        state["buf"] = ""
                if last:
                    if state["buf"]:
                        out.append(_restore_sse_event(state["buf"], sid, final=True))
                        state["buf"] = ""
                    # 收尾：把各通道缓冲里的残留补发出去，避免吞掉最后几个字
                    tail = _flush_pending(sid)
                    if tail:
                        out.append(tail)
                    _touch(sid)
            text = "".join(out)
            _keep(text)
            if _STREAM_DEBUG:
                # 断流归因用：能区分「上游没吐完」（回调停了但无 last）与
                # 「我们卡在半个事件里」（buf 一直非空、out 恒为空）。
                _log(f"[stream:dbg] {host} cb#{state['calls']} in={len(data)}B "
                     f"out={len(text)}B buf={len(state['buf'])} last={last}")
            # 收尾有两条触发路径，缺一不可：
            # ① `last`——body 正常结束（末块回调）；
            # ② 上游在流里宣告了结束（`[DONE]` / message_stop 等）。
            # ② 的必要性有实测（2026-10-13 生产 + 本地复现）：上游发完 `data: [DONE]`
            # 后**不按 HTTP 规范发 chunked 终止块**并保持连接打开，body 永远等不到
            # "结束"，末块回调也就永远不来；而客户端见到 DONE 就关连接——于是既不写
            # RESTORE（还原统计/费用/会话链路整段缺失），还把正常收尾记成
            # `client_disconnected` 取消（面板上只剩一行只有脱敏耗时的孤儿行）。
            # 判据必须落在「上游已宣告结束」，而不是「body 字节流已关闭」。
            if last or state.get("stream_terminal"):
                _finish()
            if last:
                # 末块走 mitmproxy 的 ResponseEndOfMessage 分支，那里对 b"" 有
                # 专门过滤（chunks == b"" -> []），返回 bytes 安全。
                return text.encode("utf-8")
            # 关键：中途块绝不能返回 b""。mitmproxy 的 ResponseData 分支不过滤空块，
            # 会按 chunked 语法写出 b"0\r\n\r\n"——那正是**终止块**，客户端据此判定
            # 响应结束、停止读取并关连接（引擎侧表现为 CANCEL Client disconnected）。
            # SSE 事件被上游按 TCP 边界切成两段时（半个事件留在 buf 里，本次无完整
            # 事件可发）必然触发，能否复现只取决于分片运气，与上游是否支持流式无关。
            # 返回空列表则 mitmproxy 的 for 循环零次迭代，一个字节都不写，流保持打开。
            if not text:
                return []
            return text.encode("utf-8")
        except Exception as e:
            # 流式处理失败：放弃改写，原样透传剩余数据，绝不把连接搞断。
            # 缓冲里已解码但未输出的部分必须拼回去，否则客户端收到缺块的半截流。
            state["done"] = True
            s_sse = _session_get(sid, {}) if sid else {}
            _emit("ERR", host=host, method=method, path=emit_path, sid=sid, msg=f"{framing}_stream:" + str(e)[:160],
                  upstream=s_sse.get("upstream_name", ""), model=s_sse.get("model", ""), **source)
            try:
                buf = state.get("buf") or ""
                state["buf"] = ""
                # 异常时 buf 是已解码但未还原的 SSE 残片（含占位符/半截占位符）：
                # 先做最后一次还原再下发，把残片泄漏面压到最小。正常路径的还原
                # 在 _restore_sse_event 流末 final=True 已完成，这里仅兜底异常分支。
                try:
                    restored_buf = restore(buf, sid, final=True)
                except Exception:
                    # 还原与流式处理同一异常源（会话结构损坏等）：回退原始 buf，
                    # 宁可透传占位符也绝不丢数据（占位符不含明文，fail-safe 方向）。
                    restored_buf = buf
                # 通道级残留也必须吐出去。restore(..., final=True) 的 channel 默认是
                # ""，只清得掉那一个槽；正文/思考/工具参数通道（c0.content / a0.think /
                # r0.args …）里被扣住的半截占位符会被静默丢弃 —— 与上面「已解码但未
                # 输出的部分必须拼回去」的意图相悖，客户端会看到文本凭空少一截。
                # 顺序与正常流末（_stream 的 last 分支）一致：先 buf（事件级残片）
                # 再 pending（更早的通道滞留，此时已被上面那次 restore 顺带清掉同通道）。
                try:
                    flush_txt = _flush_pending(sid)
                except Exception:
                    flush_txt = ""
                # 补发的是完整 SSE 事件块（自带 \n\n），前面必须另起一行：否则会与
                # 残片粘成同一行 `data: {…}data: {…}`，严格按行解析的 SDK 直接
                # JSON.parse 失败并丢掉整条补发事件（等于白补）。
                sep = "\n\n" if restored_buf and not restored_buf.endswith("\n\n") else ""
                passthrough = (restored_buf + sep + flush_txt).encode("utf-8", errors="replace") + data
            except Exception:
                passthrough = data
            # 必须补发 RESTORE：只发 ERR 会让该请求在日志里只有 MASK 没有还原记录，
            # 「已还原回复」统计永久少一条，用户无从判断这次到底还原没有。
            # ok=False + 已还原文本一并带上，success/unresolved 如实反映失败态。
            try:
                _emit_restore_summary(
                    flow, sid, host, method, emit_path, source,
                    ok=False, streamed_text="".join(state["text"]), stream_actual="stream_error",
                    stream_usage=state["usage"],
                )
            except Exception:
                pass
            try:
                _aux_abandon(flow)
                if (session_ref is not None
                        and not flow.metadata.get("shield_poll_response")
                        and not session_ref.get("poll_live")):
                    _drop(sid, expect=session_ref)
            except Exception:
                pass
            # 这里无需防空返回：passthrough = 残留 + data，data 非空则必非空；
            # data 为空即末块，走 mitmproxy 的 EndOfMessage 分支（对 b"" 有过滤）。
            return passthrough

    _stream._maskit_dispose = _dispose
    return _stream


# ===================== 还原失败归因细分（C-2）=====================
#
# 真机事件库复盘（2026-10-25，43763 条事件）：
#   RESTORE 21,267 条 → restored 13,930（65.5%）、no_placeholder_in_response
#   7,192（**33.8%**）、unresolved **3**（0.01%）；最终响应残留严格形态占位符
#   **1 条**。
#
# 结论：「占位符没被还原」几乎不存在；用户体感「没还原」的主因是
# `no_placeholder_in_response` 这个**大桶**把三种完全不同的事混成一个数字：
#   · 模型压根没提那些值（正常，占绝大多数）；
#   · 模型提了、但改写了形态且没兜住（真问题）；
#   · 响应没走完（流中断 / 客户端断开 / 上游 5xx）。
#
# 用户看到「33% 没还原」只会以为引擎坏了。所以必须细分，且**不改变**
# 「有没有真的漏还原」的判定（`unresolved` 仍是唯一告警态）。

# 宽松形态：模型常把 `{{PHONE_abcdef}}` 写成 `PHONE_abcdef` / `{{ PHONE_abcdef }}` /
# `{{phone_abcdef}}`。**匹配**层面刻意宽松（花括号整体可选，裸形态也要能命中），
# 但**判定**层面必须收紧，见 `_response_has_placeholder_shape` 的分级判据。
# 这一层只用于归因（「模型提没提」），不参与还原决策（还原走 `restore()` 的
# 严格/宽松/转义三遍）。
# 两个捕获组分别是 label 与后缀，判定层要按后缀查签发台账。
_LOOSE_SHAPE_RX = re.compile(
    r"(?:\{\{?\s*)?([A-Za-z][A-Za-z0-9]{0,11})\s*[_\-]\s*"
    r"([0-9a-fA-F]{6}|[bcdfghjkmnpqrstvwxzBCDFGHJKMNPQRSTVWXZ]{6})"
    r"(?:\s*\}?\}?)?",
    re.IGNORECASE,
)
# 这些「LABEL_suffix」形态是代码/常量，不是占位符（实测误报源）
_LOOSE_SHAPE_DENY = frozenset({"utf", "http", "https", "base", "sha", "md", "sha256", "sha1"})


def _response_has_placeholder_shape(text):
    """响应里是否出现过「像占位符」的片段（严格或宽松形态都算）。

    只用于**归因**：区分「模型压根没提」与「模型提了但形态坏了」。
    绝不参与还原决策——那仍然只走 `restore()`。

    判据分级（2026-10-29 收紧）：
      · 带花括号（`{{X_sfx}}` / `{X_sfx}`）→ 认：模型明确在写占位符；
      · 双花括号 + Maskit 风格标签 + 6 位小写字母、但后缀不在签发字母表
        （如 `{{ORGNAME_ykhxjk}}`，2026-12-21 真机）→ 认：模型抄错/自造后缀。
        只认双花括号 + 大写/CJK 标签，避免把 Jinja 模板 `{{ app_config }}`
        这类正文写法算进来；
      · 裸形态（`X_sfx` / `X-sfx`）→ 后缀必须**由本机签发过**
        （`_ISSUED_SUFFIXES`），否则普通标识符会把归因污染掉；
      · 后缀全是数字 → 一律不认。

    为什么必须收紧：后缀分支 `[0-9a-fA-F]{6}` 把纯 6 位数字也当成后缀，于是
    OpenAI 工具调用 ID `call_417868`、版本串 `gen-179315`、日期串
    `V19511040_202211`、base62 凭证片段 `garKuE-DnrfcP` 全被记成「占位符被
    改写」。用 2026-10-27 / 10-28 各 200 条 `placeholder_rewritten` 样本的
    `resp_preview` 回放：命中 210 / 208 次，**零个真占位符** —— 该标签因此
    完全失真，还把本应归为 `not_mentioned` 的请求错误标黄（10-27 单日
    1069/4109 = 26% 都来自这里）。

    已知漏检面：hex6 老格式不进签发台账（`_suffix_indexable` 只收纯辅音），
    所以「裸的 hex6 占位符被模型剥了花括号」不再被识别；hex6 后缀恰好全数字的
    那一小部分（`(10/16)^6`，约 6%）连带花括号也会被 `isdigit` 判掉 —— 方向
    保守，优先消除假阳性。
    """
    try:
        if not text or not isinstance(text, str):
            return False
        for m in _LOOSE_SHAPE_RX.finditer(text):
            whole, label, suffix = m.group(0), m.group(1), m.group(2).lower()
            # 取标签部分的字母前缀做排除（`UTF_8abc` 这类代码常量）
            head = re.match(r"[a-z]+", label.lower())
            if head and head.group(0) in _LOOSE_SHAPE_DENY:
                continue
            # 新格式后缀是纯辅音、绝不含数字，全数字只可能来自工具调用 ID / 版本号
            # （`call_417868` / `gen-179315`）。hex6 老格式有约 6% 概率后缀恰好全数字
            # （`(10/16)^6`），这一小类归因会漏检——方向保守，不为它放宽判据。
            if suffix.isdigit():
                continue
            # 带花括号 = 模型明确在写占位符，端到端形态已足够，不要求台账
            if "{" in whole:
                return True
            # 裸形态：只认本机签发过的后缀
            if _issued_suffix(suffix):
                return True
        # 双花括号 + Maskit 风格标签 + 6 位小写字母，但后缀不在签发字母表
        # （`{{ORGNAME_ykhxjk}}` 含 y，2026-12-21 真机）：上面那条宽松正则的
        # 后缀类只收 hex6 / 纯辅音，认不出它；这里单独补认成「模型提了占位符」，
        # 否则状态会被错记成 `not_mentioned`。
        for m in _ODD_ALPHABET_BRACED_RX.finditer(text):
            if m.group(1).lower() in _LOOSE_SHAPE_DENY:
                continue
            if _VALID_SUFFIX_FULL_RX.match(m.group(2)):
                continue
            return True
        return False
    except Exception:
        return False


def _restore_status_of(*, masked_count=0, unresolved=0, restored_count=0,
                       placeholder_seen=False, complete=True, upstream_status=None):
    """派生 `restore_status`（细分版）。

    优先级（高 → 低）：
      `upstream_failed` > `no_sensitive_data` > `unresolved` > `response_incomplete` >
      `placeholder_rewritten` > `not_mentioned` > `restored`

    ⚠️ 顺序不是随意的：
      · `upstream_failed` 排最前：上游 4xx/5xx 时模型**根本没给出回复**，此时
        `restored=0` 既不是「模型没提占位符」也不是「引擎没干活」，而是「没有可
        还原的内容」。不单开一态就会全部落进 `not_mentioned`（2026-12-09 真机：
        agy 39 条 500/503 全被计成 `not_mentioned`，把「模型没提」这个归因指标污染了）。
        它**不是** `unresolved`：本机没有任何占位符没还原，不该计入还原失败/告警。
      · `unresolved` 必须是**唯一告警态**，所以它排在除「压根没遮」之外的最前；
      · `response_incomplete`（流断了）不能算成引擎的还原能力问题，所以排在
        「形态被改写」之前 —— 否则用户会去查规则，实际是网络断了；
      · `restored` 排最后：只要真还原过就是成功，哪怕还有别的旁证。

    为什么 `not_mentioned` 单独成一态而不是并入 `restored`：它占真机 34%，
    混进 `restored` 会让「还原率」虚高到 99%，用户无法区分「模型没提」与
    「引擎没干活」。分开之后两个数字都有意义。

    `upstream_status` 传上游 HTTP 状态码（`flow.response.status_code`）；
    缺省/非整数时按「没有上游失败信息」处理，行为与改动前完全一致。
    """
    if isinstance(upstream_status, int) and upstream_status >= 400:
        return "upstream_failed"
    if masked_count <= 0:
        return "no_sensitive_data"
    if unresolved > 0:
        return "unresolved"
    if not complete:
        return "response_incomplete"
    if restored_count > 0:
        return "restored"
    if placeholder_seen:
        return "placeholder_rewritten"
    return "not_mentioned"


# ===================== 脱敏取证缓冲（C-2）=====================
#
# 「厂商实际收到了什么」现在是看不见的：事件库只留 preview，凭据连 preview 都不存。
# 用户想核对「这条请求到底发出去的是不是占位符」只能抓包。
#
# 参照 magpie `maskrec`：**内存**留最近 N 条脱敏后的 body（不落盘、不新增原文持有）。
# 与 magpie 的差别：我们只留**脱敏后**的文本（占位符形态），不留可还原的原文对照——
# 原文仍只在 `sessions[sid]["rev"]` 里，取证端点不碰它。
_EGRESS_PREVIEW_MAX = 50
_EGRESS_PREVIEW_BODY_MAX = 8 * 1024      # 单条最多 8KB（取证用，不需要全文）
_EGRESS_PREVIEW = collections.deque(maxlen=_EGRESS_PREVIEW_MAX)


def _egress_preview_reset():
    """清空取证缓冲（**只给测试与「清空映射」动作**用）。"""
    _EGRESS_PREVIEW.clear()


def _egress_preview_add(sid, host, path, masked, labels):
    """记一条「厂商实际收到的 body」（内存、有界、不含凭据原文）。

    为什么存 `masked`（脱敏后）而不是原文：取证要回答的是「发出去的是不是占位符」，
    存原文等于再造一份明文持有面（且会被 UI 展示）。
    为什么凭据类只留占位符：占位符本身不含原文，可以安全展示。
    """
    try:
        body = str(masked or "")
        if len(body) > _EGRESS_PREVIEW_BODY_MAX:
            body = body[:_EGRESS_PREVIEW_BODY_MAX] + "…"
        _EGRESS_PREVIEW.append({
            "ts": time.time(),
            "sid": str(sid or "")[:32],
            "host": str(host or "")[:120],
            "path": str(path or "")[:200],
            "masked": body,
            "labels": sorted({str(v) for v in (labels or {}).values()})[:12],
        })
    except Exception:
        pass


def _egress_preview_list():
    """取取证缓冲（最新在后）。"""
    try:
        return list(_EGRESS_PREVIEW)
    except Exception:
        return []


def _clip_restore_dialog_req(text, limit=600):
    """RESTORE 事件里的请求对话副本截断（体积治理，见调用点注释）。

    只截 `dialog_req` 这一个**重复**字段：完整内容在配对的 MASK 事件里，
    详情弹窗按 seq 回源时能取到。截断处带明确标记，避免用户以为原文就这么短。
    永不抛异常（热路径）。
    """
    try:
        s = str(text or "")
    except Exception:
        return ""
    if len(s) <= limit:
        return s
    return s[:limit] + "…（完整内容见配对的请求事件）"


def _emit_restore_summary(flow, sid, host, method, path, source, ok=True, streamed_text=None, stream_actual="whole", stream_usage=None, prepare_only=False, dialog_tail=None):
    """记录 RESTORE 事件（流式与非流式共用）。

    stream_actual 表示引擎实际处理方式（区别于客户端请求类型 stream_mode）：
    - "stream"：responseheaders 流式接管，逐事件下发
    - "whole"：整包还原后一次性下发（黑名单上游 / stream_response 关闭 / 非 SSE）
    """
    s = _session_get(sid, {})
    masked_count = len(s.get("fwd", {}))
    restored_count = int(s.get("restored", 0) or 0)
    restored_unique = len(s.get("restored_tokens", set()) or set())
    unresolved = int(s.get("unresolved", 0) or 0)
    # 非本机签发的占位符形态字符串（客户端历史携带的外来 token / 对话里写的
    # 文档示例 / 模型自造）。与 `unresolved` 分开计数：本机无论如何都还原不了
    # 它们，算成「还原失败」只会让指标长期虚高（真机：当天 4 条里 0 条是前者）。
    foreign = int(s.get("foreign", 0) or 0)
    degraded = int(s.get("degraded", 0) or 0)
    restore_signed_skipped = int(s.get("restore_signed_skipped") or 0)
    # 还原失败归因细分（C-2）：`no_placeholder_in_response` 这个大桶必须拆开
    # （真机 34% 全在里面，混了「模型没提」「模型提了但形态坏了」「响应没走完」
    # 三种完全不同的事，用户看到只会以为引擎坏了）。判据与优先级见
    # `_restore_status_of` 的 docstring。
    resp_preview = ""
    resp_dialog = ""
    _resp_text_for_shape = ""
    try:
        # 流式接管时用回调累积的文本；非流式读 flow.response.content
        if streamed_text is not None:
            # ⚠️ 这里曾写 `streamed_text.encode("utf-8")`：为了取 800 字节预览与
            # 4000 字对话，把**整份**还原文本编码成 bytes（再被 helper decode 回来）
            # —— 纯白的 O(body)，实测 4MB 响应 109ms，而这一步跑在事件循环上
            # （流式收尾）。预览只给前缀即可；对话抽取对 SSE 放宽到 _DIALOG_SRC_MAX，
            # 否则超长首包会把真正的正文 delta 挡在截断线外（见该常量注释）。
            # JSON 整包必须给全文，截断成半个 JSON 会直接解析失败。
            resp_preview = _body_preview(streamed_text[:_PREVIEW_SRC_MAX], 800,
                                         total_len=len(streamed_text))
            _head = streamed_text[:16].lstrip()
            _dlg_src = streamed_text if _head.startswith(("{", "[")) \
                else streamed_text[:_DIALOG_SRC_MAX]
            resp_dialog = _extract_chat_dialog(_dlg_src, 4000)
            if dialog_tail:
                resp_dialog = _merge_dialog_tail(
                    resp_dialog, _extract_chat_dialog(dialog_tail, 4000))
        elif flow.response and flow.response.content:
            resp_preview = _body_preview(flow.response.content, 800)
            resp_dialog = _extract_chat_dialog(flow.response.content, 4000)
    except Exception:
        resp_preview = ""
        resp_dialog = ""
    # 归因用的响应文本：先扫预览/对话；长响应（如前段长思维链/工具调用）若 0 还原且未命中预览，
    # 扩大到前 64KB 再核验一次占位符形态，避免长回复末尾被改写占位符误归类为 not_mentioned。
    _resp_text_for_shape = resp_dialog or resp_preview
    _placeholder_seen = _response_has_placeholder_shape(_resp_text_for_shape)
    if not _placeholder_seen and restored_count == 0 and masked_count > 0:
        try:
            _ext_scan = ""
            if streamed_text is not None:
                _ext_scan = streamed_text[:65536]
            elif flow.response and flow.response.content:
                _ext_scan = flow.response.content[:65536].decode("utf-8", errors="replace")
            if _ext_scan:
                _placeholder_seen = _response_has_placeholder_shape(_ext_scan)
        except Exception:
            pass
    # `complete=False` 只在「响应确实没走完」时置位：流式收尾被中断/客户端断开。
    _resp_complete = True
    try:
        if stream_actual == "stream" and not ok:
            _resp_complete = False
        if str(s.get("stream_interrupted") or ""):
            _resp_complete = False
    except Exception:
        pass
    restore_status = _restore_status_of(
        masked_count=masked_count,
        unresolved=unresolved,
        restored_count=restored_count,
        placeholder_seen=_placeholder_seen,
        complete=_resp_complete,
        upstream_status=getattr(flow.response, "status_code", None),
    )
    # 还原后的文本可能复述模型见到的凭据原文：落库前必须清洗。
    # 两步互补：形态正则（防用户自贴的凭据）+ 本会话原文精确串（防模型裸复述值本身）。
    resp_dialog = _redact_credentials(_redact_session_credentials(resp_dialog, s))
    resp_preview = _redact_credentials(_redact_session_credentials(resp_preview, s))
    # token 用量（尽力而为）：非流式顶层 usage；流式最后带 usage 的 chunk
    usage = {}
    try:
        if stream_usage:
            # 流式路径：usage 已由 `_keep()` 逐块采集（每块只解析自己那几行），
            # **绝不再回退**到"整段文本重解析"——那是 O(留存文本 × 行数) 的重复劳动
            # （实测 256KB ≈ 10ms、4MB ≈ 158ms），而结论不会更好：采集器逐块看过
            # 每一个 chunk，它没找到就是流里确实没有。此处回退只会在收尾处
            # （事件循环上）白烧，且"文本留存上限"一改就悄悄放大。
            usage = dict(stream_usage)
        elif str(stream_actual or "").startswith("stream"):
            # 流式（含中途失败）但采集器没找到 → 流里确实没有，不回退重解析。
            # 判据必须是“引擎实际处理方式”（stream_actual），**不能**用
            # `streamed_text is not None`：整包路径也传 streamed_text（那是还原后的
            # 正文），用后者会让整包永远走本分支，`_extract_usage(body)` 成了死代码
            # —— 非流式响应的 token 用量恒为空，日 token/费用统计整体塔掉
            # （0.6.0 回归，已用真实非流式响应用例钉住）。
            usage = {}
        elif flow.response and flow.response.content:
            usage = _extract_usage(flow.response.content.decode("utf-8", errors="replace"))
    except Exception:
        usage = {}
    # RESTORE 明细：本会话脱敏过的占位符清单，标注每个是否真的被还原
    # （曾完全不带 items，前端详情弹窗永远显示「无敏感项明细」）
    items = []
    try:
        restored_tokens = s.get("restored_tokens") or set()
        # 「模型回显了但没还原」的后缀集合：让前端把这一项与「模型压根没提」分开显示。
        # 不做这一层区分时，两者都是 `restored=false`，用户把“模型没用上这个实体”（正常）
        # 误读成“又没还原”（要排查）。
        unresolved_suffixes = set(s.get("unresolved_suffixes") or ())
        seen_toks = set()
        for orig, tok in list(s.get("fwd", {}).items())[:30]:
            seen_toks.add(tok)
            m = _PLACEHOLDER_PARTS_RX.match(tok)
            lbl = s.get("labels", {}).get(orig, "")
            is_cred = is_credential(lbl)
            item = {
                "tok": tok,
                "label": lbl,
                "hash": m.group(2) if m else "",
                "length": len(orig),
                "preview": _preview(orig, lbl),
                "restored": tok in restored_tokens,
                **({"unresolved": True}
                   if (m and (m.group(2) or "").lower() in unresolved_suffixes) else {}),
            }
            # 凭据类不明文落库（与 MASK 口径一致），详情弹窗只显示打码预览
            if is_cred:
                item["cred"] = True
                item["digest"] = _cred_digest(orig)
            else:
                item["original"] = orig
            # 归因（roles）：复用会话里存的角色文本，前端据此展示真实命中位置
            try:
                role_texts = s.get("role_texts") or {}
                roles = _hit_roles_for(orig, role_texts)
                if roles:
                    item["roles"] = roles[:6]
            except Exception:
                pass
            items.append(item)
        # 补充：跨请求复用表（_RECENT_REV / _CUSTOM_WORD_REV）中还原出来的历史敏感项
        for tok in restored_tokens:
            if tok in seen_toks or len(items) >= 30:
                continue
            seen_toks.add(tok)
            rec = _RECENT_REV.get(tok) or _CUSTOM_WORD_REV.get(tok)
            if rec and len(rec) >= 2:
                orig, lbl = rec[0], rec[1]
                m = _PLACEHOLDER_PARTS_RX.match(tok)
                is_cred = is_credential(lbl)
                item = {
                    "tok": tok,
                    "label": lbl,
                    "hash": m.group(2) if m else "",
                    "length": len(orig),
                    "preview": _preview(orig, lbl),
                    "restored": True,
                    "from_history": True,
                }
                if is_cred:
                    item["cred"] = True
                    item["digest"] = _cred_digest(orig)
                else:
                    item["original"] = orig
                items.append(item)
    except Exception:
        items = []
    # 上游参数类错误（400/422）+ 请求带可疑 reasoning_effort：附加排查提示。透明代理
    # 不改请求（下游配置问题由下游修），但事件里把原因说清楚，面板一眼可见。
    # 5xx/超时不附：那是上游侧超时或故障，与思考强度取值无关（见 `_REASONING_HINT_STATUSES`）。
    hint = ""
    # A-7：RESTORE 事件的 503 一律来自上游（引擎只是把上游的状态码如实记下来）。
    # 四种 503 来源（上游 / 请求侧 fail-closed / 响应侧阻断 / 兜底占位）此前
    # 混在一个 http_status 里，用户和我们都只能靠猜——这个字段是"归因"的唯一依据。
    block_source = "upstream"
    try:
        hint = _reasoning_effort_hint_for_status(
            getattr(flow.response, "status_code", None),
            flow.metadata.get("shield_reasoning_effort"))
    except Exception:
        pass
    summary = dict(
        block_source=block_source,
        # C-2：为什么整包（content_encoding:gzip / excluded_host / non_sse）。
        # 没有降级时**不带这个键**：前端按"有键才显示"处理，不给正常请求加噪声。
        **({"stream_degraded_reason": _stream_degraded_reason(flow)}
           if _stream_degraded_reason(flow) else {}),
        host=host,
        method=method,
        path=path,
        sid=sid,
        count=masked_count,
        restored=restored_count,
        restored_unique=restored_unique,
        unresolved=unresolved,
        # 非本机签发计数：**不参与 `restore_status` 与 `success` 判定**，也不进
        # 「还原失败」告警；前端单列一行展示，明细里带上样本以便定位。
        foreign=foreign,
        # 未还原占位符样本（最多 5 条；样本本身是占位符，不含任何原文）。
        # 此前**只有扩展链路**（panel 的 /api/ext/restore）外发它，代理链路只在
        # 会话里收集 —— 面板只显示一个数字，用户无从区分「模型改写/自造占位符」
        # 与「映射过期或引擎重启导致查不到原文」，而这两种情况的处置完全不同。
        **({"unresolved_samples": [str(x)[:120] for x in (s.get("unresolved_samples") or [])][:5]}
           if s.get("unresolved_samples") else {}),
        # 外来/示例占位符样本：与 `unresolved_samples` 同源存储规则，只是来源不同
        # （后缀从未由本机签发过）。分开给前端，才能把两类在详情弹窗里分开展示。
        **({"foreign_samples": [str(x)[:120] for x in (s.get("foreign_samples") or [])][:5]}
           if s.get("foreign_samples") else {}),
        # 靠宽松兜底（模型剥了花括号）修回来的个数。
        # 这个计数一直存在于会话里，但**从没被发进事件**——注释写着「计数进
        # RESTORE 事件，让用户看得见」，实际 _emit 参数里没有它，于是
        # 「靠兜底修回来的」这件事永远查不到。0.1.14 补上。
        degraded=degraded,
        # 响应侧契约豁免计数（与 MASK 侧同名，语义按事件方向区分：
        # MASK = 请求里未扫描的块数，RESTORE = 响应里未还原的块数）。
        # 缺省不带字段，避免常态噪声（与请求侧同一做法）。
        **({"signed_blocks_skipped": restore_signed_skipped} if restore_signed_skipped else {}),
        success=bool(ok) and unresolved == 0,
        msg=hint,
        # status 兼容 SQLite 已有列/历史数据；restore_status 是前端统一读取的键
        # （曾只发 status，前端读 restore_status 全部不匹配，状态文案全是死代码）
        status=restore_status,
        restore_status=restore_status,
        placeholder_seen=_placeholder_seen,
        items=items,
        scan_scope=s.get("scan_scope") or {},  # RESTORE 归因：复用 MASK 的扫描范围
        http_status=getattr(flow.response, "status_code", None),
        transport=_transport_snapshot(flow),
        model=s.get("model") or "",
        upstream=s.get("upstream_name") or "",
        dialog=resp_dialog,
        # 用户消息（MASK 阶段存入会话）：回复日志弹窗同时展示用户发送的内容。
        # MASK 阶段已过形态清洗，这里再过一遍本会话原文精确串（纵深防御，代价一次替换）。
        #
        # ⚠️ 长度上限（2026-12-14 体积治理）：`dialog_req` 是 MASK 事件 `dialog` 的
        # **重复副本**，占 RESTORE payload 28%（真机均值 3057B/条，仅次于 items）。
        # 详情弹窗按 seq 回源时可以合并兄弟事件，所以这里只留开头一段做上下文提示，
        # 完整内容仍在同 sid 的 MASK 事件里 —— 不丢证据，只去掉重复的那一份。
        dialog_req=_clip_restore_dialog_req(
            _redact_session_credentials(s.get("req_dialog") or "", s)),
        resp_preview=resp_preview,
        usage=usage or None,
        stream_mode=s.get("stream_mode") or "non_stream",
        stream_actual=stream_actual,
        # 耗时（毫秒）：mask_ms=脱敏管线；upstream_ms=请求到响应总耗时
        # （首字节/整包完成）；first_byte_ms=流式首字节（整包=upstream_ms）
        # 用 perf_counter 基准（req_t0）算，μs 精度
        mask_ms=round(float(s.get("mask_ms") or 0), 1),
        upstream_ms=round((time.perf_counter() - float(s.get("req_t0") or time.perf_counter())) * 1000, 1),
        first_byte_ms=round(float(s.get("first_byte_ms") or 0), 1),
        # 语义识别降级（本轮有空叶子没走 NER）：与 MASK 事件同源，从会话带过来。
        # 两边都得有 —— 详情弹窗回源的是 RESTORE，只挂 MASK 等于弹窗里看不到降级。
        # 置位判据与 MASK 侧一致（只认 degraded 类），否则两条事件的黄色警告会对不上。
        **({"ner_truncated": True, "ner_skip_reasons": s.get("ner_skips")}
           if inspection.degraded_reasons(s.get("ner_skips")) else {}),
        # 治理器派生字段（与 MASK 同源，从会话带过来）：详情弹窗回源的正是本条 RESTORE，
        # 不带就永远渲染不出来（前端 EventDetailDialog 读 event.ner_global_throttled）。
        **{k: v for k, v in (s.get("ner_metrics") or {}).items() if k in _NER_EVENT_METRICS},
        # @guard G503 图片打码从会话带过来：详情弹窗回源本条 RESTORE，
        # 只挂 MASK 的话「图片几张 / 有没有整图遮盖 / 图片占了多久」在弹窗里全缺失。
        **({"vision_masked": int(s.get("vision_masked") or 0)}
           if s.get("vision_masked") else {}),
        **({"vision_covered": int(s.get("vision_covered") or 0)}
           if s.get("vision_covered") else {}),
        **({"vision_degraded_tiles": int(s.get("vision_degraded_tiles") or 0)}
           if s.get("vision_degraded_tiles") else {}),
        **({"vision_placeholder": int(s.get("vision_placeholder") or 0)}
           if s.get("vision_placeholder") else {}),
        **({"vision_ms": round(float(s.get("vision_ms") or 0), 1)}
           if s.get("vision_ms") else {}),
        **source,
    )
    if prepare_only:
        return summary
    _emit("RESTORE", **summary)


def _raw_stream_passthrough(data: bytes):
    """过滤关闭（FILTER_ENABLED=False）时的流式接管：chunk 原样透传。

    无会话可查、无占位符可还原（请求本来就没脱敏），接管只为把「整包缓冲」
    变成「逐块下发」，保住客户端的打字机效果（此前过滤关闭时 SSE 首字节
    延迟 = 整段生成时长，与脱敏路径/PT 兜底行为不一致，审计 P2）。
    末块 b"" 走 mitmproxy 的 ResponseEndOfMessage 分支（那里会过滤成 []）。
    """
    return data


def responseheaders(flow: http.HTTPFlow):
    """对 SSE 启用逐块还原转发；非 SSE 保持原有整包路径。

    mitmproxy 12 会在响应头阶段安装 stream 回调，随后按 bytes 块调用，
    消息结束时再传入 b""。_sse_stream_factory 在流末完成 RESTORE、审计、
    响应扫描和会话清理；关闭 stream_response 时自然回退到 response()。
    """
    if flow.metadata.get("shield_local_response"):
        return
    _transport_event("responseheaders", flow)
    flow.metadata["transport"] = _safe_transport_snapshot(flow)
    if not STREAM_RESPONSE:
        return
    sid = flow.metadata.get("session_id")
    if not sid and (getattr(flow.request, "method", "") or "") == "GET":
        sid = _poll_sid_for_flow(flow)
        if sid:
            flow.metadata["session_id"] = sid
            flow.metadata["shield_poll_response"] = True
    if not sid:
        # 过滤关闭的流量没有 session_id，但流式接管同样应该生效（纯透传）。
        # 前提是请求侧已声明 identity（见 request() 的 filter_off 分支），
        # 压缩响应在这里退回整包路径并留痕，与脱敏路径同款降级。
        if flow.metadata.get("shield_filter_off") and flow.response:
            headers0 = flow.response.headers
            ct0 = (headers0.get("content-type", "") or "").lower()
            framing0 = ("ndjson" if _is_ndjson_ct(ct0)
                        else ("sse" if "text/event-stream" in ct0 else None))
            if framing0:
                enc0 = (headers0.get("content-encoding", "") or "").lower().strip()
                if enc0 and enc0 != "identity":
                    _log(f"[stream] 过滤关闭但上游返回 content-encoding={enc0}，退回整包路径（失去流式）")
                    _note_stream_degraded(flow, "content_encoding:" + enc0)
                    return
                headers0.pop("content-length", None)
                flow.response.stream = _raw_stream_passthrough
        return
    if flow.metadata.get("shield_streamed") or not flow.response:
        return
    # 4xx/5xx 错误响应（如 :streamGenerateContent 返回 400 裸 JSON 错误体却带 text/event-stream 头）
    # 交回 response() 整包还原，防止错误文本里的 \n\n 被切帧拆碎或跳过还原。
    try:
        if int(getattr(flow.response, "status_code", 200) or 200) >= 400:
            return
    except Exception:
        pass
    headers = flow.response.headers
    content_type = (headers.get("content-type", "") or "").lower()
    if _is_ndjson_ct(content_type):
        framing = "ndjson"
    elif "text/event-stream" in content_type:
        framing = "sse"
    else:
        # 响应不是 SSE/NDJSON。**只有请求侧明确要了流式**才算降级：普通非流式请求
        # 走整包路径是设计如此，给每个 JSON 响应挂一条"降级"只会把真降级淹掉。
        if flow.metadata.get("shield_stream_requested"):
            _note_stream_degraded(flow, "non_sse")
        return
    host = _upstream_host_of(flow)
    path = flow.request.path
    emit_path = flow.metadata.get("shield_orig_path") or path
    method = getattr(flow.request, "method", "") or ""
    source = _session_get(sid, {}).get("source", {})
    # 压缩体在 responseheaders 阶段仍是压缩字节，无法按事件解析；
    # 交回 response() 的整包路径，让 mitmproxy 先完成解压。
    content_encoding = (headers.get("content-encoding", "") or "").lower().strip()
    if content_encoding and content_encoding != "identity":
        # request() 已对流式请求声明 identity，走到这里说明上游无视了该头。
        # 静默退化会让「面板显示流式、客户端实际卡整段」无法归因，必须留痕。
        _log(f"[stream] {host} 返回 content-encoding={content_encoding}，退回整包路径（失去流式）")
        _note_stream_degraded(flow, "content_encoding:" + content_encoding)
        return
    if host in STREAM_EXCLUDE_HOSTS:
        # 用户显式排除的上游：保持整包路径。这条**必须记**——用户在设置页加了黑名单
        # 之后"流式不见了"，唯一的解释来源就是这里（否则只能靠翻配置回忆起自己加过）。
        _note_stream_degraded(flow, "excluded_host")
        return
    _log(f"[LLM Shield] {framing.upper()} stream hook: {method} {host}{path.split('?')[0]} ct={content_type[:60]}")
    # 转换后长度不再等于上游 Content-Length；移除后由 mitmproxy 使用分块传输。
    headers.pop("content-length", None)
    flow.metadata["shield_streamed"] = True
    flow.response.stream = _sse_stream_factory(
        flow, sid, host, method, emit_path.split("?")[0], source, framing=framing
    )


def _stream_degraded_reason(flow):
    """读取「本该流式、实际整包」的原因；没有/读不到都返回 ""。

    防御式读取是必须的：`_emit_restore_summary` 会被无 `metadata` 的对象调用
    （测试里的 mock flow、以及历史上直接构造的 SimpleNamespace），直接
    `flow.metadata.get(...)` 会把"没有降级"变成 AttributeError —— 即
    **新增一个只在特定 flow 形态下炸的崩溃点**，而它恰好在响应收尾路径上。
    """
    try:
        return str(flow.metadata.get("shield_stream_degraded") or "")
    except Exception:
        return ""


def _note_stream_degraded(flow, reason):
    """记一次「本该流式、实际整包」的降级原因（C-2）。

    只写 metadata、不在这里发事件：真正的事件在 RESTORE 时统一发（那时才有 sid/
    会话计数），避免同一个请求因为降级多发一条半成品事件。
    """
    try:
        flow.metadata["shield_stream_degraded"] = str(reason)[:60]
    except Exception:
        pass


def _restore_json_body(raw, sid, host, method, path, content_type="", client_fp="",
                       poll_path=""):
    """整包 JSON 还原（纯函数，A-3：由 aux 线程调用，返回新字节）。

    返回 None 表示"不还原"（体积超限等），调用方保持原文并已留痕。
    `client_fp` 是登记轮询映射时的来源指纹（见 `_poll_client_fp`）。
    """
    # 体积闸（与请求侧 _MAX_REQUEST_BODY 对齐）：见该常量的注释。超限时**不还原**
    # 但必须留痕——否则用户看到裸占位符会以为是引擎坏了，而事件页毫无线索。
    if len(raw) > _MAX_RESPONSE_RESTORE_BODY:
        _emit_skip(
            host=host, method=method, path=path,
            reason="response_too_large",
            content_type=content_type or "",
            force=True,
        )
        return None
    body = json.loads(raw)
    _register_poll_ids(body, sid, poll_path or path, client_fp=client_fp)
    body = _restore_tree(body, sid)
    return json.dumps(body, ensure_ascii=False).encode("utf-8")


def _restore_sse_body(raw, sid):
    """整包 SSE 还原（纯函数）：流式接管失败时的回退路径，以及单测用。"""
    text = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
    blocks = text.split("\n\n")
    out = [_restore_sse_event(b, sid) for b in blocks]
    body = "\n\n".join(out)
    tail = _flush_pending(sid)  # 流末仍有半截占位符：补一条事件，不能吞字
    if tail:
        body = body.rstrip("\n") + "\n\n" + tail
    return body.encode("utf-8")


def _handle_json(flow, sid):
    """薄包装（保留给单测与其他调用点）：纯函数 + 回写。"""
    raw = flow.response.content or b""
    orig_path = flow.metadata.get("shield_orig_path") or flow.request.path
    req_path = getattr(flow.request, "path", "") or ""
    poll_path = orig_path if _is_pollable_path(orig_path) else (req_path or orig_path)
    out = _restore_json_body(raw, sid, _upstream_host_of(flow),
                             getattr(flow.request, "method", "") or "",
                             orig_path,
                             flow.response.headers.get("content-type", "") or "",
                             client_fp=_poll_client_fp(flow),
                             poll_path=poll_path)
    if out is not None:
        flow.response.content = out


def _handle_sse(flow, sid):
    flow.response.content = _restore_sse_body(flow.response.content or b"", sid)




def _parse_rule_actions(raw):
    """解析 `rule_actions`：`{LABEL: "mask"|"warn"|"block"}`，非法项丢弃。

    丢弃而不是整份作废：配置里混进一个拼错的键名，不该让用户其它三态设置全丢。
    丢弃后 `_rule_action()` 会回退 `mask`（保守方向：宁可按原行为遮，不能静默放行）。
    """
    out = {}
    if not isinstance(raw, dict):
        return out
    for k, v in raw.items():
        key = str(k or "").strip().upper()
        act = str(v or "").strip().lower()
        if key in DEFAULT_BUILTIN_RULES and act in ("mask", "warn", "block"):
            out[key] = act
    return out


def _parse_allow_values(raw):
    """解析 `allow_values`：整值白名单，去空白、去重（大小写折叠）、有界。

    上限参照 magpie `settings/masking.go`：200 条 × 256 字符。无界白名单等于
    无界误检面，而且每条都要在热路径上比对。
    """
    out = set()
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        # 只收字符串（与 panel 侧同口径）：`str(None)` → `"None"` 会让白名单
        # 凭空多出一个 `None` 值。
        if not isinstance(item, str):
            continue
        v = item.strip()
        if not v or len(v) > ALLOW_VALUE_MAX_LEN:
            continue
        if len(out) >= ALLOW_VALUES_MAX:
            break
        out.add(v.lower())
    return out


def _read_settings():
    """从 config.json 解析设置，返回 dict 或 None（文件缺失/解析失败）。"""
    cfg_path = _DATA_ROOT / "config.json"
    if not cfg_path.exists():
        return None
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as e:
        _log(f"[LLM Shield] config parse failed: {e}")
        return None
    cw = {}
    disabled_labels = set()
    word_disabled = {}
    sens = cfg.get("sensitive")
    if isinstance(sens, dict):
        for label, words in sens.items():
            label = str(label or "").strip()
            if not label:
                continue
            # 兼容两种结构：
            # 1) {"地域": ["重庆", ...]}
            # 2) {"地域": {"enabled": false, "words": ["重庆"], "disabled_words": []}}
            if isinstance(words, dict):
                enabled = bool(words.get("enabled", True))
                if not enabled:
                    disabled_labels.add(label)
                word_list = words.get("words") or []
                dis_words = set()
                for w in words.get("disabled_words") or []:
                    w = str(w or "").strip()
                    if w:
                        dis_words.add(w)
                if dis_words:
                    word_disabled[label] = dis_words
            else:
                word_list = words or []
            for w in word_list:
                w = str(w or "").strip()
                if w:
                    cw[w] = label
    # 额外：sensitive_disabled 列表（仅组名）
    for lab in cfg.get("sensitive_disabled") or []:
        lab = str(lab or "").strip()
        if lab:
            disabled_labels.add(lab)
    # 顶层词级禁用 sensitive_word_disabled（panel.normalize_config 的标准结构：
    # {label: [word]}，UI「禁用词」写入这里；曾只解析 sensitive 内嵌 dict 的
    # disabled_words，顶层字段被忽略导致禁用词持续命中——SHIELD-WORD-DISABLE-001）
    raw_word_disabled = cfg.get("sensitive_word_disabled")
    if isinstance(raw_word_disabled, dict):
        for lab, ws in raw_word_disabled.items():
            lab = str(lab or "").strip()
            if not lab:
                continue
            wset = word_disabled.setdefault(lab, set())
            for w in ws or []:
                w = str(w or "").strip()
                if w:
                    wset.add(w)
    flat = cfg.get("custom_words")
    if isinstance(flat, dict):
        for w, l in flat.items():
            cw.setdefault(str(w), str(l))
    prefixes = []
    raw_sp = cfg.get("secret_prefixes")
    raw_sp = DEFAULT_SECRET_PREFIXES if raw_sp is None else raw_sp
    for p in raw_sp:
        p = str(p or "").strip()
        if p:
            prefixes.append(p)
    # 内置规则开关
    builtin = dict(DEFAULT_BUILTIN_RULES)
    raw_builtin = cfg.get("builtin_rules")
    if isinstance(raw_builtin, dict):
        for k, v in raw_builtin.items():
            k = str(k or "").strip().upper()
            if k in builtin:
                builtin[k] = bool(v)
    # 反向代理 upstream 路由表
    has_upstreams = "upstreams" in cfg and cfg.get("upstreams") is not None
    ups = []
    raw_ups = cfg.get("upstreams")
    if isinstance(raw_ups, list):
        seen_names = set()
        seen_base = set()
        seen_port = set()
        for u in raw_ups:
            if not isinstance(u, dict):
                continue
            name = str(u.get("name") or "").strip()
            base = str(u.get("base_path") or "").strip()
            target = str(u.get("target") or "").strip()
            if not name or not target:
                continue
            name_key = name.lower()
            if name_key in seen_names:
                continue
            seen_names.add(name_key)

            slug = re.sub(r"[^A-Za-z0-9_\-]", "", name.replace(" ", "_")).lower()[:40]
            slug = re.sub(r"_+", "_", slug).strip("_")
            if not base or not re.fullmatch(r"/[A-Za-z0-9_\-/]{1,60}", base):
                base = "/" + (slug or f"up_{len(ups) + 1}")
            if not base.startswith("/"):
                base = "/" + base
            candidate_base = base
            idx = 2
            while candidate_base in seen_base:
                candidate_base = f"{base}_{idx}"
                idx += 1
            base = candidate_base
            seen_base.add(base)

            port = int(u.get("port") or 0)
            if port == 0:
                port = 18701 + len(ups)
            if port < 1024 or port > 65535 or port in seen_port:
                port = 18701 + len(ups)
                while port in seen_port:
                    port += 1
            seen_port.add(port)

            paths = u.get("paths") or DEFAULT_PATHS
            if not isinstance(paths, list):
                paths = DEFAULT_PATHS

            extra_headers = {}
            raw_extra = u.get("extra_headers")
            if isinstance(raw_extra, dict):
                for k, v in raw_extra.items():
                    kk = str(k or "").strip()
                    if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", kk):
                        continue
                    vv = str(v or "")
                    if len(vv) > 2048:
                        continue
                    extra_headers[kk] = vv

            # takeover 必须在这里显式取出来。面板 `normalize_config` 一直存着它，而
            # 引擎读侧原先不取 → `up.get("takeover")` 恒 False → 整个 C1 是个哑开关，
            # 且「config.json → _read_settings() → UPSTREAMS」这条链当时零覆盖
            # （2026-10-10 审计查明；锁它的是 tests/test_c1_config_chain.py）。
            # 布尔判据统一用 `shield_defaults.is_true`：手改配置里的 "false" 不能读成开启。
            ups.append({"name": name, "base_path": base, "port": port, "target": target,
                        "paths": list(paths), "use_proxy": is_true(u.get("use_proxy")),
                        "takeover": is_true(u.get("takeover")),
                        "extra_headers": extra_headers,
                        **({"connection_policy": u["connection_policy"]} if "connection_policy" in u else {})})
    if not ups and not has_upstreams:
        ups = list(DEFAULT_UPSTREAMS)
    # 出口代理：enabled 关闭时直接置 None，省得 request() 每次都判两个字段。
    # 地址非法同样返回 None（panel 侧 normalize_config 已给过 warning）。
    egress_cfg = cfg.get("egress_proxy")
    egress = None
    if isinstance(egress_cfg, dict) and egress_cfg.get("enabled"):
        egress = parse_egress_proxy(egress_cfg.get("url"))
    capture_mode = str(cfg.get("capture_mode") or "reverse").strip().lower()
    if capture_mode not in {"reverse", "explicit", "local"}:
        capture_mode = "reverse"
    if _SUBSCRIPTION_SIDECAR:
        capture_mode = "explicit"
        egress = None  # the isolated mitmdump upstream mode owns this egress
    # 2.0 审计配置
    audit_cfg = cfg.get("audit") or {}
    if not isinstance(audit_cfg, dict):
        audit_cfg = {}
    audit_signals_cfg = audit_cfg.get("signals") or {}
    if not isinstance(audit_signals_cfg, dict):
        audit_signals_cfg = {}
    return {
        "domains": cfg.get("target_domains") or DEFAULT_DOMAINS,
        "disabled": set(cfg.get("domains_disabled") or []),
        "paths": cfg.get("api_paths") or DEFAULT_PATHS,
        "words": cw,
        "sensitive_disabled": disabled_labels,
        "sensitive_word_disabled": word_disabled,
        # 用户显式标记为「凭据类」的自定义分类名。凭据判定要认它，
        # 否则中文分类里的密钥会以原文落库（见 credential_labels.is_credential）。
        "credential_categories": list(cfg.get("credential_categories") or []),
        "builtin_rules": builtin,
        "prefixes": prefixes,
        "ttl": int(cfg.get("session_ttl") or DEFAULT_TTL),
        "debug": bool(cfg.get("debug")),
        "diagnostic_unmatched": bool(cfg.get("diagnostic_unmatched")),
        "upstreams": ups,
        "egress_proxy": egress,
        "capture_mode": capture_mode,
        "filter_enabled": cfg.get("filter_enabled", True),
        # ⚠️ 两层「fail_closed」不要混读（缺陷 D2）：
        #   · 本条：**脱敏主线**的请求级熔断（默认 true）——脱敏管线自身异常时宁可 503
        #     也不放明文出网，是「绝不满放」那条安全红线。
        #   · "audit_fail_closed"（本函数下方几行）：**审计**的响应级熔断（默认 false）——
        #     仅把已污染的响应换成 503，不改写任何配置。
        # 同名不同层，前端文案已分别标注「脱敏失败熔断（请求级）」与「审计阻断（响应级）」。
        "fail_closed": bool(cfg.get("fail_closed", True)),
        # 敏感词统计是否记录明文（默认开——打码 preview 排出来的榜没有信息量）
        "record_plaintext_words": bool(cfg.get("record_plaintext_words", True)),
        # 日志写入模式（summary/detailed）。曾漏返回该键：_maybe_reload 里
        # `set_log_mode(None)` 每次热重载都把模式重置成 detailed，用户选了「最小记录」
        # 引擎写的事件仍带 items[].original 原文（2026-11-01 实测，v0.8.0 起即如此）。
        # 缺键的老配置与面板 `_normalize_log_mode(present=False)` 同口径：保持 detailed。
        "log_mode": cfg.get("log_mode") if "log_mode" in cfg else "detailed",
        "response_scan": bool(cfg.get("response_scan", True)),
        "stream_response": bool(cfg.get("stream_response", True)),
        # 缺该键 = 老配置（该特性之前的版本）→ 上层回落默认黑名单；
        # 键存在但为空 = 用户在面板里显式清空 → 必须原样生效（返回空集，不是 None）。
        "stream_exclude_hosts": (
            {h.strip().lower() for h in (cfg.get("stream_exclude_hosts") or [])
             if isinstance(h, str) and h.strip()}
            if "stream_exclude_hosts" in cfg else None
        ),
        "audit_enabled": bool(audit_cfg.get("enabled", True)),
        "audit_passive": bool(audit_cfg.get("passive", True)),
        "audit_active_probes": bool(audit_cfg.get("active_probes", False)),
        "audit_severity_floor": str(audit_cfg.get("severity_floor") or "MEDIUM").upper(),
        "audit_fail_closed": bool(audit_cfg.get("fail_closed", False)),
        "audit_signals": {
            k: bool(audit_signals_cfg.get(k, dflt))
            for k, dflt in DEFAULT_AUDIT_SIGNALS.items()
        },
        # A-1：审计扫描窗口 / 体积闸 / 时间预算。上限锁在旧的 `_SCAN_BODY_MAX`
        # 上——用户可以把窗口调回 512KB（回到 0.5.0 的覆盖范围），但不许超过，
        # 因为再往上就是本次故障里被线性放大的那段成本。
        "audit_scan_max": _clamp_int(
            audit_cfg.get("scan_max", _ENV_AUDIT_SCAN_MAX), AUDIT_SCAN_MAX,
            16 * 1024, _SCAN_BODY_MAX),
        "audit_parse_max": _clamp_int(
            audit_cfg.get("parse_max", _ENV_AUDIT_PARSE_MAX), AUDIT_PARSE_MAX,
            64 * 1024, _MAX_RESPONSE_RESTORE_BODY),
        "audit_time_budget": _clamp_float(
            audit_cfg.get("time_budget_ms", _ENV_AUDIT_TIME_BUDGET * 1000.0) / 1000.0
            if audit_cfg.get("time_budget_ms") is not None else _ENV_AUDIT_TIME_BUDGET,
            AUDIT_TIME_BUDGET_S, 0.01, 5.0),
        "ner_enabled": bool(cfg.get("ner_enabled", False)),
        # 语义识别后端（builtin / astrlink）。必须在**引擎**侧读取并在
        # `_maybe_reload` 里发布：面板进程切换只改了它自己那份模块状态，
        # 不做这一步的话真正跑脱敏的引擎仍用内置模型（切了等于没切）。
        "ner_backend": str(cfg.get("ner_backend") or "builtin").strip().lower(),
        # 图片 OCR 脱敏（多模态）：代理链路与扩展链路共用**一个**开关。
        # `ext_multimodal_vision` 是 2026-10-31 改名前的键，保留读取以免老配置失效。
        "multimodal_vision": bool(cfg.get("multimodal_vision",
                                         cfg.get("ext_multimodal_vision", False))),
        # 本机 OCR 端点（空 = 内置默认）。环境变量 MASKIT_OCR_ENDPOINT 优先，
        # 环回校验在 visual_redactor.ocr_endpoint 里（唯一的判据）
        "ocr_endpoint": str(cfg.get("ocr_endpoint") or "").strip(),
        # 是否允许非环回 OCR 端点（默认关；发给 OCR 的是未脱敏原图）
        "ocr_allow_remote": bool(cfg.get("ocr_allow_remote", False)),
        "ocr_engine": str(cfg.get("ocr_engine") or "auto").strip().lower(),
        "ocr_idle_release_s": cfg.get("ocr_idle_release_s", 600),
        "ner_idle_release_s": cfg.get("ner_idle_release_s", 300),
        "ner_warmup_on_start": bool(cfg.get("ner_warmup_on_start", False)),
        # 图片降级方式（2026-12-15）：tile / whole / placeholder / block。
        # 老配置只有 `vision_cover_on_scan_fail`：true 时映射 whole，升级不改行为。
        "vision_cover_mode": _norm_vision_cover_mode(
            cfg.get("vision_cover_mode"),
            legacy_whole=bool(cfg.get("vision_cover_on_scan_fail", False))),
        # 单片硬超时（秒）。0/缺失 → visual_redactor 用 ocr_engine 内置 15s。
        "vision_tile_timeout_s": _norm_vision_tile_timeout(
            cfg.get("vision_tile_timeout_s")),
        "vision_cover_on_scan_fail": bool(cfg.get("vision_cover_on_scan_fail", False)),
        # 单请求语义识别预算上限（秒）。默认 10s（见 `_NER_REQ_BUDGET_MAX_DEFAULT_S`
        # 的注释）；环境变量 MASKIT_NER_REQ_BUDGET_S 存在时硬覆盖，配置不生效。
        # 必须在这里读取、在 `_maybe_reload` 里发布：只写成模块常量的话，面板改了
        # 要等进程重启才生效，而“改完没反应”在用户侧就是一个 bug。
        "ner_req_budget_s": _norm_ner_req_budget(cfg.get("ner_req_budget_s")),
        # 严格模式（UI「语义检测必须完整」）：本轮出现 degraded 类原因就 503 阻断。
        #
        # 这个键**必须**由本函数交出去：`_maybe_reload` 只认这里返回的字典，
        # `configure()` 是 `transparent.py` 里唯一的读者（`s.get("ner_require_complete")`）。
        # 2026-12-14 真机复盘：面板上开关是开的、config.json 里也是 true，但本函数
        # 漏返回该键 → `NER_REQUIRE_COMPLETE` 恒为 False，事件库里 336 条带
        # `budget_exhausted` / `deadline` 的降级请求一条都没被拦（0 条
        # `semantic_incomplete`）。与 `sensitive_word_whole` / `log_mode` 是同一类断链：
        # 「开关写了，没人读」——单测只测模块默认值时永远发现不了。
        "ner_require_complete": bool(cfg.get("ner_require_complete", False)),
        # 自定义姓名字段标签词（U5）：交给 `zh_names` 的模块级词表。
        # 在这里**读取并归一化**（而不是每个叶子现算）：热重载一次即可，
        # 与 `ner_req_budget_s` 同一时机，改完立刻生效。
        "ner_context_words": _norm_ner_context_words(cfg.get("ner_context_words")),
        # 命令拦截（W2-3）：解析 + 编译在 _read_settings 里做（热重载时一次），
        # 而不是每个 chunk 都编译。非法条目在此丢弃并记日志。
        "command_block": _parse_command_block(cfg.get("command_block")),
        # 整词匹配词表：UI「整词匹配」开关写入 config.sensitive_word_whole。
        # 曾漏返回该键，_maybe_reload 读到 None 后回落空集，开关全程无效。
        "sensitive_word_whole": {
            str(w).strip() for w in (cfg.get("sensitive_word_whole") or []) if str(w).strip()
        },
        # per-kind 三态（B-4）：`{LABEL: "mask"|"warn"|"block"}`，缺省 mask。
        # 非法取值**丢弃并回退 mask**，不让配置写错把规则静默关掉。
        "rule_actions": _parse_rule_actions(cfg.get("rule_actions")),
        # 值级白名单（B-4）：整值精确匹配、大小写不敏感、有上限。
        "allow_values": _parse_allow_values(cfg.get("allow_values")),
        # 官方订阅通道配置快照
        "subscription_proxy": normalize_subscription_proxy_config(cfg.get("subscription_proxy")),
    }


_cfg_mtime = [0.0]
_RELOAD_LOCK = threading.RLock()


def _maybe_reload(force=False):
    """热重载：config.json mtime 变了就刷新内存设置。每个请求调用，加锁防 Flask 多线程并发竞态。"""
    with _RELOAD_LOCK:
        global TARGET_DOMAINS, API_PATHS, CUSTOM_WORDS, SESSION_TTL, DEBUG, DIAGNOSTIC_UNMATCHED, DOMAINS_DISABLED, SECRET_PREFIXES, UPSTREAMS, CAPTURE_MODE, FILTER_ENABLED
        global AUDIT_ENABLED, AUDIT_PASSIVE, AUDIT_ACTIVE_PROBES, AUDIT_SEVERITY_FLOOR, AUDIT_SIGNALS
        global AUDIT_SCAN_MAX, AUDIT_PARSE_MAX, AUDIT_TIME_BUDGET_S, _ENV_AUDIT_SCAN_MAX, _ENV_AUDIT_PARSE_MAX, _ENV_AUDIT_TIME_BUDGET
        global FAIL_CLOSED, RESPONSE_SCAN, STREAM_RESPONSE, STREAM_EXCLUDE_HOSTS
        global SENSITIVE_DISABLED, SENSITIVE_WORD_DISABLED, SENSITIVE_WORD_WHOLE, BUILTIN_RULES, EGRESS_PROXY
        global RULE_ACTIONS, ALLOW_VALUES, SUBSCRIPTION_PROXY, _SUBSCRIPTION_EVER_ENABLED
        global COMMAND_BLOCK, _EXTRA_HEADER_SKIP_WARNED, _CUSTOM_WORD_RX_CACHE
        # 跨进程信号（清空内存映射）必须在 config mtime 的**提前返回之前**检查：
        # 它不依赖配置文件是否变过。读盘已由 event_store 做 5s 节流，热路径只是一次
        # 缓存查找，不新增 syscall。
        _maybe_apply_mapping_reset()
        # NER 后端自愈：已选中但模型尚未下载时，`set_backend` 会回退到上一个可用后端。
        # 用户随后点「下载模型」并不会改 config.json（mtime 不动），不补这一步就要
        # 重启引擎才生效。只在存在回退时碰模块，且全程不 import（模块未加载时跳过）。
        _ne = sys.modules.get("ner_engine")
        if _ne is not None and getattr(_ne, "_BACKEND_FALLBACK", ""):
            try:
                _ne.set_backend(getattr(_ne, "_REQUESTED_BACKEND", "builtin"))
            except Exception:
                pass
        try:
            mt = _DATA_ROOT.joinpath("config.json").stat().st_mtime
        except Exception:
            return
        if not force and mt == _cfg_mtime[0]:
            return
        _cfg_mtime[0] = mt
        s = _read_settings()
        if not s:
            return
        TARGET_DOMAINS = s["domains"]
        DOMAINS_DISABLED = s["disabled"]
        API_PATHS = s["paths"]
        SECRET_PREFIXES = s["prefixes"]
        SESSION_TTL = s["ttl"]
        DEBUG = s["debug"]
        DIAGNOSTIC_UNMATCHED = s["diagnostic_unmatched"]
        # 整表换对象，不做就地 clear/update：就地重建的中间态里词表是**空的或半填充**
        # 的，而 `_custom_words_sorted()` 一见内容变化就会把当时的 `CUSTOM_WORDS` 发布
        # 成当前词表 —— 于是并发那一轮少脱敏用户自定义词，明文直接上行。
        # 换成整体赋值后，读者只会看到上一代或新一代。
        CUSTOM_WORDS = dict(s["words"])
        # 配置变更后允许对注入请求头的占位符/空值重新告警一次（用户改了配置就该重新提醒）
        _EXTRA_HEADER_SKIP_WARNED = set()
        SENSITIVE_DISABLED = set(s.get("sensitive_disabled") or set())
        SENSITIVE_WORD_DISABLED = {
            k: set(v) for k, v in (s.get("sensitive_word_disabled") or {}).items()
        }
        SENSITIVE_WORD_WHOLE = set(s.get("sensitive_word_whole") or set())
        # 三态与值级白名单：整表换对象发布（与 BUILTIN_RULES 同一口径，
        # 读者只会看到上一代或新一代，不会看到半填充的中间态）。
        RULE_ACTIONS = dict(s.get("rule_actions") or {})
        ALLOW_VALUES = set(s.get("allow_values") or set())
        # 凭据分类判定：与面板进程同一份集合。漏同步 = 中文分类里的密钥明文落库。
        try:
            set_credential_categories(s.get("credential_categories"))
        except Exception:
            pass
        # 永久映射的重建必须排在禁用集赋值**之后**：_sync_custom_word_mappings 用
        # SENSITIVE_DISABLED / SENSITIVE_WORD_DISABLED 判断哪些词仍启用，放在前面会
        # 永远按上一代配置计算（禁用词要等第二次改配置才被清掉）。
        _refresh_custom_words_sorted()
        _CUSTOM_WORD_RX_CACHE = {}
        # 词表换代：上一代的问题登记作废（新词表会在下次构建计划时重新评估）；
        # 计划缓存的键已含词表内容，本来就会自行失效，显式置空只为可读性。
        _CUSTOM_COMBINED_CACHE["plan"] = None
        _clear_word_table_issues()
        # 三态动作 / 值白名单 / 规则开关 / 敏感标签禁用都直接改变脱敏输出，但它们
        # 不进 `_leaf_cache_gen()`（那里只放对象身份，无法区分「内容变了」）。配置
        # 真的变了就在这里统一换代：旧结果在下次查找时整体作废。漏这一步，扩大
        # 命中面之后会静默沿用旧策略 —— 例如把某标签从 mask 改成 warn，历史叶子
        # 仍被遮住，用户在面板上改了却看不到任何效果。
        _leaf_cache_bump()
        # `_KNOWN_NEW` / `_CONFIRMED` 建立在「这套覆盖项下该值确实敏感」之上，
        # 配置换代时一并作废（与叶子缓存同一时机）。
        _known_transient_reset()

        br = dict(DEFAULT_BUILTIN_RULES)
        raw_br = s.get("builtin_rules") or {}
        # 旧配置 IP 键迁移（与 panel.normalize_config 一致）：IP 拆 IP_PRIVATE/IP_INTERNAL
        if "IP" in raw_br and "IP_PRIVATE" not in raw_br:
            raw_br = dict(raw_br)
            raw_br["IP_PRIVATE"] = bool(raw_br.get("IP"))
            raw_br["IP_INTERNAL"] = False
        br.update(raw_br)
        # 构建完成后一次性发布：原地 update 会让读者看到「默认值已覆盖、用户开关未生效」
        # 的中间态（用户刚禁用的规则会短暂重新生效）。
        BUILTIN_RULES = br
        AUDIT_ENABLED = s["audit_enabled"]
        AUDIT_PASSIVE = s["audit_passive"]
        AUDIT_ACTIVE_PROBES = s["audit_active_probes"]
        AUDIT_SEVERITY_FLOOR = s["audit_severity_floor"]
        global AUDIT_FAIL_CLOSED
        AUDIT_FAIL_CLOSED = bool(s.get("audit_fail_closed", False))
        AUDIT_SIGNALS = s["audit_signals"]
        # A-1 预算：配置换代必须让缓存指纹同步换代（指纹含这两个值），
        # 否则改了窗口大小还会拿到按旧窗口算出来的结论。
        AUDIT_SCAN_MAX = int(s.get("audit_scan_max") or AUDIT_SCAN_MAX)
        AUDIT_PARSE_MAX = int(s.get("audit_parse_max") or AUDIT_PARSE_MAX)
        AUDIT_TIME_BUDGET_S = float(s.get("audit_time_budget") or AUDIT_TIME_BUDGET_S)
        # 命令拦截：整段替换（含编译好的正则）——不能就地改，否则已停用的条目
        # 会在下一轮热重载里「复活」（_parse_command_block 每次返回全新结构）
        COMMAND_BLOCK = s.get("command_block") or _parse_command_block(None)
        global NER_ENABLED
        NER_ENABLED = bool(s.get("ner_enabled", False))
        try:
            import ner_engine
            ner_engine.set_backend(s.get("ner_backend") or "builtin")
            ner_engine.set_idle_release_ttl(s.get("ner_idle_release_s", 300))
        except Exception as e:                                  # pragma: no cover
            # `_log` 只接受一个字符串：传关键字会在这里二次抛 TypeError，
            # 把整个配置热重载打断（脱敏链路直接报错）。
            _log("NER 后端切换失败（沿用当前后端）：%s" % type(e).__name__)
        global VISION_OCR_ENABLED
        VISION_OCR_ENABLED = bool(s.get("multimodal_vision", False))
        _ocr_ttl = s.get("ocr_idle_release_s", 600)
        # 仅在视觉能力启用或 ocr_engine 已加载时下发，避免关闭视觉时强行导入 ocr_engine/ner_engine 并创建线程池。
        if VISION_OCR_ENABLED or "ocr_engine" in sys.modules:
            try:
                import ocr_engine as _ocr_idle_mod
                _ocr_idle_mod.set_idle_release_ttl(_ocr_ttl)
            except Exception:
                pass
        # 端点下发给 visual_redactor（它自己不读盘）。只在能力开着或模块已加载时注入，
        # 确保敏感词/白名单变更或视觉配置更新时能同步并清理缓存，未加载时仍零开销。
        if VISION_OCR_ENABLED or "visual_redactor" in sys.modules:
            try:
                import visual_redactor
                visual_redactor.configure(ocr_endpoint=s.get("ocr_endpoint"),
                                          allow_remote=s.get("ocr_allow_remote", False),
                                          engine=s.get("ocr_engine"),
                                          cover_mode=s.get("vision_cover_mode", "tile"),
                                          tile_timeout_s=s.get("vision_tile_timeout_s"),
                                          cover_on_scan_fail=s.get("vision_cover_on_scan_fail",
                                                                   False),
                                          ocr_idle_release_s=_ocr_ttl)
            except Exception:
                pass
        global NER_REQUIRE_COMPLETE
        NER_REQUIRE_COMPLETE = bool(s.get("ner_require_complete", False))
        # P0-a：预算上限随配置热重载（内部已处理优先级与环境变量硬覆盖）
        set_ner_req_budget(s.get("ner_req_budget_s"))
        # U5：自定义姓名字段标签词发布到 `zh_names`（纯内存元组，无 IO，可随热重载调）。
        # 失败不影响主链路：词表只是"多一条强证据"，坏了最多回到内置表。
        try:
            import zh_names as _zn
            _zn.set_extra_context_words(s.get("ner_context_words") or ())
        except Exception:
            pass
        UPSTREAMS = s["upstreams"]
        EGRESS_PROXY = s.get("egress_proxy")
        SUBSCRIPTION_PROXY = s.get("subscription_proxy") or normalize_subscription_proxy_config(None)
        if SUBSCRIPTION_PROXY.get("enabled"):
            _SUBSCRIPTION_EVER_ENABLED = True
        # C1 连接池必须跟着配置换代走：接管全关时它还在跑（面板说了不算），
        # 出口代理改了时它还在用构造时那份（改了不生效且无提示）。见 `_c1_reconcile`。
        _c1_reconcile(s)
        CAPTURE_MODE = s["capture_mode"]
        FILTER_ENABLED = bool(s.get("filter_enabled", True))
        FAIL_CLOSED = bool(s.get("fail_closed", True))
        # 敏感词统计明文开关：事件由本进程 enqueue_event 写库，必须在这里同步
        try:
            import event_store as _es
            _es.set_record_plaintext_words(s.get("record_plaintext_words", True))
            # 日志写入模式基值（§D1）：引擎是主要写入方，必须与面板同口径热重载。
            # trace 是限时运行时状态，不在这里（由 engine-signals.json 单独控制）。
            _es.set_log_mode(s.get("log_mode"))
        except Exception:
            pass
        # 单条请求体上限（§H4a）：与面板 _EXT_MAX_BODY 同源，可配置热重载。
        set_max_request_body(s.get("max_request_body_mb"))
        RESPONSE_SCAN = bool(s.get("response_scan", True))
        STREAM_RESPONSE = bool(s.get("stream_response", True))
        # 空集合是用户在面板里显式清空黑名单的意思，必须原样生效。
        # 曾写 `or {"opencode.ai"}`：空列表 falsy 直接回落默认黑名单，用户清空后
        # opencode.ai 仍被永久排除，实测 2798 次流式请求 100% 退化成整包路径。
        excl = s.get("stream_exclude_hosts")
        STREAM_EXCLUDE_HOSTS = set(excl) if excl is not None else set(_DEFAULT_STREAM_EXCLUDE_HOSTS)
        disabled_rules = [k for k, v in BUILTIN_RULES.items() if not v]
        _log(
            "[LLM Shield] config loaded: "
            f"mode={CAPTURE_MODE} upstreams={len(UPSTREAMS)} "
            f"egress={'%s://%s:%d' % (EGRESS_PROXY[0], EGRESS_PROXY[1][0], EGRESS_PROXY[1][1]) if EGRESS_PROXY else 'off'}"
            f"({sum(1 for u in UPSTREAMS if u.get('use_proxy'))} 个客户端走代理) "
            f"domains={len(TARGET_DOMAINS)} disabled={len(DOMAINS_DISABLED)} "
            f"paths={len(API_PATHS)} words={len(CUSTOM_WORDS)} "
            f"label_off={len(SENSITIVE_DISABLED)} rule_off={len(disabled_rules)} "
            f"prefixes={len(SECRET_PREFIXES)} sub={'on' if SUBSCRIPTION_PROXY.get('enabled') else 'off'} "
            f"debug={'on' if DEBUG else 'off'} diagnostic={'on' if DIAGNOSTIC_UNMATCHED else 'off'}"
        )

def _prune_debug_logs(max_days=7):
    """清理超过 max_days 天的 debug-YYYYMMDD.log。"""
    try:
        import glob
        cutoff = time.time() - max_days * 86400
        for f in glob.glob(str(_DATA_ROOT / "debug-*.log")):
            try:
                if os.path.getmtime(f) < cutoff:
                    os.remove(f)
            except Exception:
                pass
    except Exception:
        pass


def _ner_startup_warmup_enabled() -> bool:
    """启动时是否预热 NER 模型（默认不预热，按需懒加载 + 空闲释放）。

    2026-12-31 调整：默认开启 NER 空闲自动释放后，若启动即预热，主代理与订阅代理
    会在一开机就各背一份约 200MB 的模型 session，用户不发起对话也看到 ~1GB 总内存。
    改为默认按需懒加载：首次真实含中文的新文本请求在后台脱敏线程多付约 0.3s 加载模型，
    随后持续对话期间一直保持热常驻（不重复加载），只有闲置满 TTL 才卸载。
    例外：用户显式选择「常驻不释放」(ner_idle_release_s=0) 或设 ner_warmup_on_start=True
    或 MASKIT_NER_WARMUP=1 时，仍在启动时预热，保证首个请求零冷加载。
    """
    raw = (os.environ.get("MASKIT_NER_WARMUP") or "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    try:
        s = _read_settings()
    except Exception:
        return False
    try:
        idle_s = int(s.get("ner_idle_release_s", 300) or 0)
    except (TypeError, ValueError):
        idle_s = 300
    if idle_s == 0:
        return True
    return bool(s.get("ner_warmup_on_start", False))


def _warmup_ner_async():
    """在代理子进程后台预热 NER 模型（只在 mitmproxy load() 时触发，不在面板进程跑）。

    面板进程日常不做流量脱敏，之前把预热放在面板入口，导致面板白白常驻一份约 160MB
    的模型会话。2026-12-31 起默认改为按需懒加载（见 `_ner_startup_warmup_enabled`），
    用户选择常驻模型或显式开启预热时仍走后台 daemon 线程预热，不阻塞端口监听。
    """
    if not NER_ENABLED or not _ner_startup_warmup_enabled():
        return

    def _run():
        try:
            import ner_engine
            if not ner_engine.is_ner_available():
                return
            t0 = time.monotonic()
            ok = ner_engine.warmup()
            _log("[LLM Shield] NER 预热%s（%.1fs，pid=%s）"
                 % ("完成" if ok else "未生效", time.monotonic() - t0, os.getpid()))
        except Exception:  # noqa: BLE001 —— 预热失败不影响懒加载兜底
            pass

    threading.Thread(target=_run, daemon=True, name="maskit-ner-warmup").start()


def load(l):
    _maybe_reload(force=True)
    _warmup_ner_async()
    _warmup_recent_from_db()
    _prune_debug_logs()
    _upstream_retry.patch()
    # 重启即关闭限时排障（§D1：trace 不跨重启）。面板启动时也会清一次，
    # 两处都清是为了覆盖「只重启引擎」与「只重启面板」两种启法。
    try:
        _stop_log_trace()
    except Exception:
        pass
    _log("=" * 50)
    _log("[LLM Shield] proxy started; config hot reload enabled")
    _log("=" * 50)


# 注意：预热**只在 mitmproxy 的 load() 钩子里做**，不在模块 import 期做。
# 0.1.12 曾在文件尾部无条件跑一次 _warmup_recent_from_db()，后果是任何
# import transparent 的进程都会去读事件库——包括 `python -m unittest discover`。
# 实测隔离数据目录下裸 import 就载入了生产库 420 条真实映射
# （EMAIL 99 / IP_PRIVATE 81 / PHONE 36 / CARD 13 / IDCARD 11）。
# 单测不该读生产数据，import 也不该有 I/O 副作用。

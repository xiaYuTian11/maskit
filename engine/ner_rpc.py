"""跨进程共享本地 NER 推理服务（纯 Python stdlib，仅回环地址）。

设计动机：
- 桌面态下常同时运行主代理（187xx/5800）与订阅/CLI 代理（5803）两路 mitmdump 子进程；
- 若各自本地加载 ONNX NER 会话，双路同时活跃会驻留两份 ~190~210 MB 模型，且并发令牌桶各自为政；
- 由常驻的 panel 进程按需托管唯一的 `127.0.0.1:0` HTTP/1.1 Keep-Alive 推理端点：
  两路代理只在本进程 L1 坐标缓存未命中时发起 RPC，绝不导入 onnxruntime/numpy/tokenizers；
  整机最多加载 1 份模型、共享 1 个全局并发治理器与 1 份 L2 缓存，闲置满 TTL 统一卸载。

安全边界：
- 恒绑定 `127.0.0.1` 随机空闲端口，绝不暴露至局域网；
- 每进程启动随机生成 64 hex 令牌（环境变量注入子进程），恒用 `hmac.compare_digest` 校验；
- 请求体硬上限 512 KiB（超限回 413），响应仅回传 `(start, end, type)` 坐标三元组、绝不回传原文。
"""
from __future__ import annotations

import hmac
import http.client
import json
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

MAX_RPC_BODY_BYTES = 512 * 1024
_TOKEN_HEADER = "X-Maskit-Ner-Token"
_MAX_SKIP_REPLAY = 64

_CONN_LOCAL = threading.local()
_RETRIABLE_CONN_ERRORS = (
    http.client.RemoteDisconnected,
    http.client.BadStatusLine,
    ConnectionResetError,
    BrokenPipeError,
)


def _close_thread_conn() -> None:
    conn = getattr(_CONN_LOCAL, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    _CONN_LOCAL.conn = None
    _CONN_LOCAL.key = None


def close_client_connections() -> None:
    """关闭当前线程持有的 keep-alive 连接（测试与故障恢复用）。"""
    _close_thread_conn()


def _parse_loopback_url(url: str) -> Tuple[str, int]:
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme != "http" or not parsed.hostname or not parsed.port:
        raise ValueError("invalid_ner_rpc_url")
    host = parsed.hostname
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("non_loopback_ner_rpc_url")
    return host, int(parsed.port)


def _get_thread_conn(host: str, port: int, timeout_s: float) -> http.client.HTTPConnection:
    key = (host, port)
    conn = getattr(_CONN_LOCAL, "conn", None)
    cur_key = getattr(_CONN_LOCAL, "key", None)
    if conn is None or cur_key != key:
        _close_thread_conn()
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
        _CONN_LOCAL.conn = conn
        _CONN_LOCAL.key = key
    else:
        conn.timeout = timeout_s
        if getattr(conn, "sock", None) is not None:
            try:
                conn.sock.settimeout(timeout_s)
            except OSError:
                _close_thread_conn()
                conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
                _CONN_LOCAL.conn = conn
                _CONN_LOCAL.key = key
    return conn


def _rpc_post_json(
    url: str,
    token: str,
    path: str,
    payload: Dict,
    *,
    timeout_s: float,
) -> Dict:
    host, port = _parse_loopback_url(url)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_RPC_BODY_BYTES:
        raise ValueError("ner_rpc_payload_too_large")
    eff_timeout = max(0.05, float(timeout_s))
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(body)),
        "Connection": "keep-alive",
        _TOKEN_HEADER: str(token or ""),
    }
    for attempt in range(2):
        conn = _get_thread_conn(host, port, eff_timeout)
        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status != 200:
                if resp.will_close:
                    _close_thread_conn()
                raise RuntimeError(f"ner_rpc_http_{resp.status}")
            if resp.will_close:
                _close_thread_conn()
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict) or not data.get("ok"):
                raise RuntimeError("ner_rpc_bad_response")
            return data
        except TimeoutError:
            _close_thread_conn()
            raise
        except socket.timeout as exc:
            _close_thread_conn()
            raise TimeoutError("ner_rpc_timeout") from exc
        except _RETRIABLE_CONN_ERRORS:
            _close_thread_conn()
            if attempt == 0:
                continue
            raise
        except Exception:
            _close_thread_conn()
            raise
    raise RuntimeError("ner_rpc_unreachable")


def rpc_extract(
    url: str,
    token: str,
    text: str,
    *,
    backend: str = "",
    budget_s: float = 10.0,
    patient: bool = False,
    timeout_s: float = 10.5,
) -> Dict:
    """调用共享 NER 服务端对单段文本（<= MAX_TEXT_CHARS）做实体识别。"""
    return _rpc_post_json(
        url,
        token,
        "/extract",
        {
            "text": text,
            "backend": str(backend or ""),
            "budget_s": float(max(0.05, budget_s)),
            "patient": bool(patient),
        },
        timeout_s=timeout_s,
    )


def rpc_warmup(
    url: str,
    token: str,
    *,
    backend: str = "",
    timeout_s: float = 60.0,
) -> Dict:
    """委托共享 NER 服务端执行一次幂等预热。"""
    return _rpc_post_json(
        url,
        token,
        "/warmup",
        {
            "backend": str(backend or ""),
            "timeout_s": float(max(1.0, timeout_s)),
        },
        timeout_s=max(1.0, float(timeout_s) + 2.0),
    )


def _clamp_skip_count(val) -> int:
    try:
        return max(0, min(_MAX_SKIP_REPLAY, int(val)))
    except (TypeError, ValueError):
        return 0


class _SilentThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:  # noqa: ARG002
        # 客户端超时断开/keep-alive 回收属常态，不往 stdout 刷回溯日志。
        return


class NerRpcServer:
    """宿主进程（panel.py）托管的回环共享 NER 推理 HTTP/1.1 服务。"""

    def __init__(self, config_sync_cb: Optional[Callable[[Optional[str]], None]] = None) -> None:
        self._config_sync_cb = config_sync_cb
        self._token = secrets.token_hex(32)
        self._lock = threading.Lock()
        self._server: Optional[_SilentThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._port = 0

    @property
    def token(self) -> str:
        return self._token

    @property
    def port(self) -> int:
        return self._port

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self._port}" if self._port > 0 else ""

    @property
    def running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> str:
        with self._lock:
            if self.running:
                return self.url
            owner = self

            class _Handler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                timeout = 15

                def log_message(self, format, *args) -> None:  # noqa: A002, ARG002
                    return

                def _send_json(self, status: int, body_obj: Dict, *, close_conn: bool = False) -> None:
                    raw = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
                    self.send_response(status)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    if close_conn or self.request_version == "HTTP/1.0":
                        self.send_header("Connection", "close")
                        self.close_connection = True
                    else:
                        self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(raw)
                    self.wfile.flush()
                    if close_conn:
                        try:
                            self.connection.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                def _authorized(self) -> bool:
                    got = self.headers.get(_TOKEN_HEADER, "")
                    return hmac.compare_digest(
                        got.encode("utf-8", "replace"),
                        owner._token.encode("utf-8"),
                    )

                def _drain_body(self, max_bytes: int = 2 * 1024 * 1024) -> Tuple[int, bool]:
                    """在拒绝请求前丢弃请求体，返回 (已丢弃字节数, 是否读满声明的 Content-Length)。

                    Windows 上若接收缓冲残留未读字节就关闭 socket 会发 RST（WinError 10053）并冲掉响应；
                    对 keep-alive 连接若残留请求体也会污染下一条请求的请求行解析。超过 max_bytes 时停止读取并关闭连接。
                    """
                    raw_len = self.headers.get("Content-Length")
                    if raw_len is None:
                        return 0, True
                    try:
                        length = int(raw_len)
                    except ValueError:
                        return 0, False
                    if length <= 0:
                        return 0, length == 0
                    target = min(length, max_bytes)
                    drained = 0
                    try:
                        while drained < target:
                            chunk = self.rfile.read(min(target - drained, 65536))
                            if not chunk:
                                break
                            drained += len(chunk)
                    except OSError:
                        return drained, False
                    return drained, drained >= length

                def _read_json_body(self) -> Tuple[Optional[Dict], Optional[int], str]:
                    raw_len = self.headers.get("Content-Length")
                    if raw_len is None:
                        return None, 411, "content_length_required"
                    try:
                        length = int(raw_len)
                    except ValueError:
                        return None, 400, "invalid_content_length"
                    if length < 0:
                        return None, 400, "invalid_content_length"
                    if length > MAX_RPC_BODY_BYTES:
                        self._drain_body()
                        return None, 413, "payload_too_large"
                    raw = self.rfile.read(length) if length > 0 else b"{}"
                    try:
                        data = json.loads(raw.decode("utf-8"))
                    except Exception:
                        return None, 400, "invalid_json"
                    if not isinstance(data, dict):
                        return None, 400, "invalid_json"
                    return data, None, ""

                def do_GET(self) -> None:  # noqa: N802
                    if not self._authorized():
                        self._send_json(403, {"ok": False, "error": "unauthorized"}, close_conn=True)
                        return
                    if self.path == "/healthz":
                        self._send_json(200, {"ok": True})
                        return
                    self._send_json(404, {"ok": False, "error": "not_found"})

                def do_POST(self) -> None:  # noqa: N802
                    if not self._authorized():
                        self._drain_body()
                        self._send_json(403, {"ok": False, "error": "unauthorized"}, close_conn=True)
                        return
                    if self.path not in ("/extract", "/warmup"):
                        _, complete = self._drain_body()
                        self._send_json(404, {"ok": False, "error": "not_found"}, close_conn=not complete)
                        return
                    data, err_status, err_code = self._read_json_body()
                    if err_status is not None or data is None:
                        self._send_json(err_status or 400, {"ok": False, "error": err_code}, close_conn=True)
                        return
                    req_backend = str(data.get("backend") or "").strip() or None
                    try:
                        if owner._config_sync_cb is not None:
                            owner._config_sync_cb(req_backend)
                        import ner_engine

                        if self.path == "/warmup":
                            timeout_s = float(data.get("timeout_s") or 60.0)
                            ok = bool(ner_engine.warmup(timeout_s=max(1.0, min(120.0, timeout_s))))
                            self._send_json(200, {"ok": True, "warmed": ok})
                            return

                        text = data.get("text")
                        if not isinstance(text, str):
                            self._send_json(400, {"ok": False, "error": "invalid_text"})
                            return
                        budget_s = float(data.get("budget_s") or 10.0)
                        patient = bool(data.get("patient", False))
                        ner_engine.begin_budget(max(0.05, min(120.0, budget_s)), patient=patient)
                        try:
                            ents, complete = ner_engine._extract_single_for_rpc(text)
                            skips = ner_engine.request_skips(reset=True) or {}
                            metrics = ner_engine.request_metrics(reset=True) or {}
                        finally:
                            ner_engine.end_budget()
                        spans = [
                            [int(e["start"]), int(e["end"]), str(e["type"])]
                            for e in ents
                            if isinstance(e, dict) and "start" in e and "end" in e and "type" in e
                        ]
                        clean_skips = {
                            str(k): _clamp_skip_count(v)
                            for k, v in skips.items()
                            if _clamp_skip_count(v) > 0
                        }
                        clean_metrics = {
                            str(k): v
                            for k, v in metrics.items()
                            if isinstance(v, (int, float)) and not isinstance(v, bool)
                        }
                        self._send_json(200, {
                            "ok": True,
                            "spans": spans,
                            "complete": bool(complete),
                            "backend": str(getattr(ner_engine, "_ACTIVE_BACKEND", "builtin")),
                            "skips": clean_skips,
                            "metrics": clean_metrics,
                        })
                    except Exception as exc:
                        self._send_json(500, {"ok": False, "error": type(exc).__name__}, close_conn=True)

            server = _SilentThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            port = int(server.server_address[1])
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.2},
                name="maskit-ner-rpc",
                daemon=True,
            )
            self._server = server
            self._thread = thread
            self._port = port
            thread.start()
            return self.url

    def stop(self) -> None:
        with self._lock:
            server = self._server
            thread = self._thread
            self._server = None
            self._thread = None
            self._port = 0
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)


def _quick_wait_ready(url: str, token: str, timeout_s: float = 1.0) -> bool:
    """内部自检辅助：探活 /healthz。"""
    try:
        host, port = _parse_loopback_url(url)
    except ValueError:
        return False
    deadline = time.monotonic() + max(0.05, float(timeout_s))
    while time.monotonic() < deadline:
        conn = None
        try:
            conn = http.client.HTTPConnection(host, port, timeout=0.2)
            conn.request("GET", "/healthz", headers={_TOKEN_HEADER: str(token or "")})
            resp = conn.getresponse()
            resp.read()
            if resp.status == 200:
                return True
        except Exception:
            time.sleep(0.02)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return False

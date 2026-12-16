"""端到端冒烟：真实 mitmdump + 假 WebSocket 上游，验证 Responses WS 脱敏/还原。

需要 `websockets`（仅开发/冒烟依赖）：
    python tests/smoke_ws.py
"""
import json
import os
import pathlib
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from websockets.sync.client import connect
from websockets.sync.server import serve

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))
import transparent as TR  # noqa: E402

TRANSPARENT_PY = ROOT / "engine" / "transparent.py"
UPSTREAM_PORT = 18993
PROXY_PORT = 18994
PHONE = "1" + "3" + "8" + "0" * 8  # 明显假号，避免测试文件里出现可被误认的真实号码
NAME = "王大锤"
TOKEN_BOX = {}


def _wait_port(port, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket() as s:
            s.settimeout(0.4)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def _upstream(conn):
    """假上游：收到的必须是占位符；把占位符切成两帧回显，验证跨帧还原。"""
    raw = conn.recv()
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    TOKEN_BOX["client_frame"] = raw
    tokens = re.findall(TR._PLACEHOLDER_RX, raw)
    token = tokens[0] if tokens else ""
    token2 = tokens[1] if len(tokens) > 1 else ""
    TOKEN_BOX["token"] = token
    text = "联系人是" + token + "，电话" + token2 + "，请周知。"
    cut = max(1, len(text) // 2)
    events = [
        {"type": "response.created",
         "response": {"id": "resp_smoke", "status": "in_progress"}},
        {"type": "response.output_text.delta", "item_id": "msg_smoke",
         "output_index": 0, "content_index": 0, "delta": text[:cut]},
        {"type": "response.output_text.delta", "item_id": "msg_smoke",
         "output_index": 0, "content_index": 0, "delta": text[cut:]},
        {"type": "response.output_text.done", "item_id": "msg_smoke",
         "output_index": 0, "content_index": 0, "text": text},
        {"type": "response.completed",
         "response": {"id": "resp_smoke", "status": "completed",
                      "output": [{"type": "message", "role": "assistant",
                                  "content": [{"type": "output_text", "text": text}]}]}},
    ]
    for evt in events:
        conn.send(json.dumps(evt, ensure_ascii=False))


def _run_proxy():
    work = ROOT / "_smoke_ws_data"
    work.mkdir(exist_ok=True)
    cfg = {
        "capture_mode": "reverse",
        "sensitive": {"人名": [NAME]},
        "upstreams": [{
            "name": "smoke-ws", "base_path": "/smoke-ws", "port": PROXY_PORT,
            "target": f"http://127.0.0.1:{UPSTREAM_PORT}",
            "paths": ["/v1/responses"],
        }],
        "filter_enabled": True, "fail_closed": True, "session_ttl": 600,
    }
    (work / "config.json").write_text(json.dumps(cfg, ensure_ascii=False), encoding="utf-8")
    env = {**os.environ, "LLM_SHIELD_DATA_DIR": str(work), "PYTHONUTF8": "1",
           "PYTHONPATH": str(ROOT) + os.pathsep + os.environ.get("PYTHONPATH", "")}
    mitm_cmd = (shutil.which("mitmdump")
                or str(pathlib.Path(sys.executable).parent / "Scripts" / "mitmdump.exe")
                or str(pathlib.Path(sys.executable).parent / "mitmdump"))
    proc = subprocess.Popen(
        [mitm_cmd, "-s", str(TRANSPARENT_PY), "--listen-host", "127.0.0.1",
         "--mode", f"reverse:http://127.0.0.1:{UPSTREAM_PORT}@{PROXY_PORT}",
         "--set", "flow_detail=0", "--set", "connection_strategy=lazy"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        encoding="utf-8", errors="replace", env=env,
    )
    logs = []
    threading.Thread(target=lambda: [logs.append(x) for x in proc.stdout], daemon=True).start()
    return proc, logs


def main():
    server = None
    try:
        server = serve(_upstream, "127.0.0.1", UPSTREAM_PORT)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    except Exception as exc:
        print(f"SKIP: cannot start local WS upstream: {type(exc).__name__}: {exc}")
        return 0

    proc, logs = _run_proxy()
    ok = True
    try:
        if not _wait_port(PROXY_PORT):
            print("FAIL: 代理端口未监听\n" + "".join(logs[-30:]))
            return 1
        payload = json.dumps({
            "type": "response.create", "model": "smoke",
            "input": f"客户{NAME}，电话{PHONE}",
        }, ensure_ascii=False)
        got = []
        with connect(f"ws://127.0.0.1:{PROXY_PORT}/v1/responses",
                     open_timeout=20, close_timeout=5) as ws:
            ws.send(payload)
            deadline = time.time() + 20
            while time.time() < deadline:
                try:
                    msg = ws.recv(timeout=5)
                except TimeoutError:
                    break
                if isinstance(msg, bytes):
                    msg = msg.decode("utf-8", errors="replace")
                got.append(msg)
                if '"type":"response.completed"' in msg.replace(" ", ""):
                    break
        upstream_frame = TOKEN_BOX.get("client_frame", "")
        if NAME in upstream_frame or PHONE in upstream_frame:
            print("FAIL: 敏感原文泄漏到上游 WS 帧")
            ok = False
        else:
            print("PASS: WS 请求帧已脱敏（上游只收到占位符）")
        joined = "\n".join(got)
        if not TOKEN_BOX.get("token"):
            print(f"FAIL: 上游没读到占位符，收到={upstream_frame!r}")
            ok = False
        elif NAME not in joined or PHONE not in joined:
            print(f"FAIL: 客户端未正确还原 -> {joined!r}")
            ok = False
        elif "{{" in joined:
            print(f"FAIL: 客户端残留占位符 -> {joined!r}")
            ok = False
        else:
            print(f"PASS: 跨帧占位符已还原 -> {joined[-160:]!r}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        if server is not None:
            server.shutdown()
        # 冒烟自己的运行时目录（事件库/配置）不能留在工作区里变成未跟踪产物。
        shutil.rmtree(ROOT / "_smoke_ws_data", ignore_errors=True)
    print("SMOKE WS " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
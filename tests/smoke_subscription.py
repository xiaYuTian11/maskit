"""Exercise late egress startup through a real subscription sidecar on loopback."""
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Egress(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode("ascii")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def proxy_get(port, url):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", url)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def main():
    with tempfile.TemporaryDirectory(prefix="maskit-subscription-smoke-") as tmp:
        root = Path(tmp)
        for key in list(os.environ):
            if key.upper().endswith("_PROXY") or key.startswith(("LLM_SHIELD_", "MASKIT_")):
                os.environ.pop(key)
        os.environ.update(LLM_SHIELD_DATA_DIR=tmp, MASKIT_PANEL_HOST="127.0.0.1",
                          HOME=tmp, USERPROFILE=tmp, XDG_CONFIG_HOME=tmp,
                          MASKIT_START_READY_TIMEOUT="15")
        sys.path.insert(0, str(ROOT / "engine"))
        import panel

        with ThreadingHTTPServer(("127.0.0.1", 0), Egress, bind_and_activate=False) as egress, \
             socket.socket() as origin:
            # Bind both addresses before testing. Neither one listens until explicitly activated.
            egress.server_bind()
            origin.bind(("127.0.0.1", 0))
            with socket.socket() as sub:
                sub.bind(("127.0.0.1", 0))
                port = sub.getsockname()[1]
            url = f"http://127.0.0.1:{origin.getsockname()[1]}/synthetic"
            egress_url = f"http://127.0.0.1:{egress.server_port}"
            cfg = panel.default_config()
            cfg["subscription_proxy"].update(enabled=True, port=port, egress_mode="custom",
                                             egress_url=egress_url)
            (root / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
            panel.state["proxy_requested"] = True
            worker = None
            try:
                assert not panel._sync_subscription_proxy(cfg)
                status, body = proxy_get(port, url)
                assert status == 503 and json.loads(body)["blocking"] is True, (status, body)

                egress.server_activate()
                worker = threading.Thread(target=egress.serve_forever, daemon=True)
                worker.start()
                client = panel.app.test_client()
                auth = {"X-Shield-Token": panel.API_TOKEN}
                deadline = time.monotonic() + 30
                while time.monotonic() < deadline:
                    snapshot = client.get("/api/subscription/status", headers=auth).get_json()
                    if snapshot["listening"] and snapshot["egress_reachable"] is True:
                        break
                    time.sleep(0.2)
                else:
                    raise AssertionError(f"subscription did not recover: {snapshot['last_error']}")
                assert snapshot["effective_egress"] == egress_url, snapshot["effective_egress"]
                assert proxy_get(port, url) == (200, url.encode("ascii"))
                print("SUBSCRIPTION SMOKE OK: unavailable egress blocks; late startup recovers through the configured proxy")
            finally:
                panel.state["proxy_requested"] = False
                panel._stop_subscription_proxy(cfg=cfg)
                if worker is not None:
                    egress.shutdown()
                    worker.join(timeout=5)


if __name__ == "__main__":
    main()

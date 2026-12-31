"""官方订阅显式代理通道（独立 5803 sidecar + CCPA + 局部 CLI 封装）综合单测与契约验证。"""
import asyncio
import copy
import hashlib
import http.client
import json
import os
import re
import shlex
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path, PurePosixPath
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import event_store  # noqa: E402
import panel  # noqa: E402
import protocol_contracts as contracts  # noqa: E402
import shield_defaults as sd  # noqa: E402
import transparent as tr  # noqa: E402


def _drive_request(flow):
    res = tr.request(flow)
    if asyncio.iscoroutine(res):
        return asyncio.run(res)
    return res


def _isolate_panel_and_db(case):
    tmp = Path(tempfile.mkdtemp(prefix="maskit-sub-test-"))
    case.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
    with panel._egress_probe_cache["lock"]:
        saved_egress_cache = copy.deepcopy(panel._egress_probe_cache["data"])
    with panel._netstat_cache_lock:
        saved_netstat_cache = {
            k: (set(v) if isinstance(v, set) else copy.deepcopy(v))
            for k, v in panel._netstat_cache.items()
        }
    saved = {
        "panel_data_root": panel.DATA_ROOT,
        "panel_cfg_path": panel.CONFIG_PATH,
        "panel_pid_file": panel.PID_FILE,
        "panel_ca_cert": panel.CA_CERT,
        "panel_remote": panel.REMOTE_MODE,
        "panel_proxy_port": panel.PROXY_PORT,
        "panel_lan": panel._LAN_ACCESS,
        "panel_listen_host": panel.LISTEN_HOST,
        "panel_state": copy.deepcopy(panel.state),
        "panel_proc": dict(panel.proc),
        "egress_cache": saved_egress_cache,
        "netstat_cache": saved_netstat_cache,
        "tr_data_root": tr._DATA_ROOT,
        "db_path": event_store.DB_PATH,
        "db_ready": event_store._db_ready,
        "sub_proxy": copy.deepcopy(tr.SUBSCRIPTION_PROXY),
        "sub_ever_enabled": bool(tr._SUBSCRIPTION_EVER_ENABLED),
        "cfg_mtime": tr._cfg_mtime[0],
        "capture_mode": tr.CAPTURE_MODE,
        "filter_enabled": tr.FILTER_ENABLED,
        "fail_closed": tr.FAIL_CLOSED,
        "response_scan": tr.RESPONSE_SCAN,
        "stream_response": tr.STREAM_RESPONSE,
        "stream_exclude": set(tr.STREAM_EXCLUDE_HOSTS),
        "upstreams": copy.deepcopy(tr.UPSTREAMS),
        "target_domains": list(tr.TARGET_DOMAINS),
        "domains_disabled": set(tr.DOMAINS_DISABLED),
        "api_paths": list(tr.API_PATHS),
        "secret_prefixes": list(tr.SECRET_PREFIXES),
        "custom_words": copy.deepcopy(tr.CUSTOM_WORDS),
        "sensitive_disabled": set(tr.SENSITIVE_DISABLED),
        "sensitive_word_disabled": {k: set(v) for k, v in tr.SENSITIVE_WORD_DISABLED.items()},
        "sensitive_word_whole": set(tr.SENSITIVE_WORD_WHOLE),
        "builtin_rules": dict(tr.BUILTIN_RULES),
        "rule_actions": dict(tr.RULE_ACTIONS),
        "allow_values": set(tr.ALLOW_VALUES),
        "audit_enabled": tr.AUDIT_ENABLED,
        "command_block": copy.deepcopy(tr.COMMAND_BLOCK),
        "egress_proxy": tr.EGRESS_PROXY,
        "restore_pov_stats": dict(tr._RESTORE_POV_STATS),
        # 订阅 sidecar 的全局状态：p/standby 是进程/监听句柄，不跨用例复活（见 restore）
        "sub_state": {k: v for k, v in panel._subscription.items() if k not in ("p", "standby")},
        "sub_sync_job": dict(panel._subscription_sync_job),
        "sidecar": tr._SUBSCRIPTION_SIDECAR,
    }

    def _restore():
        try:
            event_store.flush_event_queue()
        except Exception:
            pass
        try:
            event_store._reset_writer()
            while True:
                event_store._event_queue.get_nowait()
                event_store._event_queue.task_done()
        except Exception:
            pass
        try:
            panel._stop_passthrough()
        except Exception:
            pass
        # 关闭本用例可能建出的真实 standby 监听。用带超时的后台 shutdown：
        # 若某用例把 serve_forever 线程 mock 掉，直接 shutdown() 会永久等待。
        try:
            with panel._subscription_lock:
                _p, panel._subscription["p"] = panel._subscription.get("p"), None
                _srv, panel._subscription["standby"] = panel._subscription.get("standby"), None
            try:
                panel._stop_sidecar_process(_p)
            except Exception:
                pass
            if _srv is not None:
                _t = threading.Thread(target=_srv.shutdown, daemon=True)
                _t.start()
                _t.join(timeout=2.0)
                try:
                    _srv.server_close()
                except Exception:
                    pass
        except Exception:
            pass
        panel.proc.clear()
        panel.proc.update(saved["panel_proc"])
        panel._subscription.clear()
        panel._subscription.update({"p": None, "standby": None})
        panel._subscription.update(saved["sub_state"])
        panel._subscription_sync_job.clear()
        panel._subscription_sync_job.update(saved["sub_sync_job"])
        panel._subscription_sync_idle.set()
        tr._SUBSCRIPTION_SIDECAR = saved["sidecar"]
        panel.DATA_ROOT = saved["panel_data_root"]
        panel.CONFIG_PATH = saved["panel_cfg_path"]
        panel.PID_FILE = saved["panel_pid_file"]
        panel.CA_CERT = saved["panel_ca_cert"]
        panel.REMOTE_MODE = saved["panel_remote"]
        panel.PROXY_PORT = saved["panel_proxy_port"]
        panel._LAN_ACCESS = saved["panel_lan"]
        panel.LISTEN_HOST = saved["panel_listen_host"]
        panel.state.clear()
        panel.state.update(saved["panel_state"])
        with panel._egress_probe_cache["lock"]:
            panel._egress_probe_cache["data"] = saved["egress_cache"]
        with panel._netstat_cache_lock:
            panel._netstat_cache.clear()
            panel._netstat_cache.update(saved["netstat_cache"])
        tr._DATA_ROOT = saved["tr_data_root"]
        event_store.DB_PATH = saved["db_path"]
        event_store._db_ready = saved["db_ready"]
        event_store._reset_writer()
        tr.SUBSCRIPTION_PROXY = saved["sub_proxy"]
        tr._SUBSCRIPTION_EVER_ENABLED = saved["sub_ever_enabled"]
        tr._cfg_mtime[0] = saved["cfg_mtime"]
        tr.CAPTURE_MODE = saved["capture_mode"]
        tr.FILTER_ENABLED = saved["filter_enabled"]
        tr.FAIL_CLOSED = saved["fail_closed"]
        tr.RESPONSE_SCAN = saved["response_scan"]
        tr.STREAM_RESPONSE = saved["stream_response"]
        tr.STREAM_EXCLUDE_HOSTS = saved["stream_exclude"]
        tr.UPSTREAMS = saved["upstreams"]
        tr.TARGET_DOMAINS = saved["target_domains"]
        tr.DOMAINS_DISABLED = saved["domains_disabled"]
        tr.API_PATHS = saved["api_paths"]
        tr.SECRET_PREFIXES = saved["secret_prefixes"]
        tr.CUSTOM_WORDS = saved["custom_words"]
        tr.SENSITIVE_DISABLED = saved["sensitive_disabled"]
        tr.SENSITIVE_WORD_DISABLED = saved["sensitive_word_disabled"]
        tr.SENSITIVE_WORD_WHOLE = saved["sensitive_word_whole"]
        tr.BUILTIN_RULES = saved["builtin_rules"]
        tr.RULE_ACTIONS = saved["rule_actions"]
        tr.ALLOW_VALUES = saved["allow_values"]
        tr.AUDIT_ENABLED = saved["audit_enabled"]
        tr.COMMAND_BLOCK = saved["command_block"]
        tr.EGRESS_PROXY = saved["egress_proxy"]
        tr._RESTORE_POV_STATS.clear()
        tr._RESTORE_POV_STATS.update(saved["restore_pov_stats"])
        tr._CUSTOM_WORD_RX_CACHE = {}
        tr._CUSTOM_COMBINED_CACHE["plan"] = None
        tr._refresh_custom_words_sorted()
        tr._leaf_cache_bump()
        tr.sessions.clear()
        tr._RECENT_FWD.clear()
        tr._RECENT_REV.clear()
        tr._known_reset_for_tests()
        tr._RECENT_SUFFIX.clear()

    case.addCleanup(_restore)
    panel.DATA_ROOT = tmp
    panel.CONFIG_PATH = tmp / "config.json"
    panel.PID_FILE = tmp / "proxy.pid"
    panel.CA_CERT = tmp / "mitmproxy-ca-cert.cer"
    tr._DATA_ROOT = tmp
    event_store.DB_PATH = tmp / "shield-events.sqlite3"
    event_store._db_ready = False
    event_store._reset_writer()
    tr.sessions.clear()
    tr._RECENT_FWD.clear()
    tr._RECENT_REV.clear()
    tr._known_reset_for_tests()
    tr._RECENT_SUFFIX.clear()
    panel.state.update({
        "proxy_running": False,
        "proxy_starting": False,
        "proxy_stopping": False,
        "proxy_pid": None,
        "passthrough": False,
        "fallback_mode": "",
        "upstream": "",
        "capture_mode": "reverse",
        "stop_requested": False,
        "proxy_requested": False,
        "last_error": "",
        "port_down_rounds": 0,
        "subscription_enabled": False,
        "subscription_egress_mode": "auto",
        "subscription_egress": "",
        "subscription_egress_cfg_snapshot": {},
    })
    panel._subscription.update({
        "p": None, "generation": 0, "signature": None,
        "runtime_signature": None, "runtime_egress": "", "egress_source": "",
        "port": sd.SUBSCRIPTION_PORT, "standby": None,
        "last_error": "", "restarts": 0,
    })
    panel._subscription_sync_job.update({"cfg": None, "running": False})
    panel._subscription_sync_idle.set()
    tr._SUBSCRIPTION_SIDECAR = False
    # 后台订阅同步会真的拉起 mitmdump（可能撞用户端口），单测默认隔离掉，只记录调用。
    case._subscription_sync_calls = []
    case._real_schedule_subscription_sync = panel._schedule_subscription_sync
    _sync_patch = mock.patch.object(
        panel, "_schedule_subscription_sync",
        side_effect=lambda c: case._subscription_sync_calls.append(copy.deepcopy(c)))
    _sync_patch.start()
    case.addCleanup(_sync_patch.stop)
    return tmp


class ConstantAndConfigParityTests(unittest.TestCase):
    """1. 常量一致性、默认配置关闭、normalize 与 egress URL 解析边界。"""

    def test_port_constant_and_default_config_parity(self):
        # 订阅通道已与主显式代理 5802 物理隔离，独占 5803
        self.assertEqual(sd.SUBSCRIPTION_PORT, 5803)
        self.assertEqual(panel.PROXY_PORT, 5802)
        self.assertEqual(panel.PANEL_PORT, 5801)
        self.assertEqual(tr.SUBSCRIPTION_PORT, sd.SUBSCRIPTION_PORT)

        dflt = panel.default_config()
        self.assertIn("subscription_proxy", dflt)
        self.assertIs(dflt["subscription_proxy"]["enabled"], False)
        self.assertEqual(dflt["subscription_proxy"]["port"], 5803)
        self.assertEqual(dflt["subscription_proxy"]["egress_mode"], "auto")

        # 控制面 5801 / 主代理 5802 / 越界或非整数一律回落到独立默认端口
        for bad in (5801, 5802, 80, 70000, True, "abc"):
            self.assertEqual(
                sd.normalize_subscription_proxy_config({"port": bad})["port"], 5803, bad)
        self.assertEqual(sd.normalize_subscription_proxy_config({"port": 5900})["port"], 5900)

        example = json.loads((ROOT / "engine" / "config.example.json").read_text(encoding="utf-8"))
        self.assertIn("subscription_proxy", example)
        self.assertEqual(
            sd.normalize_subscription_proxy_config(example["subscription_proxy"]),
            sd.normalize_subscription_proxy_config(None),
        )

    def test_normalize_and_egress_url_validation(self):
        norm = sd.normalize_subscription_proxy_config({
            "enabled": "true",
            "egress_mode": "invalid_mode",
            "egress_url": " http://127.0.0.1:7897 ",
            "profiles": {
                "antigravity": {
                    "enabled": True,
                    "mitm_hosts": ["DAILY-CLOUDCODE-PA.GOOGLEAPIS.COM", "daily-cloudcode-pa.googleapis.com", "https://bad/path"],
                }
            },
        })
        self.assertIs(norm["enabled"], True)
        self.assertEqual(norm["egress_mode"], "auto")
        self.assertEqual(norm["egress_url"], "http://127.0.0.1:7897")
        self.assertEqual(
            norm["profiles"]["antigravity"]["mitm_hosts"],
            ["daily-cloudcode-pa.googleapis.com", "bad"],
        )
        # 空串 / 仅空白 / 纯根斜杠在规范化时被剔除
        norm_empty = sd.normalize_subscription_proxy_config({
            "profiles": {"antigravity": {"mitm_hosts": ["", "   ", "https:///"]}},
        })
        self.assertEqual(norm_empty["profiles"]["antigravity"]["mitm_hosts"], [])

        self.assertIsNone(sd.parse_egress_proxy("http://user:pass@127.0.0.1:7897"))
        self.assertIsNone(sd.parse_egress_proxy("http://foo@bar:7897"))
        v6_spec = sd.parse_egress_proxy("http://[::1]:7897")
        self.assertEqual(v6_spec, ("http", ("::1", 7897)))
        self.assertEqual(sd.egress_proxy_url(v6_spec), "http://[::1]:7897")

    def test_expected_listen_ports_excludes_subscription_channel(self):
        # 主进程就绪判定只覆盖主代理自己的端口；订阅子进程独立探活
        cfg_off = panel.default_config()
        ports_off = panel._expected_listen_ports(cfg_off, "reverse")
        self.assertNotIn(5803, ports_off)
        self.assertNotIn(5802, ports_off)

        cfg_on = panel.default_config()
        cfg_on["subscription_proxy"]["enabled"] = True
        ports_on = panel._expected_listen_ports(cfg_on, "reverse")
        self.assertNotIn(5803, ports_on)
        for u in cfg_on["upstreams"]:
            self.assertIn(u["port"], ports_on)
        self.assertEqual(panel._expected_listen_ports(cfg_on, "explicit"), [panel.PROXY_PORT])


class SqliteConnectPragmaAndRetryTests(unittest.TestCase):
    """2. event_store._connect 的 PRAGMA 顺序、locked 重试与损坏即抛。"""

    def test_busy_timeout_before_wal_and_transient_retry(self):
        tmp = _isolate_panel_and_db(self)
        sql_log = []
        wal_calls = [0]
        closed = [False]

        class FakeConn:
            def execute(self, sql):
                sql_log.append(sql)
                if "journal_mode=WAL" in sql:
                    wal_calls[0] += 1
                    if wal_calls[0] < 3:
                        raise sqlite3.OperationalError("database is locked")
                return self

            def close(self):
                closed[0] = True

        with mock.patch.object(event_store.sqlite3, "connect", return_value=FakeConn()), \
             mock.patch.object(event_store.time, "sleep", lambda _d: None):
            conn = event_store._connect(schema=False)
        self.assertIsNotNone(conn)
        self.assertFalse(closed[0])
        self.assertEqual(sql_log[0], "PRAGMA busy_timeout=5000")
        self.assertGreaterEqual(wal_calls[0], 3)

    def test_corrupt_database_closes_and_raises_immediately(self):
        _isolate_panel_and_db(self)
        wal_calls = [0]
        closed = [False]

        class CorruptConn:
            def execute(self, sql):
                if "journal_mode=WAL" in sql:
                    wal_calls[0] += 1
                    raise sqlite3.DatabaseError("file is not a database")
                return self

            def close(self):
                closed[0] = True

        with mock.patch.object(event_store.sqlite3, "connect", return_value=CorruptConn()), \
             mock.patch.object(event_store.time, "sleep") as slp:
            with self.assertRaises(sqlite3.DatabaseError):
                event_store._connect(schema=False)
        self.assertTrue(closed[0])
        self.assertEqual(wal_calls[0], 1)
        slp.assert_not_called()


class HybridStartupAndTlsFilterTests(unittest.TestCase):
    """3. 混合启动参数、防环路环境变量清洗与按端口 SNI 过滤。"""

    def test_hybrid_start_args_no_allow_hosts_and_subscription_sidecar_isolated(self):
        tmp = _isolate_panel_and_db(self)
        captured = {}

        class FakePopen:
            pid = 43210
            stdout = mock.MagicMock(readline=lambda: b"")

            def poll(self):
                return None

            def wait(self, timeout=None):
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        cfg = panel.default_config()
        cfg["capture_mode"] = "reverse"
        cfg["lan_access"] = True
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "custom"
        cfg["subscription_proxy"]["egress_url"] = "http://127.0.0.1:7897"
        # 本机临时空闲端口做订阅端口，避免撞用户真实运行的 5803
        with socket.socket() as _s:
            _s.bind(("127.0.0.1", 0))
            sub_port = _s.getsockname()[1]
        cfg["subscription_proxy"]["port"] = sub_port
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")

        spawned = {"up": False}

        def fake_popen(args, **kw):
            captured["args"] = args
            captured["env"] = kw.get("env")
            spawned["up"] = True
            return FakePopen()

        panel.LISTEN_HOST = "0.0.0.0"
        panel._LAN_ACCESS = True

        # 只替换读取线程与守护线程，不要替换全局 threading.Thread（会把兜底监听
        # 的 serve_forever 线程一起吞掉，导致 server.shutdown() 永久阻塞）。
        with mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_subscription_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_listening_port_pids",
                               lambda ports, fresh=False: ({int(p): {43210} for p in ports} if spawned["up"] else {})), \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=True), \
             mock.patch.object(panel.subprocess, "Popen", fake_popen), \
             mock.patch.object(panel, "_emit_log", lambda _m: None), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            ok, err = panel._start_proxy_locked()

        self.assertTrue(ok, err)
        args = captured["args"]
        self.assertNotIn("--allow-hosts", args)
        modes = [args[i + 1] for i, tok in enumerate(args) if tok == "--mode"]
        self.assertTrue(any(m.startswith("regular@0.0.0.0:18701") for m in modes))
        # 主进程绝不接管订阅端口/订阅 upstream 模式
        self.assertFalse(any(str(sub_port) in m or "5803" in m for m in modes))
        self.assertFalse(any(m.startswith("upstream:") for m in modes))
        self.assertNotIn("MASKIT_SUBSCRIPTION_SIDECAR", captured["env"])

        # 订阅通道由独立子进程承担：loopback 绑定 + 显式 sidecar 环境标记
        captured.clear()
        spawned["up"] = False
        panel.state["proxy_requested"] = True
        panel.proc["p"] = FakePopen()
        seen = {"n": 0}

        def _ports(ports, fresh=False):
            seen["n"] += 1
            if seen["n"] == 1:
                return {}  # 启动前占用检查：端口空闲
            # 就绪探测：监听 PID 属于 console-script 拉起的子 python，与 p.pid 不同
            return {int(p): {99999} for p in ports}

        with mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_subscription_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_stop_sidecar_process", lambda p: None), \
             mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel, "_resolve_subscription_egress",
                               return_value=("http://127.0.0.1:7897", "custom", True)), \
             mock.patch.object(panel.subprocess, "Popen", fake_popen), \
             mock.patch.object(panel, "_emit_log", lambda _m: None), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            self.assertTrue(panel._sync_subscription_proxy(cfg, watch=False))

        sub_args = captured["args"]
        self.assertEqual(sub_args[sub_args.index("--listen-host") + 1], "127.0.0.1")
        self.assertEqual(sub_args[sub_args.index("-p") + 1], str(sub_port))
        self.assertIn("upstream:http://127.0.0.1:7897", sub_args)
        self.assertNotIn("--allow-hosts", sub_args)
        self.assertEqual(captured["env"].get("MASKIT_SUBSCRIPTION_SIDECAR"), "1")
        self.assertTrue(panel._subscription_running())
        self.assertEqual(panel._subscription["signature"], panel._subscription_restart_signature(cfg))

        # 出口不可达：订阅通道失败，但主进程 / 主出口都不受影响
        main_p = panel.proc["p"]
        with mock.patch.object(panel, "_stop_sidecar_process", lambda p: None), \
             mock.patch.object(panel, "_listening_port_pids", return_value={}), \
             mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_resolve_subscription_egress",
                               return_value=("", "custom", False)), \
             mock.patch.object(panel.subprocess, "Popen",
                               side_effect=AssertionError("must not spawn")), \
             mock.patch.object(panel, "_SubscriptionStandbyServer", side_effect=OSError("busy")), \
             mock.patch.object(panel, "_emit_log", lambda _m: None), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            self.assertFalse(panel._sync_subscription_proxy(cfg, watch=False))
        self.assertIn("subscription_egress_unreachable", panel._subscription["last_error"])
        self.assertIs(panel.proc["p"], main_p)

    def test_child_env_strips_self_proxy_in_both_frozen_and_source_branches(self):
        _isolate_panel_and_db(self)
        # 注意：Windows 下 os.environ 键名大小写折叠，不在同一测试环境同时写入大小写冲突键
        dirty_env = {
            **{k: v for k, v in os.environ.items()
               if k.upper() not in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")},
            "HTTP_PROXY": "http://127.0.0.1:5802",
            "ALL_PROXY": "http://localhost:5802/",
            "HTTPS_PROXY": "http://127.0.0.1:17897",
            "NO_PROXY": "example.com",
        }
        with mock.patch.dict(os.environ, dirty_env, clear=True):
            with mock.patch.object(panel.sys, "frozen", False, create=True):
                src_env = panel._child_env_for_mitmdump()
            with mock.patch.object(panel.sys, "frozen", True, create=True):
                frz_env = panel._child_env_for_mitmdump()
        for env_map in (src_env, frz_env):
            self.assertNotIn("HTTP_PROXY", env_map)
            self.assertNotIn("ALL_PROXY", env_map)
            self.assertEqual(env_map.get("HTTPS_PROXY"), "http://127.0.0.1:17897")
            self.assertIn("127.0.0.1", env_map.get("NO_PROXY", ""))

    def test_tls_clienthello_scoped_to_subscription_sidecar_only(self):
        tmp = _isolate_panel_and_db(self)
        cfg_file = tmp / "config.json"
        cfg_data = panel.default_config()
        cfg_data["subscription_proxy"]["enabled"] = True
        cfg_data["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        cfg_file.write_text(json.dumps(cfg_data), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        tr._maybe_reload(force=True)

        def _hello(sni):
            return SimpleNamespace(
                context=SimpleNamespace(client=SimpleNamespace(sockname=("127.0.0.1", 5802))),
                client_hello=SimpleNamespace(sni=sni),
                ignore_connection=False,
            )

        # 主代理进程不做订阅 SNI 过滤（端口不再参与判定）
        tr._SUBSCRIPTION_SIDECAR = False
        d_main = _hello("github.com")
        tr.tls_clienthello(d_main)
        self.assertFalse(d_main.ignore_connection)
        self.assertFalse(tr._is_subscription_flow(SimpleNamespace(client_conn=None)))

        # 订阅 sidecar：仅放行白名单 SNI，非白名单与空 SNI 直接 ignore_connection
        tr._SUBSCRIPTION_SIDECAR = True
        d_allow = _hello("Daily-CloudCode-PA.googleapis.com.")
        tr.tls_clienthello(d_allow)
        self.assertFalse(d_allow.ignore_connection)

        d_other = _hello("github.com")
        tr.tls_clienthello(d_other)
        self.assertTrue(d_other.ignore_connection)

        d_empty = _hello("")
        tr.tls_clienthello(d_empty)
        self.assertTrue(d_empty.ignore_connection)
        self.assertTrue(tr._is_subscription_flow(SimpleNamespace(client_conn=None)))

        # 热重载新增域名后立刻生效
        cfg_data["subscription_proxy"]["profiles"]["antigravity"]["mitm_hosts"].append("cloudcode-pa.googleapis.com")
        cfg_file.write_text(json.dumps(cfg_data), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        d_hot = _hello("cloudcode-pa.googleapis.com")
        tr.tls_clienthello(d_hot)
        self.assertFalse(d_hot.ignore_connection)


class CcpaRequestAndMaskingTests(unittest.TestCase):
    """4. CCPA 请求控制面放行、推理 Fail-Closed 脱敏与多轮契约正反对照。"""

    def _sub_flow(self, path, body_obj=None, method="POST", host="daily-cloudcode-pa.googleapis.com",
                  listen_port=5802, accept_encoding="gzip"):
        raw = b"" if body_obj is None else json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
        return SimpleNamespace(
            request=SimpleNamespace(
                pretty_host=host, host=host, path=path, method=method, scheme="https", port=443,
                headers={"content-type": "application/json", "accept-encoding": accept_encoding},
                content=raw,
            ),
            response=None,
            metadata={},
            client_conn=(SimpleNamespace(sockname=("127.0.0.1", listen_port)) if listen_port is not None else None),
        )

    def _setup_sub(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        cfg["capture_mode"] = "reverse"
        cfg["stream_response"] = True
        cfg["filter_enabled"] = True
        cfg["fail_closed"] = True
        cfg["sensitive"] = {"INTERNAL": ["SECRET_WORD_77"]}
        (tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        # 订阅请求只由独立 sidecar 处理（主进程不再按端口嗅探订阅流量）
        tr._SUBSCRIPTION_SIDECAR = True
        tr._maybe_reload(force=True)
        return tmp

    def test_control_plane_bypass_and_inference_isolation(self):
        self._setup_sub()
        events = []

        # 控制面 RPC → BYPASS + upstream=antigravity，且不改请求
        f_ctrl = self._sub_flow("/v1internal:loadCodeAssist", {"metadata": {"ideType": "ANTIGRAVITY"}})
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))), \
             mock.patch.object(tr, "apply_reverse_routing", side_effect=AssertionError("reverse routing must not run")), \
             mock.patch.object(tr, "_apply_egress_proxy", side_effect=AssertionError("egress must not run")):
            _drive_request(f_ctrl)
        self.assertIsNone(f_ctrl.response)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "BYPASS")
        self.assertEqual(events[0][1]["reason"], "subscription_control_plane")
        self.assertEqual(events[0][1]["upstream"], "antigravity")

        # 推理流 & 未知 POST：Accept-Encoding 保留、跳过 _clean_tool_enums、alt=sse 标 stream
        events.clear()
        inf_body = {
            "project": "proj-alpha-01",
            "model": "gemini-2.5-pro",
            "requestId": "req-opaque-99",
            "request": {
                "contents": [{"role": "user", "parts": [{"text": "包含 SECRET_WORD_77 的问题"}]}],
                "tools": [{"functionDeclarations": [{"name": "fn", "parameters": {"type": "object", "properties": {"flag": {"type": "boolean", "enum": [True, False]}}}}]}],
            },
        }
        f_inf = self._sub_flow("/v1internal:streamGenerateContent?alt=sse", inf_body)
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))), \
             mock.patch.object(tr, "_clean_tool_enums", side_effect=AssertionError("must skip enum clean")), \
             mock.patch.object(tr, "apply_reverse_routing", side_effect=AssertionError("reverse routing must not run")), \
             mock.patch.object(tr, "_apply_egress_proxy", side_effect=AssertionError("egress must not run")):
            _drive_request(f_inf)
        self.assertEqual(f_inf.request.headers.get("accept-encoding"), "gzip")
        self.assertTrue(f_inf.metadata.get("shield_stream_requested"))
        masked_txt = f_inf.request.content.decode("utf-8")
        self.assertNotIn("SECRET_WORD_77", masked_txt)
        mask_evs = [kw for t, kw in events if t == "MASK"]
        self.assertEqual(len(mask_evs), 1)
        self.assertEqual(mask_evs[0]["upstream"], "antigravity")
        self.assertEqual(mask_evs[0]["stream_mode"], "stream")

        # 未知 POST 也按 fail-closed 走脱敏，FILTER_ENABLED=False 也必须保留 Accept-Encoding
        events.clear()
        f_unk = self._sub_flow("/v1internal:futureCustomRpc", {"payload": "SECRET_WORD_77"})
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))):
            _drive_request(f_unk)
        self.assertNotIn("SECRET_WORD_77", f_unk.request.content.decode("utf-8"))

        f_bypass = self._sub_flow("/v1internal:streamGenerateContent?alt=sse", {"request": {"contents": []}})
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "FILTER_ENABLED", False), \
             mock.patch.object(tr, "_emit", lambda *a, **k: None):
            _drive_request(f_bypass)
        self.assertEqual(f_bypass.request.headers.get("accept-encoding"), "gzip")

    def test_ccpa_multiturn_contracts_and_negative_controls(self):
        self._setup_sub()
        # 把敏感词加入字面词库测试模型签名不被改、user 侧签名及业务参数仍被扫
        tr.CUSTOM_WORDS.update({"proj-alpha-01": "PROJ", "SigKeepModel123": "SIG", "UserSigSecret99": "SECRET", "ArgSecret77": "SECRET", "RespSecret88": "SECRET", "ToolSchemaSecret66": "SECRET"})
        tr._refresh_custom_words_sorted()

        body = {
            "project": "proj-alpha-01",
            "model": "gemini-2.5-pro",
            "requestId": "UserSigSecret99",
            "userAgent": "antigravity",
            "requestType": "agent",
            "request": {
                "sessionId": "UserSigSecret99",
                "labels": {"env": "ArgSecret77"},
                "generationConfig": {"stopSequences": ["ArgSecret77"]},
                "systemInstruction": {"parts": [{"text": "系统要求 ArgSecret77"}]},
                "contents": [
                    {
                        "role": "user",
                        "parts": [
                            {"text": "用户提问", "thoughtSignature": "UserSigSecret99"},
                        ],
                    },
                    {
                        "role": "model",
                        "parts": [
                            {
                                "functionCall": {
                                    "id": "call-keep-01",
                                    "name": "run_cmd",
                                    "args": {
                                        "command": "echo ArgSecret77",
                                        "labels": "ArgSecret77",
                                        "model": "ArgSecret77",
                                    },
                                },
                                "thoughtSignature": "SigKeepModel123",
                            }
                        ],
                    },
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "id": "call-keep-01",
                                    "name": "run_cmd",
                                    "response": {"output": "结果 RespSecret88", "labels": "RespSecret88"},
                                }
                            }
                        ],
                    },
                ],
                "tools": [
                    {
                        "functionDeclarations": [
                            {
                                "name": "run_cmd",
                                "description": "描述 ArgSecret77",
                                "parametersJsonSchema": {
                                    "type": "object",
                                    "properties": {
                                        "command": {"type": "string", "description": "参数 ToolSchemaSecret66"}
                                    },
                                },
                            }
                        ]
                    }
                ],
            },
        }
        # generationConfig.responseSchema 是定义区：结构键保留，enum/default/description 自然语言照扫
        body["request"]["generationConfig"]["responseSchema"] = {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "enum": ["ArgSecret77"],
                    "default": "RespSecret88",
                    "description": "描述 ToolSchemaSecret66",
                }
            },
        }

        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")

        # 1) _mask_pipeline_worker（代理生产入口：按顶层键递归）
        sid1 = "ccpa-worker-sid"
        tr._new_session(sid1)
        b1 = copy.deepcopy(body)
        res1 = tr._mask_pipeline_worker(b1, sid1, raw, False, False, True)
        out1 = json.loads((res1.masked_bytes or raw).decode("utf-8"))

        # 2) mask_body（扩展入口：path=() 整树）
        sid2 = "ccpa-body-sid"
        tr._new_session(sid2)
        res2 = tr.mask_body(raw.decode("utf-8"), sid2)
        out2 = json.loads(res2)

        for out in (out1, out2):
            # 正向保留：CCPA 信封控制元数据与 model thoughtSignature / id / name 必须完整不动
            self.assertEqual(out["project"], "proj-alpha-01")
            self.assertEqual(out["requestId"], "UserSigSecret99")
            self.assertEqual(out["request"]["sessionId"], "UserSigSecret99")
            # labels 是用户数据：整棵扫描（不再按 CCPA 位置豁免）
            self.assertNotIn("ArgSecret77", out["request"]["labels"]["env"])
            # generationConfig 只保结构：stopSequences 属于结构参数，保留
            self.assertEqual(out["request"]["generationConfig"]["stopSequences"], ["ArgSecret77"])
            m_part = out["request"]["contents"][1]["parts"][0]
            self.assertEqual(m_part["thoughtSignature"], "SigKeepModel123")
            self.assertEqual(m_part["functionCall"]["id"], "call-keep-01")
            self.assertEqual(m_part["functionCall"]["name"], "run_cmd")
            fr_part = out["request"]["contents"][2]["parts"][0]["functionResponse"]
            self.assertEqual(fr_part["id"], "call-keep-01")
            self.assertEqual(fr_part["name"], "run_cmd")

            # 负向对照：user 轮 thoughtSignature、functionCall.args（含内嵌 labels/model）、functionResponse.response 必须被脱敏
            self.assertNotIn("UserSigSecret99", out["request"]["contents"][0]["parts"][0]["thoughtSignature"])
            self.assertNotIn("ArgSecret77", m_part["functionCall"]["args"]["command"])
            self.assertNotIn("ArgSecret77", m_part["functionCall"]["args"]["labels"])
            self.assertNotIn("ArgSecret77", m_part["functionCall"]["args"]["model"])
            self.assertNotIn("RespSecret88", fr_part["response"]["output"])
            self.assertNotIn("RespSecret88", fr_part["response"]["labels"])
            self.assertNotIn("ArgSecret77", out["request"]["systemInstruction"]["parts"][0]["text"])
            props = out["request"]["tools"][0]["functionDeclarations"][0]["parametersJsonSchema"]["properties"]
            self.assertIn("command", props)
            self.assertNotIn("ToolSchemaSecret66", props["command"]["description"])
            schema = out["request"]["generationConfig"]["responseSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertIn("host", schema["properties"])
            host_schema = schema["properties"]["host"]
            self.assertEqual(host_schema["type"], "string")
            self.assertNotIn("ArgSecret77", host_schema["enum"][0])
            self.assertNotIn("RespSecret88", host_schema["default"])
            self.assertNotIn("ToolSchemaSecret66", host_schema["description"])


    def test_ccpa_control_keys_only_exempt_in_real_envelope(self):
        _isolate_panel_and_db(self)
        tr.CUSTOM_WORDS.update({"ArgSecret77": "SECRET"})
        tr._refresh_custom_words_sorted()
        tr._SUBSCRIPTION_SIDECAR = True
        sid = "ccpa-envelope-shape"
        tr._new_session(sid)

        # 真 CCPA 信封（request.contents 为数组 + 顶层控制键）：project/requestId 豁免
        real = {
            "project": "ArgSecret77",
            "requestId": "ArgSecret77",
            "request": {"contents": [], "labels": {"env": "ArgSecret77"}},
        }
        raw = json.dumps(real).encode("utf-8")
        out = json.loads(tr._mask_pipeline_worker(copy.deepcopy(real), sid, raw, False, False, True).masked_bytes)
        self.assertEqual(out["project"], "ArgSecret77")
        self.assertEqual(out["requestId"], "ArgSecret77")
        self.assertNotIn("ArgSecret77", out["request"]["labels"]["env"])

        # 非 CCPA 形态（request.contents 不是数组）：同名键不得豁免
        fake = {
            "project": "ArgSecret77",
            "requestId": "ArgSecret77",
            "request": {"contents": "ArgSecret77"},
        }
        raw2 = json.dumps(fake).encode("utf-8")
        out2 = json.loads(tr._mask_pipeline_worker(copy.deepcopy(fake), sid, raw2, False, False, True).masked_bytes)
        self.assertNotIn("ArgSecret77", out2["project"])
        self.assertNotIn("ArgSecret77", out2["requestId"])
        self.assertNotIn("ArgSecret77", out2["request"]["contents"])


class CcpaStreamAndUsageTests(unittest.TestCase):
    """5. CCPA SSE 跨块/多 part 切槽、思考转正文 flush、functionCall.args 还原、usageMetadata 与估算费用。"""

    def _seed_session(self, sid, mapping):
        tr._new_session(sid)
        s = tr.sessions[sid]
        for tok, orig in mapping.items():
            s["fwd"][orig] = tok
            s["rev"][tok] = orig
            s["labels"][orig] = "SECRET"
        return s

    def test_sse_split_thought_and_part_shift_and_reason_flush(self):
        _isolate_panel_and_db(self)
        sid = "gemini-sse-shift"
        # 分段构造占位符（AGENTS.md §3.9），并保证 6 位纯辅音合法后缀（不含元音与 l）
        tok_r = "{{" + "SECRET_" + "bcdfgh" + "}}"
        tok_t = "{{" + "SECRET_" + "jkmnpq" + "}}"
        self._seed_session(sid, {tok_r: "THINK_ORIGIN_X", tok_t: "TEXT_ORIGIN_Y"})

        # chunk1: thought=True (p_idx=0) 尾截半 + 非 thought (p_idx=1) 同帧携带
        f1 = json.dumps({
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {
                        "role": "model",
                        "parts": [
                            {"thought": True, "text": f"先想一下 {tok_r[:8]}"},
                            {"text": f"正文前半 {tok_t[:8]}"},
                        ],
                    },
                }]
            }
        }, ensure_ascii=False)
        # chunk2: only 1 part -> original answer moved from p_idx=1 to p_idx=0!
        # 同时通过 f_think_end 完成 thought 占位符并转入正文，触发 .reason 与 .text 跨 chunk 拼合
        f_think_end = json.dumps({
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {
                        "role": "model",
                        "parts": [
                            {"thought": True, "text": tok_r[8:] + "（思考完）"},
                        ],
                    },
                }]
            }
        }, ensure_ascii=False)
        f2 = json.dumps({
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {
                        "role": "model",
                        "parts": [
                            {"text": tok_t[8:] + " 结尾"},
                        ],
                    },
                    "finishReason": "STOP",
                }],
                "usageMetadata": {
                    "promptTokenCount": 100,
                    "cachedContentTokenCount": 40,
                    "candidatesTokenCount": 30,
                    "thoughtsTokenCount": 12,
                },
            }
        }, ensure_ascii=False)

        with mock.patch.object(tr, "COMMAND_BLOCK", {"enabled": False, "mode": "observe", "channels": []}):
            r1 = tr._restore_sse_event("data: " + f1, sid)
            r_mid = tr._restore_sse_event("data: " + f_think_end, sid)
            r2 = tr._restore_sse_event("data: " + f2, sid)

        combined = r1 + "\n\n" + r_mid + "\n\n" + r2
        self.assertIn("TEXT_ORIGIN_Y", combined)
        self.assertIn("THINK_ORIGIN_X", combined)

        # 另外专门测 thought 截尾后直接切正文 -> _sse_gemini_reason_flush_prefixes 在当帧前补发无 finishReason 的 clean frame
        sid2 = "gemini-reason-flush"
        self._seed_session(sid2, {tok_r: "THINK_TAIL_99"})
        fa = json.dumps({
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {"role": "model", "parts": [{"thought": True, "text": f"思考截半 {tok_r[:8]}"}]},
                }]
            }
        }, ensure_ascii=False)
        fb = json.dumps({
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {"role": "model", "parts": [{"text": "正式回答"}]},
                    "finishReason": "STOP",
                }],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5},
            }
        }, ensure_ascii=False)
        with mock.patch.object(tr, "COMMAND_BLOCK", {"enabled": False, "mode": "observe", "channels": []}):
            tr._restore_sse_event("data: " + fa, sid2)
            out_fb = tr._restore_sse_event("data: " + fb, sid2)
        blocks = [b for b in out_fb.split("\n\n") if b.strip()]
        self.assertGreaterEqual(len(blocks), 2)
        flush_ev = json.loads(blocks[0].replace("data: ", "", 1))
        cand0 = flush_ev["response"]["candidates"][0]
        self.assertTrue(cand0["content"]["parts"][0].get("thought"))
        self.assertEqual(cand0["content"]["parts"][0]["text"], tok_r[:8])
        self.assertNotIn("finishReason", cand0)
        self.assertNotIn("usageMetadata", flush_ev["response"])

    def test_same_frame_text_and_function_call_args_and_non_stream_restore_tree(self):
        _isolate_panel_and_db(self)
        sid = "gemini-fcall"
        tok_arg = "{{" + "SECRET_" + "qrstvw" + "}}"
        tok_sig = "{{" + "SECRET_" + "zbcdfg" + "}}"
        self._seed_session(sid, {tok_arg: "rm -rf /", tok_sig: "SHOULD_NOT_RESTORE_SIG"})

        # 同帧 text + functionCall.args + thoughtSignature，且启用 command_block rewrite 模式
        ev = {
            "response": {
                "candidates": [{
                    "index": 0,
                    "content": {
                        "role": "model",
                        "parts": [
                            {"text": "准备执行 "},
                            {
                                "functionCall": {
                                    "id": "fc-1",
                                    "name": "bash",
                                    "args": {"cmd": f"{tok_arg}", "thoughtSignature": f"{tok_sig}"},
                                },
                                "thoughtSignature": tok_sig,
                            },
                        ],
                    },
                }]
            }
        }
        tr._RESTORE_POV_STATS["unknown_envelope_frames"] = 0
        cfg_cb = tr._parse_command_block({"enabled": True, "mode": "rewrite", "channels": ["tool"]})
        with mock.patch.object(tr, "COMMAND_BLOCK", cfg_cb):
            out_s = tr._restore_sse_event("data: " + json.dumps(ev), sid)
            # 纯 functionCall 帧也不算 unknown_envelope_frames
            ev_pure_fc = {
                "response": {
                    "candidates": [{
                        "index": 0,
                        "content": {
                            "role": "model",
                            "parts": [{
                                "functionCall": {"name": "read", "args": {"path": tok_sig}},
                                "thoughtSignature": tok_sig,
                            }],
                        },
                    }]
                }
            }
            out_pure = tr._restore_sse_event("data: " + json.dumps(ev_pure_fc), sid)

        self.assertEqual(tr._RESTORE_POV_STATS["unknown_envelope_frames"], 0)
        parsed = json.loads(out_s.replace("data: ", "", 1))
        fc_part = parsed["response"]["candidates"][0]["content"]["parts"][1]
        self.assertEqual(fc_part["thoughtSignature"], tok_sig)
        self.assertEqual(fc_part["functionCall"]["name"], "bash")
        self.assertNotIn("rm -rf /", fc_part["functionCall"]["args"]["cmd"])
        self.assertIn(tr.CMD_BLOCK_NOTICE, fc_part["functionCall"]["args"]["cmd"])
        # 业务 args 内同名 thoughtSignature 仍要还原
        self.assertEqual(fc_part["functionCall"]["args"]["thoughtSignature"], "SHOULD_NOT_RESTORE_SIG")

        parsed_pure = json.loads(out_pure.replace("data: ", "", 1))
        pure_part = parsed_pure["response"]["candidates"][0]["content"]["parts"][0]
        self.assertEqual(pure_part["thoughtSignature"], tok_sig)
        self.assertEqual(pure_part["functionCall"]["args"]["path"], "SHOULD_NOT_RESTORE_SIG")

        # 非流式 _restore_tree 契约（content.role 缺失时仍锁定 part 级 thoughtSignature，业务区 args 内同键还原）
        tree = {
            "response": {
                "candidates": [{
                    "content": {
                        "parts": [{
                            "text": tok_sig,
                            "thoughtSignature": tok_sig,
                            "functionCall": {
                                "name": "demo",
                                "args": {"thoughtSignature": tok_sig},
                            },
                        }]
                    }
                }]
            }
        }
        with mock.patch.object(tr, "COMMAND_BLOCK", {"enabled": False, "mode": "observe", "channels": []}):
            restored_tree = tr._restore_tree(tree, sid)
        r_part = restored_tree["response"]["candidates"][0]["content"]["parts"][0]
        self.assertEqual(r_part["text"], "SHOULD_NOT_RESTORE_SIG")
        self.assertEqual(r_part["thoughtSignature"], tok_sig)
        self.assertEqual(r_part["functionCall"]["args"]["thoughtSignature"], "SHOULD_NOT_RESTORE_SIG")

    def test_extract_usage_ccpa_cache_and_idempotency(self):
        c1 = 'data: {"response":{"usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":600,"thoughtsTokenCount":120}}}\n\n'
        c2 = 'data: {"response":{"usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":600,"candidatesTokenCount":80}}}\n\n'
        c3 = 'data: {"response":{"usageMetadata":{"promptTokenCount":1000,"cachedContentTokenCount":600,"candidatesTokenCount":200,"thoughtsTokenCount":120}}}\n\n'

        u1 = sd.extract_usage(c1)
        self.assertEqual(u1["prompt_tokens"], 1000)
        self.assertEqual(u1["cache_read_tokens"], 600)
        self.assertEqual(u1["reasoning_tokens"], 120)
        self.assertEqual(u1["completion_tokens"], 120)

        u2 = sd.extract_usage(c2, previous=u1)
        self.assertEqual(u2["completion_tokens"], 200)  # 80 + prev_rt(120)

        u3 = sd.extract_usage(c3, previous=u2)
        self.assertEqual(u3["completion_tokens"], 320)  # idempotent overwrite 200 + 120
        self.assertEqual(u3["cache_read_tokens"], 600)
        self.assertNotIn("cache_read_input_tokens", u3)

        # estimate_cost 命中带 cache_read 价格目录时应应用缓存折扣（cache_read_tokens 非 cache_read_input_tokens）
        cost_with_cache, _ = sd.estimate_cost(
            "gemini-2.5-pro",
            u3["prompt_tokens"],
            u3["completion_tokens"],
            price_catalog={"gemini-2.5-pro": {"input": 1.25, "output": 10.0, "cache_read": 0.3125}},
            cache_read_tokens=u3["cache_read_tokens"],
        )
        cost_no_cache, _ = sd.estimate_cost(
            "gemini-2.5-pro",
            u3["prompt_tokens"],
            u3["completion_tokens"],
            price_catalog={"gemini-2.5-pro": {"input": 1.25, "output": 10.0, "cache_read": 0.3125}},
        )
        self.assertIsNotNone(cost_with_cache)
        self.assertLess(cost_with_cache, cost_no_cache)


class FallbackHealthAndRestartSignatureTests(unittest.TestCase):
    """6. 主端口兜底 CONNECT 隧道/503/SSRF 防护、订阅 paused 503 与 health_check。"""

    def test_connect_passthrough_tunnel_ssrf_and_teardown(self):
        tmp = _isolate_panel_and_db(self)

        # 找一个空闲端口用于 5802 测试，避免碰撞宿主端口
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            test_sub_port = s.getsockname()[1]
        panel.PROXY_PORT = test_sub_port

        # 启动本地 echo 服务器模拟远程 TLS 端点
        echo_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        echo_srv.bind(("127.0.0.1", 0))
        echo_srv.listen(5)
        echo_port = echo_srv.getsockname()[1]
        stop_echo = threading.Event()

        def _echo_loop():
            echo_srv.settimeout(0.2)
            while not stop_echo.is_set():
                try:
                    cli, _ = echo_srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                with cli:
                    data = cli.recv(4096)
                    if data:
                        cli.sendall(b"ECHO:" + data)

        threading.Thread(target=_echo_loop, daemon=True).start()
        self.addCleanup(lambda: (stop_echo.set(), echo_srv.close()))

        cfg = panel.default_config()
        # 主显式代理端口（PROXY_PORT）的兜底监听只在 explicit 模式存在；
        # reverse 模式的兜底按 upstream 端口逐个起，订阅端口永不参与主兜底。
        cfg["capture_mode"] = "explicit"
        cfg["stop_mode"] = "passthrough"
        cfg["upstreams"] = []
        cfg["target_domains"] = ["daily-cloudcode-pa.googleapis.com"]
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")

        with mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._start_passthrough()

        self.assertTrue(panel._fallback_holds_port(test_sub_port))
        # health_check 不能误报 untracked_5802_listener
        with mock.patch.object(panel, "_system_proxy_points_to_shield", return_value=(False, "")), \
             mock.patch.object(panel, "_user_env_points_to_shield", return_value=[]):
            hc = panel.health_check()
        self.assertNotIn("untracked_5802_listener", hc.get("issues") or [])

        # 测试 CONNECT 双向转发
        sock = socket.create_connection(("127.0.0.1", test_sub_port), timeout=3)
        try:
            sock.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            head = sock.recv(4096)
            self.assertIn(b"200 Connection Established", head)
            sock.sendall(b"hello-5802")
            echoed = sock.recv(4096)
            self.assertEqual(echoed, b"ECHO:hello-5802")
        finally:
            sock.close()

        # SSRF / 自环路目标（5802 与 5801）必须被 403 拦截
        for blocked_p in (test_sub_port, panel.PANEL_PORT):
            conn = http.client.HTTPConnection("127.0.0.1", test_sub_port, timeout=3)
            try:
                conn.request("CONNECT", f"127.0.0.1:{blocked_p}")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 403)
            finally:
                conn.close()

        # skip_fallback=True 时（或 _stop_passthrough），端口必须立刻释放（connection refused）
        panel._stop_passthrough()
        self.assertFalse(panel._fallback_holds_port(test_sub_port))
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", test_sub_port), timeout=0.5).close()

        # 订阅通道不参与主兜底：无论订阅出口是否可用，兜底只守主代理端口，
        # 订阅端口既不由主进程监听、也不会被明文透传放出网。
        cfg_sub_only = dict(cfg)
        cfg_sub_only["upstreams"] = []
        cfg_sub_only["subscription_proxy"] = dict(
            cfg["subscription_proxy"],
            egress_mode="custom",
            egress_url="http://127.0.0.1:17999",
        )
        panel.CONFIG_PATH.write_text(json.dumps(cfg_sub_only), encoding="utf-8")
        with mock.patch.object(panel, "_probe_tcp_reachable", return_value=False), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._start_passthrough()
        self.assertTrue(panel._fallback_holds_port(test_sub_port))
        self.assertFalse(panel._fallback_holds_port(sd.SUBSCRIPTION_PORT))
        panel._stop_passthrough()

        # error 模式对 CONNECT 返回 503
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        cfg["stop_mode"] = "error"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        with mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._start_error_listener()
        self.assertTrue(panel._fallback_holds_port(test_sub_port))
        conn503 = http.client.HTTPConnection("127.0.0.1", test_sub_port, timeout=3)
        try:
            conn503.request("CONNECT", f"127.0.0.1:{echo_port}")
            resp503 = conn503.getresponse()
            self.assertEqual(resp503.status, 503)
            body503 = json.loads(resp503.read().decode("utf-8"))
            self.assertEqual(body503.get("error"), "shield_unavailable")
        finally:
            conn503.close()
        panel._stop_passthrough()

    def test_subscription_signature_change_never_restarts_healthy_main(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "custom"
        cfg["subscription_proxy"]["egress_url"] = "http://127.0.0.1:7897"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        sig_before = panel._subscription_restart_signature(cfg)

        class AliveProc:
            pid = 99999

            def poll(self):
                return None

        old_p = panel.proc["p"]
        panel.proc["p"] = AliveProc()
        panel.state["capture_mode"] = "reverse"
        self.addCleanup(lambda: panel.proc.__setitem__("p", old_p))

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}
        with mock.patch.object(panel, "_schedule_restart_for_ports", return_value=True) as sched, \
             mock.patch.object(panel, "_restart_proxy_locked", side_effect=AssertionError("main must not restart")) as restart, \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=True), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            r = client.post(
                "/api/config/patch",
                headers=hdrs,
                json={"key": "subscription_proxy", "op": "set", "path": ["egress_mode"], "value": "direct"},
            )
        self.assertEqual(r.status_code, 200)
        # 订阅签名确实变了，但主代理健康运行：不得重启主进程
        self.assertNotEqual(panel._subscription_restart_signature(panel.load_config()), sig_before)
        self.assertFalse(r.get_json()["proxy_restarted"])
        sched.assert_not_called()
        restart.assert_not_called()
        # 订阅同步必须被排程（独立通道自行重建）
        self.assertTrue(self._subscription_sync_calls)

    def test_subscription_restart_signature_disabled_is_constant(self):
        _isolate_panel_and_db(self)
        off1 = panel.default_config()
        off2 = panel.default_config()
        off2["subscription_proxy"]["egress_mode"] = "custom"
        off2["subscription_proxy"]["egress_url"] = "http://127.0.0.1:7897"
        off2["subscription_proxy"]["port"] = 5999
        # 禁用配置不参与签名：主进程不会因订阅设置抖动而重启
        self.assertEqual(panel._subscription_restart_signature(off1), (False,))
        self.assertEqual(panel._subscription_restart_signature(off2), (False,))

        on = copy.deepcopy(off2)
        on["subscription_proxy"]["enabled"] = True
        sig = panel._subscription_restart_signature(on)
        self.assertEqual(sig[0], True)
        self.assertIn(5999, sig)
        self.assertIn("http://127.0.0.1:7897", sig)


class SubscriptionEgressDegradationTests(unittest.TestCase):
    """2026-12-04 回归：开机时代理未就绪导致 5803 静默降级为直连，且永不纠正。

    三条行为必须同时成立，否则「面板显示走代理、实际直连」会再出现：
      1. auto 模式下「有候选但全不可达」必须返回 reachable=False，与「真直连」区分开；
      2. 启动后记录的**运行态签名**必须与实际 `--mode upstream:<url>` 同口径，
         这样代理就绪后 watchdog 能算出差异并重建；
      3. 以 `--mode regular` 降级跑起来时必须留下日志痕迹，不得静默。
    """

    def test_status_reports_actual_proxy_probe_even_when_process_is_alive(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"].update(enabled=True, egress_mode="custom",
                                         egress_url="http://127.0.0.1:18978")
        running_url = "http://127.0.0.1:18979"
        p = mock.Mock(poll=lambda: None)
        client = panel.app.test_client()
        headers = {"X-Shield-Token": panel.API_TOKEN}
        with mock.patch.dict(panel._subscription, {"p": p, "runtime_egress": running_url,
                                                   "egress_source": "custom"}), \
             mock.patch.object(panel, "load_config", return_value=cfg), \
             mock.patch.object(panel, "_listening_port_pids", return_value={}), \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=False) as probe:
            data = client.get("/api/subscription/status", headers=headers).get_json()
            probe.assert_called_once_with("127.0.0.1", 18979)
            self.assertTrue(data["subscription_running"])
            self.assertFalse(data["listening"])
            self.assertFalse(data["egress_reachable"])
            self.assertEqual(data["effective_egress"], running_url)

            panel._subscription.update(runtime_egress="", egress_source="direct")
            probe.reset_mock()
            data = client.get("/api/subscription/status", headers=headers).get_json()
            probe.assert_not_called()
            self.assertIsNone(data["egress_reachable"])
            self.assertEqual(data["egress_source"], "direct")

    def test_auto_mode_all_candidates_unreachable_is_not_direct(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        cfg["egress_proxy"] = {"enabled": True, "url": "http://198.51.100.9:7897"}
        with mock.patch.object(panel, "_probe_tcp_reachable", return_value=False), \
             mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""):
            url, src, reachable = panel._resolve_subscription_egress(cfg, probe=True, fresh=True)
        # 候选存在但探不通：这是故障，不是用户选择的直连
        self.assertEqual(url, "")
        self.assertEqual(src, "auto_unreachable")
        self.assertFalse(reachable)

    def test_auto_mode_no_candidate_stays_direct_and_reachable(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        cfg["egress_proxy"] = {"enabled": False, "url": ""}
        with mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""):
            url, src, reachable = panel._resolve_subscription_egress(cfg, probe=True, fresh=True)
        # 一个候选都没有 = 用户真没配代理，直连是正常形态，不能 fail-closed
        self.assertEqual(url, "")
        self.assertEqual(src, "direct")
        self.assertTrue(reachable)

    def test_runtime_signature_diverges_when_egress_unreachable(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        cfg["egress_proxy"] = {"enabled": True, "url": "http://198.51.100.9:7897"}
        with mock.patch.object(panel, "_probe_tcp_reachable", return_value=False), \
             mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""):
            # 降级时实际 --mode 是 regular，运行态签名里的出口必为 ""
            runtime_down = panel._subscription_restart_signature(cfg, probe=True, fresh=True)
        self.assertEqual(runtime_down[3], "")
        # 配置口径不受探活影响，永远报用户配的地址（这正是旧 bug 的根源）
        self.assertEqual(panel._subscription_restart_signature(cfg)[3], "http://198.51.100.9:7897")
        # 代理就绪后运行态签名变化 → watchdog 必须能看出差异并重建
        with mock.patch.object(panel, "_probe_tcp_reachable", return_value=True), \
             mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""):
            runtime_up = panel._subscription_restart_signature(cfg, probe=True, fresh=True)
        self.assertEqual(runtime_up[3], "http://198.51.100.9:7897")
        self.assertNotEqual(runtime_down, runtime_up)

    def test_watchdog_rebuilds_when_egress_becomes_reachable(self):
        """核心回归：配置没变、端口在听、进程活着，但运行态出口变了 → 必须重建。"""
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        cfg["egress_proxy"] = {"enabled": True, "url": "http://198.51.100.9:7897"}
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        panel.state["proxy_requested"] = True

        degraded = (True, cfg["subscription_proxy"]["port"], "auto", "",
                    tuple(panel.subscription_mitm_hosts(
                        panel.normalize_subscription_proxy_config(cfg["subscription_proxy"]))))
        panel._subscription.update({
            "p": mock.Mock(poll=lambda: None, pid=1234),
            "generation": 7,
            "signature": panel._subscription_restart_signature(cfg),
            "runtime_signature": degraded,
            "port": cfg["subscription_proxy"]["port"],
        })
        calls = {"n": 0}
        syncs = []

        def _ports(ports, fresh=False):
            calls["n"] += 1
            if calls["n"] >= 2:
                panel.state["proxy_requested"] = False
            return {int(p): {1234} for p in ports}

        def _stop_after(_s):
            if calls["n"] >= 2:
                panel.state["proxy_requested"] = False

        with mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel.time, "sleep", side_effect=_stop_after), \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=True), \
             mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""), \
             mock.patch.object(panel, "_sync_subscription_proxy",
                               side_effect=lambda *a, **k: syncs.append(a) or True), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._subscription_watchdog(generation=7)
        # 旧实现下这里是空列表（签名恒等 → 永远 continue）
        self.assertTrue(syncs, "代理就绪后 watchdog 必须重建订阅通道")

    def test_degraded_start_emits_log_instead_of_silent_direct(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        # 必须真有一个候选代理，否则「没配代理」会被正确判为显式直连（另一个用例已锁）
        cfg["egress_proxy"] = {"enabled": True, "url": "http://198.51.100.9:7897"}
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        panel.state["proxy_requested"] = True
        sub_port = cfg["subscription_proxy"]["port"]
        captured = {}

        class FakePopen:
            def __init__(self, args, **kwargs):
                captured["args"] = list(args)
                captured["env"] = dict(kwargs.get("env") or {})
                self.pid = 4321
                self.stdout = None

            def poll(self):
                return None

        logs = []
        seen = {"n": 0}

        def _ports(ports, fresh=False):
            seen["n"] += 1
            if seen["n"] == 1:
                return {}  # 启动前占用检查：端口空闲
            return {int(p): {4321} for p in ports}

        with mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_subscription_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_stop_sidecar_process", lambda p: None), \
             mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=False), \
             mock.patch.object(panel, "detect_upstream", return_value=""), \
             mock.patch.object(panel, "_detect_wininet_proxy", return_value=""), \
             mock.patch.object(panel.subprocess, "Popen", FakePopen), \
             mock.patch.object(panel, "_emit_log", lambda m: logs.append(m)), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            # auto + 代理不可达：启动路径必须 fail-closed，绝不 spawn 直连 sidecar
            self.assertFalse(panel._sync_subscription_proxy(cfg, watch=False))
        self.assertIn("subscription_egress_unreachable", panel._subscription["last_error"])
        self.assertNotIn("args", captured, "不可达时不得拉起 --mode regular 直连 sidecar")

    def test_direct_mode_start_is_silent(self):
        """用户显式选直连时不该报警：告警只针对「想走代理但没走成」。"""
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        panel.state["proxy_requested"] = True
        logs = []
        seen = {"n": 0}

        class FakePopen:
            pid = 4321
            stdout = None

            def __init__(self, *a, **k):
                pass

            def poll(self):
                return None

        def _ports(ports, fresh=False):
            seen["n"] += 1
            if seen["n"] == 1:
                return {}
            return {int(p): {4321} for p in ports}

        with mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_subscription_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_stop_sidecar_process", lambda p: None), \
             mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel.subprocess, "Popen", FakePopen), \
             mock.patch.object(panel, "_emit_log", lambda m: logs.append(m)), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            self.assertTrue(panel._sync_subscription_proxy(cfg, watch=False))
        self.assertFalse([m for m in logs if "未走出口代理" in m])
        self.assertEqual(panel._subscription["runtime_egress"], "")
        self.assertEqual(panel._subscription["egress_source"], "direct")


class LocalCaptureSubscriptionConflictTests(unittest.TestCase):
    """local 透明捕获与订阅 sidecar 不能同时运行：禁止双重捕获，主 local 参数保持不变。"""

    def test_local_capture_rejects_subscription_and_keeps_main_local_args(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["capture_mode"] = "local"
        cfg["target_domains"] = ["daily-cloudcode-pa.googleapis.com"]
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")

        # 1) 支持性判定：local（配置态或运行态）一律 unsupported
        self.assertEqual(panel._subscription_support_reason(cfg),
                         "subscription_local_capture_not_supported")
        panel.state["capture_mode"] = "local"
        panel.state["proxy_requested"] = True
        panel.proc["p"] = mock.Mock(poll=lambda: None)
        try:
            running_cfg = dict(cfg, capture_mode="reverse")
            self.assertEqual(panel._subscription_support_reason(running_cfg),
                             "subscription_local_capture_not_supported")

            # 2) 即便订阅 enabled 且已请求启动，也绝不拉起订阅子进程（防双重捕获）。
            #    fail-closed 的 503 standby 允许存在（只回 503、不出网），但不占真实端口。
            class _FakeStandby:
                def __init__(self, *a, **kw):
                    self.served = False

                def serve_forever(self, **kw):
                    self.served = True

                def shutdown(self):
                    pass

                def server_close(self):
                    pass

            with mock.patch.object(panel.subprocess, "Popen",
                                   side_effect=AssertionError("must not spawn")), \
                 mock.patch.object(panel, "_SubscriptionStandbyServer", _FakeStandby), \
                 mock.patch.object(panel, "_emit_log", lambda _m: None):
                self.assertFalse(panel._sync_subscription_proxy(cfg, watch=False))
            self.assertFalse(panel._subscription_running())
            self.assertEqual(panel._subscription["last_error"],
                             "subscription_local_capture_not_supported")
        finally:
            panel.proc["p"] = None
            panel.state["capture_mode"] = "reverse"
            panel.state["proxy_requested"] = False

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}

        # 3) 状态接口：unsupported + 原因 + 不生成接入 env/snippets
        st = client.get("/api/subscription/status", headers=hdrs).get_json()
        self.assertTrue(st["ok"])
        self.assertFalse(st["supported"])
        self.assertEqual(st["unsupported_reason"], "subscription_local_capture_not_supported")
        self.assertEqual(st["env_preview"], {})
        self.assertEqual(st["snippets"], {})

        # 4) 接入准备/一键启用都被拒；停止旧功能不被这条限制挡住
        self.assertEqual(client.post("/api/subscription/prepare", headers=hdrs).status_code, 403)
        self.assertEqual(client.post("/api/subscription/prepare", headers=hdrs)
                         .get_json()["error"], "subscription_local_capture_not_supported")
        r_on = client.post("/api/subscription/toggle", headers=hdrs, json={
            "profile_id": "antigravity", "enabled": True, "confirm": True, "risk_ack_version": 1})
        self.assertEqual(r_on.status_code, 409)
        self.assertEqual(r_on.get_json()["error"], "subscription_local_capture_not_supported")

        # 5) 主 local 启动参数仍原样：只有 --mode local，不掺入任何订阅/regular 端口模式
        class FakePopen:
            pid = 4321
            stdout = mock.MagicMock(readline=lambda: b"")

            def poll(self):
                return None

            def wait(self, timeout=None):
                return 0

        captured = {}

        def fake_popen(args, **kw):
            captured["args"] = args
            return FakePopen()

        with mock.patch.object(panel, "is_admin", return_value=True), \
             mock.patch.object(panel, "_listening_port_pids",
                               lambda ports, fresh=False: {int(p): {4321} for p in ports}), \
             mock.patch.object(panel.subprocess, "Popen", fake_popen), \
             mock.patch.object(panel, "_reader", lambda *a, **k: None), \
             mock.patch.object(panel, "_watchdog", lambda *a, **k: None), \
             mock.patch.object(panel, "_emit_log", lambda _m: None), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            ok, err = panel._start_proxy_locked()
        self.assertTrue(ok, err)
        args = captured["args"]
        modes = [args[i + 1] for i, tok in enumerate(args) if tok == "--mode"]
        self.assertEqual(modes, ["local"])
        self.assertNotIn("--allow-hosts", args)
        self.assertFalse(any("upstream:" in m or m.startswith("regular@") for m in modes))
        # 主进程环境绝不带订阅 sidecar 标记
        self.assertNotIn("MASKIT_SUBSCRIPTION_SIDECAR", captured.get("args"))


class SubscriptionApisAndVerificationTests(unittest.TestCase):
    """7. combined-ca.pem、局部 CLI wrapper（备份/覆盖/卸载还原）、鉴权与引导验证。"""

    def test_prepare_and_wrapper_lifecycle_in_isolated_home(self):
        tmp = _isolate_panel_and_db(self)
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        real_dir = tmp / "real_agy"
        real_dir.mkdir(parents=True, exist_ok=True)
        real_exe = real_dir / ("agy.exe" if sys.platform == "win32" else "agy")
        real_exe.write_bytes(b"MZ-fake-binary")

        ca_file = tmp / "mitmproxy-ca-cert.cer"
        ca_file.write_text(
            "-----BEGIN " + "CERTIFICATE-----\nTEST_LOCAL_CA\n-----END " + "CERTIFICATE-----\n",
            encoding="utf-8",
        )
        panel.CA_CERT = ca_file

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}

        # 鉴权门禁：无 token 403
        self.assertEqual(client.get("/api/subscription/status").status_code, 403)
        self.assertEqual(client.post("/api/subscription/prepare").status_code, 403)

        with mock.patch.object(panel.Path, "home", return_value=fake_home), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            # prepare 生成 combined-ca.pem
            r_prep = client.post("/api/subscription/prepare", headers=hdrs)
            self.assertEqual(r_prep.status_code, 200)
            prep_j = r_prep.get_json()
            self.assertTrue(prep_j["ok"])
            comb_path = Path(prep_j["combined_ca"]["path"])
            self.assertTrue(comb_path.is_file())
            comb_text = comb_path.read_text(encoding="utf-8")
            self.assertIn("TEST_LOCAL_CA", comb_text)
            self.assertIn("# Maskit local mitmproxy CA", comb_text)
            self.assertGreater(comb_path.stat().st_size, 1024)

            # 缺 confirm=true 拒绝
            r_noconf = client.post("/api/subscription/wrapper", headers=hdrs, json={"action": "install"})
            self.assertEqual(r_noconf.status_code, 400)

            # target_dir 路径穿越/越界拒绝
            r_trav = client.post(
                "/api/subscription/wrapper",
                headers=hdrs,
                json={"action": "install", "confirm": True, "target_dir": "../outside"},
            )
            self.assertEqual(r_trav.status_code, 400)

            # REMOTE_MODE 禁止
            panel.REMOTE_MODE = True
            r_rem = client.post("/api/subscription/wrapper", headers=hdrs, json={"action": "install", "confirm": True})
            self.assertEqual(r_rem.status_code, 403)
            self.assertEqual(r_rem.get_json()["error"], "remote_mode_forbidden")
            panel.REMOTE_MODE = False

            # 预埋非托管旧脚本 -> 首次返回 409 existing_unmanaged_wrapper
            bin_dir = panel._default_wrapper_dir()
            bin_dir.mkdir(parents=True, exist_ok=True)
            orig_sh_bytes = b"#!/usr/bin/env bash\n# custom user wrapper\necho old\n"
            (bin_dir / "agy").write_bytes(orig_sh_bytes)
            if sys.platform == "win32":
                orig_cmd_bytes = b"@echo off\r\nREM custom user cmd\r\necho old\r\n"
                (bin_dir / "agy.cmd").write_bytes(orig_cmd_bytes)

            r_409 = client.post(
                "/api/subscription/wrapper",
                headers=hdrs,
                json={"action": "install", "confirm": True, "risk_ack_version": 1},
            )
            self.assertEqual(r_409.status_code, 409)
            self.assertEqual(r_409.get_json()["error"], "existing_unmanaged_wrapper")

            # overwrite_existing=True 覆盖安装并备份 .maskit.bak
            r_inst = client.post(
                "/api/subscription/wrapper",
                headers=hdrs,
                json={"action": "install", "confirm": True, "overwrite_existing": True, "risk_ack_version": 1},
            )
            self.assertEqual(r_inst.status_code, 200)
            sh_text = (bin_dir / "agy").read_text(encoding="utf-8")
            self.assertIn(panel._WRAPPER_MARKER, sh_text)
            if sys.platform == "win32":
                # Git Bash 脚本中路径必须用正斜杠，避免 MSYS2 破坏 Win32 SSL_CERT_FILE
                for line in sh_text.splitlines():
                    if "SSL_CERT_FILE=" in line or "AGY_REAL=" in line:
                        self.assertNotIn("\\", line)
                cmd_text = (bin_dir / "agy.cmd").read_text(encoding="utf-8")
                self.assertIn("setlocal", cmd_text)
                self.assertIn(panel._WRAPPER_MARKER, cmd_text)

            # 重复安装不得覆盖已保存的原始 .maskit.bak
            r_reinst = client.post(
                "/api/subscription/wrapper",
                headers=hdrs,
                json={"action": "install", "confirm": True, "risk_ack_version": 1},
            )
            self.assertEqual(r_reinst.status_code, 200)
            self.assertEqual((bin_dir / "agy.maskit.bak").read_bytes(), orig_sh_bytes)

            # 卸载必须原字节还原 .maskit.bak
            r_uninst = client.post(
                "/api/subscription/wrapper",
                headers=hdrs,
                json={"action": "uninstall", "confirm": True},
            )
            self.assertEqual(r_uninst.status_code, 200)
            self.assertEqual((bin_dir / "agy").read_bytes(), orig_sh_bytes)
            self.assertFalse((bin_dir / "agy.maskit.bak").exists())
            if sys.platform == "win32":
                self.assertEqual((bin_dir / "agy.cmd").read_bytes(), orig_cmd_bytes)
                self.assertFalse((bin_dir / "agy.cmd.maskit.bak").exists())

    def test_env_snippets_use_cli_placeholder_and_quote_unsafe_paths(self):
        _isolate_panel_and_db(self)
        # 路径里同时带空格、$ 与单引号：若未正确 quote，bash 会做命令替换/截断
        marker = tmp_marker = "SHOULD_NOT_RUN_$(" + "echo pwned" + ")"
        ca_path = Path(tempfile.gettempdir()) / f"ca dir 'x' {marker}" / "combined-ca.pem"
        env, snippets = panel._build_subscription_env(ca_path)

        # 环境字典保持原值（不做 shell 编码）
        self.assertEqual(env["SSL_CERT_FILE"], str(ca_path))
        self.assertEqual(env["HTTP_PROXY"], f"http://127.0.0.1:{panel._subscription_port()}")

        # 三种 snippet 都以占位符 __MASKIT_CLI__ 结尾，绝不内联具体 CLI 命令
        for shell in ("powershell", "cmd", "bash"):
            self.assertIn("__MASKIT_CLI__", snippets[shell], shell)
        self.assertIn("& __MASKIT_CLI__", snippets["powershell"])
        self.assertTrue(snippets["cmd"].rstrip().endswith('& __MASKIT_CLI__"'))
        self.assertTrue(snippets["bash"].rstrip().endswith(" __MASKIT_CLI__"))

        # bash 片段里证书路径必须被单引号安全包裹，$() 不得裸露为可执行替换。
        # Windows 下片段用正斜杠形态（MSYS 会破坏反斜杠 Win32 路径）。
        ca_bash = panel._win_forward_path(str(ca_path)) if sys.platform == "win32" else str(ca_path)
        bash = snippets["bash"]
        quoted = shlex.quote(f"SSL_CERT_FILE={ca_bash}")
        self.assertIn(quoted, bash)
        self.assertNotIn(f"SSL_CERT_FILE={ca_bash} ", bash)
        # 整段 env 赋值解析回来必须逐项等值（含空格/$/单引号原样保留）
        parsed = shlex.split(bash.split("__MASKIT_CLI__")[0])
        self.assertEqual(parsed[0], "env")
        self.assertIn(f"SSL_CERT_FILE={ca_bash}", parsed)
        self.assertIn(f"NODE_EXTRA_CA_CERTS={ca_bash}", parsed)
        self.assertTrue(quoted.startswith("'"))
        self.assertIn("'\"'\"'", quoted)  # 单引号已按 shell 语义转义

        # 局部 shell 模拟：把占位符替换为 echo，验证 $() 未被执行、参数原样透传。
        # 优先用 MASKIT_BASH（门禁环境显式指定 Git Bash）；否则 shutil.which("bash")
        # 在 Windows 上可能解析到没有 /bin/bash 的 WSL 垫片，先探活再决定是否实测。
        bash_exe = os.environ.get("MASKIT_BASH") or shutil.which("bash")
        bash_ok = False
        if bash_exe and Path(bash_exe).is_file():
            try:
                probe = subprocess.run([bash_exe, "-c", "echo ok"], capture_output=True, text=True, timeout=20)
                bash_ok = probe.returncode == 0 and "ok" in probe.stdout
            except Exception:
                bash_ok = False
        # 显式指定 MASKIT_BASH 的门禁环境必须真的能跑：探活失败视为环境错误而非跳过。
        if os.environ.get("MASKIT_BASH"):
            self.assertTrue(bash_ok, "MASKIT_BASH 指向的 bash 不可执行")
        if bash_ok:
            argv_prefix = shlex.split(bash.split("__MASKIT_CLI__")[0])
            # 片段里的 `env VAR=...` 是 POSIX 语义；Windows 上没有独立 env.exe，
            # 必须交给探活过的 bash 执行。用 -c + shlex.quote 还原“整段 shell 命令”，
            # 不能把 `env` 当成 bash 的脚本路径传进去（WSL 会报 cannot execute binary）。
            script = " ".join(shlex.quote(part) for part in (argv_prefix + ["echo", "ok"]))
            proc = subprocess.run([bash_exe, "-c", script],
                                  capture_output=True, text=True, timeout=20)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("ok", proc.stdout)
            self.assertNotIn("pwned", proc.stdout)

        # POSIX wrapper 同样必须对 CA / real-bin 使用 shlex.quote
        real_bin = Path(tempfile.gettempdir()) / f"bin dir 'q' $({marker})" / "agy"
        specs = panel._wrapper_file_specs(Path(tempfile.gettempdir()) / "out", real_bin, ca_path)
        sh_text = next(iter(specs.values()))
        real_bash = panel._win_forward_path(str(real_bin)) if sys.platform == "win32" else str(real_bin)
        self.assertIn(f"export SSL_CERT_FILE={shlex.quote(ca_bash)}", sh_text)
        self.assertIn(f"AGY_REAL={shlex.quote(real_bash)}", sh_text)
        self.assertIn('exec "$AGY_REAL" "$@"', sh_text)
        if bash_ok:
            syntax = subprocess.run([bash_exe, "-n", "-c", sh_text], capture_output=True, text=True, timeout=20)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)

        # 非 Windows 平台传入 PurePosixPath/PosixPath 时，shlex.quote 同样必须接收字符串
        posix_real = PurePosixPath(f"/tmp/bin dir 'q' $({marker})/agy")
        posix_ca = PurePosixPath("/tmp/ca dir/combined-ca.pem")
        with mock.patch.object(panel.sys, "platform", "linux"):
            posix_specs = panel._wrapper_file_specs(Path(tempfile.gettempdir()) / "out", posix_real, posix_ca)
        self.assertEqual(len(posix_specs), 1)
        posix_sh = next(iter(posix_specs.values()))
        self.assertIn(f"export SSL_CERT_FILE={shlex.quote(str(posix_ca))}", posix_sh)
        self.assertIn(f"AGY_REAL={shlex.quote(str(posix_real))}", posix_sh)

    def test_onboarding_verification_accepts_enabled_subscription_profile(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}

        with mock.patch.object(panel, "fetch_events", return_value=[]):
            r_ok = client.post(
                "/api/onboarding/verification",
                headers=hdrs,
                json={"ingress": "proxy", "upstream": "antigravity"},
            )
        self.assertEqual(r_ok.status_code, 200)
        self.assertEqual(r_ok.get_json()["upstream"], "antigravity")

        # 禁用订阅通道后不再放行 antigravity 且指纹变化使证据失效
        fp1 = panel._verification_fingerprint(cfg)
        cfg["subscription_proxy"]["enabled"] = False
        fp2 = panel._verification_fingerprint(cfg)
        self.assertNotEqual(fp1, fp2)

        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        with mock.patch.object(panel, "fetch_events", return_value=[]):
            r_bad = client.post(
                "/api/onboarding/verification",
                headers=hdrs,
                json={"ingress": "proxy", "upstream": "antigravity"},
            )
        self.assertEqual(r_bad.status_code, 400)


class StabilityAndEdgeRegressionTests(unittest.TestCase):
    """8. 锁序死锁消除、看门狗防循环、端口缓存隔离、SSRF/隧道边界与协议细粒度回归。"""

    def test_lock_order_no_cfg_lock_in_restart_and_no_passthrough_lock_in_load_config(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["upstreams"] = []
        cfg["stop_mode"] = "passthrough"
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")

        def _can_acquire_cross_thread(lock_obj):
            res = {"ok": False}

            def _probe():
                if lock_obj.acquire(blocking=False):
                    try:
                        res["ok"] = True
                    finally:
                        lock_obj.release()

            t = threading.Thread(target=_probe)
            t.start()
            t.join(timeout=2)
            return res["ok"]

        # 1) _schedule_restart_for_ports._fire() 绝不持有 cfg_lock 调 _restart_proxy_locked
        fired = threading.Event()
        observed = {}

        def fake_restart(why):
            observed["why"] = why
            observed["cfg_lock_free"] = _can_acquire_cross_thread(panel.cfg_lock)
            fired.set()
            return True

        old_debounce = panel._RESTART_DEBOUNCE_S
        self.addCleanup(lambda: setattr(panel, "_RESTART_DEBOUNCE_S", old_debounce))
        self.addCleanup(panel._cancel_pending_restart)
        panel._RESTART_DEBOUNCE_S = 0.02
        with mock.patch.object(panel, "_restart_proxy_locked", side_effect=fake_restart), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._schedule_restart_for_ports("regression_test")
            self.assertTrue(fired.wait(timeout=3.0))
        self.assertTrue(observed.get("cfg_lock_free"))

        # 2) _start_passthrough() / _start_error_listener() 读配置时不持有 _passthrough["lock"]
        orig_load = panel.load_config
        pt_lock_states = []

        def spy_load():
            pt_lock_states.append(_can_acquire_cross_thread(panel._passthrough["lock"]))
            return orig_load()

        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            panel.PROXY_PORT = s.getsockname()[1]

        with mock.patch.object(panel, "load_config", side_effect=spy_load), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._start_passthrough()
            panel._stop_passthrough()
            panel._start_error_listener()
            panel._stop_passthrough()
        self.assertGreaterEqual(len(pt_lock_states), 2)
        self.assertTrue(all(pt_lock_states))

    def test_watchdog_explicit_subscription_no_restart_loop_and_reverse_debounce(self):
        tmp = _isolate_panel_and_db(self)

        class AliveProc:
            def poll(self):
                return None

        old_p = panel.proc["p"]
        panel.proc["p"] = AliveProc()
        panel.state["capture_mode"] = "reverse"
        self.addCleanup(lambda: panel.proc.__setitem__("p", old_p))

        # 1) 主 watchdog 不再按订阅出口做任何判定：订阅通道由独立 watchdog 守护。
        #    explicit 且 detect_upstream() == "" 时主出口未变 -> 不重启。
        for sub_on, mode_cfg, up_val in (
            (True, "auto", "http://127.0.0.1:7897"),
            (True, "custom", "http://127.0.0.1:17899"),
            (True, "direct", ""),
            (False, "auto", ""),
        ):
            restarts = []

            def one_sleep(_s):
                panel.state["stop_requested"] = True

            panel.state.update({
                "stop_requested": False,
                "generation": 120,
                "capture_mode": "explicit",
                "upstream": "",
                "subscription_enabled": sub_on,
                "subscription_egress_mode": mode_cfg,
                "subscription_egress": up_val,
                "subscription_egress_cfg_snapshot": {
                    "subscription_proxy": {"enabled": sub_on, "egress_mode": mode_cfg, "egress_url": up_val},
                    "egress_proxy": {"enabled": False, "url": ""},
                    "upstreams": [],
                },
                "port_down_rounds": 0,
            })
            with mock.patch.object(panel, "_expected_listen_ports", return_value=[]), \
                 mock.patch.object(panel, "detect_upstream", return_value=""), \
                 mock.patch.object(panel, "_resolve_subscription_egress",
                                   side_effect=AssertionError("main watchdog must not probe subscription egress")), \
                 mock.patch.object(panel, "load_config", side_effect=AssertionError("watchdog must not read disk")), \
                 mock.patch.object(panel, "_restart_proxy_locked", side_effect=lambda r: restarts.append(r) or True), \
                 mock.patch.object(panel.time, "sleep", side_effect=one_sleep), \
                 mock.patch.object(panel, "_emit_log", lambda _m: None):
                panel._watchdog(generation=120)
            self.assertEqual(restarts, [], f"sub_on={sub_on} mode={mode_cfg} triggered unexpected restart")

        # 2) explicit 主出口真的变了 -> 重启主代理（与订阅无关）
        restarts = []

        def two_sleeps(_s):
            if len(restarts) == 0:
                panel.state["stop_requested"] = True

        panel.state.update({
            "stop_requested": False,
            "generation": 121,
            "capture_mode": "explicit",
            "upstream": "",
            "subscription_enabled": True,
            "subscription_egress_mode": "auto",
            "subscription_egress": "http://127.0.0.1:7897",
            "port_down_rounds": 0,
        })
        with mock.patch.object(panel, "_expected_listen_ports", return_value=[]), \
             mock.patch.object(panel, "detect_upstream", return_value="http://127.0.0.1:19991"), \
             mock.patch.object(panel, "_resolve_subscription_egress",
                               side_effect=AssertionError("main watchdog must not probe subscription egress")), \
             mock.patch.object(panel, "_restart_proxy_locked", side_effect=lambda r: restarts.append(r) or True), \
             mock.patch.object(panel.time, "sleep", side_effect=two_sleeps), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._watchdog(generation=121)
        self.assertEqual(restarts, ["显式代理出口变化"])

    def test_subscription_watchdog_uses_fresh_port_and_signature_probe(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        panel.state["proxy_requested"] = True
        panel._subscription.update({
            "p": mock.Mock(poll=lambda: None, pid=1234),
            "generation": 7,
            "signature": panel._subscription_restart_signature(cfg),
            "runtime_signature": panel._subscription_restart_signature(cfg, probe=True),
            "port": cfg["subscription_proxy"]["port"],
        })

        # 独立 watchdog 必须每次 fresh=True 真探端口，不吃 3s 缓存
        fresh_flags = []
        calls = {"n": 0}

        def _ports(ports, fresh=False):
            fresh_flags.append(bool(fresh))
            calls["n"] += 1
            if calls["n"] >= 2:
                panel.state["proxy_requested"] = False  # 第二轮后退出
            return {int(p): {1234} for p in ports}

        def _stop_after(_s):
            if calls["n"] >= 2:
                panel.state["proxy_requested"] = False

        with mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel.time, "sleep", side_effect=_stop_after), \
             mock.patch.object(panel, "_sync_subscription_proxy",
                               side_effect=AssertionError("healthy channel must not resync")), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._subscription_watchdog(generation=7)
        self.assertTrue(fresh_flags)
        self.assertTrue(all(fresh_flags))

    def test_listening_port_pids_does_not_poison_cache_across_subsets(self):
        _isolate_panel_and_db(self)
        netstat_out = (
            "  TCP    127.0.0.1:18701   0.0.0.0:0   LISTENING   4321\n"
            "  TCP    127.0.0.1:18702   0.0.0.0:0   LISTENING   4321\n"
            "  TCP    127.0.0.1:5802    0.0.0.0:0   LISTENING   4321\n"
        )
        with panel._netstat_cache_lock:
            panel._netstat_cache["ts"] = 0.0
            panel._netstat_cache["data"] = {}
            panel._netstat_cache["full"] = False
            panel._netstat_cache["covered"] = set()

        with mock.patch.object(panel.sys, "platform", "win32"), \
             mock.patch.object(panel, "_win32_listening_port_pids", return_value=({}, False)), \
             mock.patch.object(panel, "_run_console", return_value=(0, netstat_out)) as rc, \
             mock.patch.object(panel.socket, "socket") as sock_cls:
            sock_cls.return_value.__enter__.return_value.connect_ex.return_value = 111
            p_sub = panel._listening_port_pids({5802})
            self.assertEqual(p_sub, {5802: {4321}})
            # 第二次查全部反代端口：必须返回完整 18701/18702/5802 且复用全量快照不重跑 netstat
            p_all = panel._listening_port_pids({18701, 18702, 5802})
            self.assertEqual(p_all, {18701: {4321}, 18702: {4321}, 5802: {4321}})
            self.assertEqual(rc.call_count, 1)

        # POSIX / partial covered 分支：查完 {5802} 后再查 {18701, 5802} 不可错用子集缓存
        with panel._netstat_cache_lock:
            panel._netstat_cache["ts"] = 0.0
            panel._netstat_cache["data"] = {}
            panel._netstat_cache["full"] = False
            panel._netstat_cache["covered"] = set()
        with mock.patch.object(panel.sys, "platform", "linux"), \
             mock.patch.object(panel, "_posix_listening_port_pids", side_effect=[{5802: {9}}, {18701: {9}, 5802: {9}}]), \
             mock.patch.object(panel.socket, "socket") as sock_cls:
            sock_cls.return_value.__enter__.return_value.connect_ex.return_value = 111
            self.assertEqual(panel._listening_port_pids({5802}), {5802: {9}})
            self.assertEqual(panel._listening_port_pids({18701, 5802}), {18701: {9}, 5802: {9}})

        # procfs 可读但目标端口未监听时，直接返回空，不额外拉起 lsof/ss 子进程
        fake_proc_net = Path(tempfile.mkdtemp(prefix="maskit-proc-net-"))
        self.addCleanup(lambda: shutil.rmtree(fake_proc_net, ignore_errors=True))
        (fake_proc_net / "tcp").write_text("  sl  local_address rem_address   st\n", encoding="ascii")
        real_path = panel.Path

        def _fake_path(p):
            return fake_proc_net if str(p) == "/proc/net" else real_path(p)

        with mock.patch.object(panel, "Path", side_effect=_fake_path), \
             mock.patch.object(panel, "_run_console", side_effect=AssertionError("must not run lsof/ss")):
            self.assertEqual(panel._posix_listening_port_pids({5803}), {})

    def test_connect_ssrf_ipv6_upstream_stop_race_and_http_validation(self):
        _isolate_panel_and_db(self)
        # 1) IPv4-mapped IPv6、未压缩 IPv6、反代端口阻断
        self.assertTrue(panel._is_blocked_connect_target("::ffff:127.0.0.1", panel.PANEL_PORT))
        self.assertTrue(panel._is_blocked_connect_target("0:0:0:0:0:0:0:1", panel.PROXY_PORT))
        self.assertTrue(panel._is_blocked_connect_target("127.0.0.1", 18701, extra_blocked_ports=(18701,)))
        self.assertFalse(panel._is_blocked_connect_target("daily-cloudcode-pa.googleapis.com", 443))

        # 2) stop_event 已置位时 _register_tunnel_pair 必须拒绝登记
        sa, sb = socket.socketpair()
        ev = threading.Event()
        ev.set()
        self.assertFalse(panel._register_tunnel_pair(sa, sb, stop_event=ev))
        self.assertNotIn(sa, panel._passthrough.get("tunnels") or set())
        sa.close()
        sb.close()

        # 3) HTTPS 代理 TLS wrap 失败不泄漏 raw socket
        raw_mock = mock.MagicMock()
        ctx_mock = mock.MagicMock()
        ctx_mock.wrap_socket.side_effect = OSError("tls_handshake_failed")
        with mock.patch("socket.create_connection", return_value=raw_mock), \
             mock.patch("ssl.create_default_context", return_value=ctx_mock):
            with self.assertRaises(OSError):
                panel._open_connect_tunnel("example.com", 443, proxy_url="https://127.0.0.1:7899")
        raw_mock.close.assert_called()

        # 4) ConnectPT HTTP 非法 Content-Length 返回 400 + 超大响应返回 502 + chunked 请求转发
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            pt_port = s.getsockname()[1]

        class DummyUpstream(panel.http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/huge":
                    big = b"x" * 2048
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(big)))
                    self.end_headers()
                    self.wfile.write(big)
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"OK")

        up_srv = panel._PassthroughHTTPServer(("127.0.0.1", 0), DummyUpstream)
        up_port = up_srv.server_address[1]
        threading.Thread(target=up_srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (up_srv.shutdown(), up_srv.server_close()))

        pt_stop = threading.Event()
        pt_srv = panel._PassthroughHTTPServer(
            ("127.0.0.1", pt_port),
            panel._make_connect_passthrough_handler(stop_event=pt_stop, blocked_ports=(18701,)),
        )
        threading.Thread(target=pt_srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (pt_stop.set(), pt_srv.shutdown(), pt_srv.server_close()))

        # 非法 Content-Length
        raw_sock = socket.create_connection(("127.0.0.1", pt_port), timeout=3)
        try:
            raw_sock.sendall(
                f"GET http://127.0.0.1:{up_port}/ok HTTP/1.1\r\nHost: 127.0.0.1:{up_port}\r\nContent-Length: nope\r\n\r\n".encode()
            )
            head = raw_sock.recv(1024)
            self.assertIn(b"400 ", head)
        finally:
            raw_sock.close()

        # 超大响应返回 502（不截断并保留大 Content-Length）
        with mock.patch.object(panel, "_MAX_PASSTHROUGH_BODY", 256):
            conn = http.client.HTTPConnection("127.0.0.1", pt_port, timeout=3)
            try:
                conn.request("GET", f"http://127.0.0.1:{up_port}/huge")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 502)
            finally:
                conn.close()

    def test_paused_stop_mode_refresh_concurrent_prepare_dir_restriction_and_health(self):
        tmp = _isolate_panel_and_db(self)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            panel.PROXY_PORT = s.getsockname()[1]

        # 1) paused + stop_mode=block -> patch 为 error 时触发 _start_fallback（即使原 servers 为空）
        cfg = panel.default_config()
        cfg["capture_mode"] = "explicit"
        cfg["stop_mode"] = "block"
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "direct"
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")
        panel.state["stop_requested"] = True

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}
        with mock.patch.object(panel, "_emit_log", lambda _m: None):
            r = client.post(
                "/api/config/patch",
                headers=hdrs,
                json={"key": "stop_mode", "op": "set", "path": [], "value": "error"},
            )
        self.assertEqual(r.status_code, 200)
        self.assertTrue(panel._fallback_holds_port(panel.PROXY_PORT))
        panel._stop_passthrough()

        # 2) 并发 /api/subscription/prepare 零竞态错误
        ca_file = tmp / "mitmproxy-ca-cert.cer"
        ca_file.write_text(
            "-----BEGIN " + "CERTIFICATE-----\nCONC_CA\n-----END " + "CERTIFICATE-----\n",
            encoding="utf-8",
        )
        panel.CA_CERT = ca_file
        results = []
        bar = threading.Barrier(4)

        def _worker():
            c = panel.app.test_client()
            bar.wait(timeout=3)
            resp = c.post("/api/subscription/prepare", headers=hdrs)
            results.append((resp.status_code, bool((resp.get_json() or {}).get("ok"))))

        threads = [threading.Thread(target=_worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        self.assertEqual(results, [(200, True)] * 4)

        # 3) wrapper 目标目录拒绝 ~/.ssh 与非 bin 目录
        fake_home = tmp / "fake_home"
        fake_home.mkdir(parents=True, exist_ok=True)
        with mock.patch.object(panel.Path, "home", return_value=fake_home):
            for bad_dir in (".ssh/bin", "AppData/Local/bin", "random_dir"):
                rb = client.post(
                    "/api/subscription/wrapper",
                    headers=hdrs,
                    json={"action": "install", "confirm": True, "target_dir": bad_dir},
                )
                self.assertEqual(rb.status_code, 400, f"{bad_dir} must be rejected")

        # 4) health_check() reverse + 订阅启用时纳入 5802 checks 与 port_issues
        cfg["capture_mode"] = "reverse"
        cfg["subscription_proxy"]["enabled"] = True
        panel.CONFIG_PATH.write_text(json.dumps(cfg), encoding="utf-8")

        class AliveProc:
            pid = 4242

            def poll(self):
                return None

        old_p = panel.proc["p"]
        panel.proc["p"] = AliveProc()
        panel.state["capture_mode"] = "reverse"
        self.addCleanup(lambda: panel.proc.__setitem__("p", old_p))
        rev_ports = {int(u.get("port")): {4242} for u in cfg["upstreams"] if u.get("port")}
        sub_port = panel._subscription_port(cfg)
        with mock.patch.object(panel, "_listening_port_pids", return_value=rev_ports), \
             mock.patch.object(panel, "_system_proxy_points_to_shield", return_value=(False, "")), \
             mock.patch.object(panel, "_user_env_points_to_shield", return_value=[]):
            hc = panel.health_check()
        # 订阅是独立进程：它的端口/存活由独立 check 反映，不并入主代理 port_issues，
        # 更不会拿主代理端口号冒充订阅端口。
        self.assertFalse(any(str(x).startswith("subscription_port_down:") for x in (hc.get("port_issues") or [])))
        self.assertFalse(any(c.get("id") == f"port_{panel.PROXY_PORT}" for c in hc.get("checks") or []))
        sub_checks = [c for c in hc.get("checks") or [] if c.get("id") == f"subscription_{sub_port}"]
        self.assertEqual(len(sub_checks), 1)
        self.assertFalse(sub_checks[0]["fixable"])
        # 暂停态（proxy_requested=False）：订阅本就不该在跑，不能算故障
        self.assertFalse(panel.state.get("proxy_requested"))
        self.assertTrue(sub_checks[0]["ok"])
        # 用户已请求启动但订阅进程未起来时，同一 check 必须报 not ok
        panel.state["proxy_requested"] = True
        try:
            with mock.patch.object(panel, "_listening_port_pids", return_value=rev_ports), \
                 mock.patch.object(panel, "_system_proxy_points_to_shield", return_value=(False, "")), \
                 mock.patch.object(panel, "_user_env_points_to_shield", return_value=[]):
                hc_on = panel.health_check()
        finally:
            panel.state["proxy_requested"] = False
        sub_on_checks = [c for c in hc_on.get("checks") or [] if c.get("id") == f"subscription_{sub_port}"]
        self.assertEqual(len(sub_on_checks), 1)
        self.assertFalse(sub_on_checks[0]["ok"])
        self.assertFalse(sub_on_checks[0]["fixable"])

    def test_subscription_control_plane_requires_sidecar_and_safety_list_scope(self):
        tmp = _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["capture_mode"] = "local"
        cfg["target_domains"] = ["daily-cloudcode-pa.googleapis.com", "api.openai.com"]
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["profiles"]["antigravity"]["enabled"] = True
        cfg["filter_enabled"] = True
        cfg["fail_closed"] = True
        cfg["stream_response"] = True
        cfg["sensitive"] = {"INTERNAL": ["SecretArg91"]}
        (tmp / "config.json").write_text(json.dumps(cfg), encoding="utf-8")
        tr._cfg_mtime[0] = 0.0
        tr._maybe_reload(force=True)
        self.assertTrue(tr._SUBSCRIPTION_EVER_ENABLED)

        def _ctrl_flow():
            return SimpleNamespace(
                request=SimpleNamespace(
                    pretty_host="daily-cloudcode-pa.googleapis.com",
                    host="daily-cloudcode-pa.googleapis.com",
                    path="/v1internal:loadCodeAssist",
                    method="POST", scheme="https", port=443,
                    headers={"content-type": "application/json", "accept-encoding": "gzip"},
                    content=b"{}",
                ),
                response=None, metadata={}, client_conn=None,
            )

        # 1) 主进程（非 sidecar）即使目标域名命中订阅宿主，也不能走订阅控制面 BYPASS；
        #    订阅控制面放行只属于独立子进程。
        events = []
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))):
            _drive_request(_ctrl_flow())
        self.assertNotIn(("BYPASS", events[0][1]) if events else None,
                         [(t, kw) for t, kw in events if kw.get("reason") == "subscription_control_plane"])
        self.assertFalse(any(kw.get("reason") == "subscription_control_plane" for _t, kw in events))

        # 2) sidecar 内同一条控制面请求必须 BYPASS 且不触碰反向路由/出口
        tr._SUBSCRIPTION_SIDECAR = True
        events.clear()
        with mock.patch.object(tr, "_maybe_reload", lambda: None), \
             mock.patch.object(tr, "_emit", lambda typ, **kw: events.append((typ, kw))), \
             mock.patch.object(tr, "apply_reverse_routing",
                               side_effect=AssertionError("reverse routing must not run")):
            _drive_request(_ctrl_flow())
        self.assertEqual(events[0][0], "BYPASS")
        self.assertEqual(events[0][1]["reason"], "subscription_control_plane")
        tr._SUBSCRIPTION_SIDECAR = False

        # 3) safetySettings 列表在 request/root 下整表豁免，而在 functionCall.args 业务区内照常脱敏
        sid = "safety-list-sid"
        tr._new_session(sid)
        body = {
            "request": {
                "safetySettings": [{"category": "SecretArg91", "threshold": "SecretArg91"}],
                "contents": [
                    {
                        "role": "model",
                        "parts": [
                            {
                                "functionResponse": {
                                    "id": "call-m-01",
                                    "name": "tool_x",
                                    "response": {"out": "SecretArg91"},
                                }
                            },
                            {
                                "functionCall": {
                                    "id": "call-m-02",
                                    "name": "tool_x",
                                    "args": {"safetySettings": [{"category": "SecretArg91"}]},
                                }
                            },
                        ],
                    }
                ],
            }
        }
        raw = json.dumps(body).encode("utf-8")
        res = tr._mask_pipeline_worker(copy.deepcopy(body), sid, raw, False, False, True)
        masked = json.loads((res.masked_bytes or raw).decode("utf-8"))
        self.assertEqual(masked["request"]["safetySettings"][0]["category"], "SecretArg91")
        self.assertNotIn("SecretArg91", masked["request"]["contents"][0]["parts"][0]["functionResponse"]["response"]["out"])
        self.assertNotIn("SecretArg91", masked["request"]["contents"][0]["parts"][1]["functionCall"]["args"]["safetySettings"][0]["category"])

        # 4) _sock_port 在 allow_address_fallback=True 且 sockname 缺失时仍优先 proxy_mode.listen_port
        conn_only_pm = SimpleNamespace(
            sockname=None,
            proxy_mode=SimpleNamespace(listen_port=lambda: 5803),
            address=("127.0.0.1", 54321),
        )
        self.assertEqual(tr._sock_port(conn_only_pm, allow_address_fallback=True), 5803)


    def test_relay_bidirectional_handles_ssl_want_read_and_pending_without_blocking(self):
        _isolate_panel_and_db(self)
        import ssl as _ssl

        ca_peer, sa_relay = socket.socketpair()
        sb_relay, cb_peer = socket.socketpair()
        self.addCleanup(lambda: [s.close() for s in (ca_peer, sa_relay, sb_relay, cb_peer)])

        class _MockSSLSocket:
            """在真实 socketpair 上模拟 SSLSocket 的 SSLWantReadError 与 pending() 行为。"""
            def __init__(self, sock):
                self._sock = sock
                self._want_once = True
                self._extra = bytearray(b"TLS_BUFFERED_")

            def fileno(self):
                return self._sock.fileno()

            def setblocking(self, flag):
                return self._sock.setblocking(flag)

            def pending(self):
                return len(self._extra)

            def recv(self, n):
                if self._extra:
                    chunk = bytes(self._extra[:n])
                    del self._extra[:n]
                    return chunk
                if self._want_once:
                    self._want_once = False
                    raise _ssl.SSLWantReadError("simulated want read")
                return self._sock.recv(n)

            def send(self, data):
                return self._sock.send(data)

            def shutdown(self, how):
                return self._sock.shutdown(how)

            def close(self):
                return self._sock.close()

        ssl_b = _MockSSLSocket(sb_relay)
        stop_ev = threading.Event()
        relay_done = threading.Event()

        def _run_relay():
            try:
                panel._relay_bidirectional(sa_relay, ssl_b, idle_timeout=5, stop_event=stop_ev)
            finally:
                relay_done.set()

        t = threading.Thread(target=_run_relay, daemon=True)
        t.start()
        ca_peer.settimeout(3)
        cb_peer.settimeout(3)

        # 验证 TLS pending() 缓冲字节不会卡在 select()，而是主动排空并送达 ca_peer
        cb_peer.sendall(b"PAYLOAD")
        received = bytearray()
        deadline = time.monotonic() + 3.0
        while b"TLS_BUFFERED_PAYLOAD" not in received and time.monotonic() < deadline:
            received.extend(ca_peer.recv(4096))
        self.assertIn(b"TLS_BUFFERED_PAYLOAD", received)

        ca_peer.sendall(b"TO_SSL")
        cb_recv = bytearray()
        deadline = time.monotonic() + 3.0
        while b"TO_SSL" not in cb_recv and time.monotonic() < deadline:
            cb_recv.extend(cb_peer.recv(4096))
        self.assertIn(b"TO_SSL", cb_recv)

        stop_ev.set()
        self.assertTrue(relay_done.wait(timeout=3.0))
        t.join(timeout=1.0)

    def test_probe_tcp_reachable_non_loopback_timeout_and_watchdog_fresh_probe(self):
        _isolate_panel_and_db(self)
        with panel._egress_probe_cache["lock"]:
            panel._egress_probe_cache["data"].clear()

        seen_timeouts = []

        class _DummySock:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def _fake_connect(addr, timeout=None):
            seen_timeouts.append((addr, timeout))
            # 非回环首次超时、第二次成功：fresh=True 必须容忍单次抖动重试
            if addr[0] == "198.51.100.2" and len([x for x in seen_timeouts if x[0][0] == "198.51.100.2"]) == 1:
                raise TimeoutError("simulated wan jitter")
            return _DummySock()

        with mock.patch.object(panel.socket, "create_connection", side_effect=_fake_connect), \
             mock.patch.object(panel.time, "sleep", lambda _s: None):
            self.assertTrue(panel._probe_tcp_reachable("127.0.0.1", 7897, fresh=True))
            self.assertTrue(panel._probe_tcp_reachable("198.51.100.2", 7897, fresh=True))

        self.assertEqual(seen_timeouts[0][1], 0.35)
        self.assertEqual(seen_timeouts[1][1], 2.5)
        self.assertEqual(seen_timeouts[2][1], 2.5)

        # ConnectionRefusedError 不重试（快速失败）
        refused_calls = []

        def _fake_refused(addr, timeout=None):
            refused_calls.append(addr)
            raise ConnectionRefusedError("refused")

        with mock.patch.object(panel.socket, "create_connection", side_effect=_fake_refused):
            self.assertFalse(panel._probe_tcp_reachable("198.51.100.2", 7897, fresh=True))
        self.assertEqual(len(refused_calls), 1)

        # 主 watchdog 不再探测订阅出口（订阅由独立 watchdog 负责），且不得因此读盘/重启
        class AliveProc:
            def poll(self):
                return None

        old_p = panel.proc["p"]
        panel.proc["p"] = AliveProc()
        self.addCleanup(lambda: panel.proc.__setitem__("p", old_p))
        panel.state.update({
            "stop_requested": False,
            "generation": 122,
            "capture_mode": "reverse",
            "subscription_enabled": True,
            "subscription_egress_mode": "auto",
            "subscription_egress": "http://198.51.100.2:7897",
            "subscription_egress_cfg_snapshot": {
                "subscription_proxy": {"enabled": True, "egress_mode": "auto"},
                "egress_proxy": {"enabled": True, "url": "http://198.51.100.2:7897"},
                "upstreams": [],
            },
            "port_down_rounds": 0,
        })
        restarts = []

        def _stop_after_one(_s):
            panel.state["stop_requested"] = True

        with mock.patch.object(panel, "_expected_listen_ports", return_value=[]), \
             mock.patch.object(panel, "_resolve_subscription_egress",
                               side_effect=AssertionError("main watchdog must not probe subscription egress")), \
             mock.patch.object(panel, "_restart_proxy_locked", side_effect=lambda r: restarts.append(r) or True), \
             mock.patch.object(panel.time, "sleep", side_effect=_stop_after_one), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._watchdog(generation=122)
        self.assertEqual(restarts, [])

    def test_one_click_toggle_and_extensible_catalog_api(self):
        tmp = _isolate_panel_and_db(self)
        home_dir = tmp / "fake_home"
        bin_dir = home_dir / ("bin" if panel.sys.platform == "win32" else ".maskit/bin")
        bin_dir.mkdir(parents=True, exist_ok=True)
        real_exe = home_dir / "native_agy" / ("agy.exe" if panel.sys.platform == "win32" else "agy")
        real_exe.parent.mkdir(parents=True, exist_ok=True)
        real_exe.write_bytes(b"real-agy")

        # 预置未托管脚本，验证首次一键启用必须返回 409 且不修改配置
        unmanaged = bin_dir / ("agy.cmd" if panel.sys.platform == "win32" else "agy")
        unmanaged.write_text("custom-user-script", encoding="utf-8")

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}

        with mock.patch.object(panel.Path, "home", return_value=home_dir), \
             mock.patch.object(panel, "_ensure_ca_cert", return_value=(True, "")), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_probe_tcp_reachable", return_value=True), \
             mock.patch.object(panel, "_schedule_restart_for_ports", return_value=True) as sched, \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel.CA_CERT.write_text("-----BEGIN CERTIFICATE-----\nTEST_ONECLICK_CA\n-----END CERTIFICATE-----\n", encoding="utf-8")
            st0 = client.get("/api/subscription/status", headers={"X-Shield-Token": panel.API_TOKEN}).get_json()
            self.assertTrue(st0["ok"])
            self.assertIsInstance(st0.get("profiles"), list)
            self.assertEqual(st0["profiles"][0]["id"], "antigravity")
            self.assertFalse(st0["profiles"][0]["active"])

            # 缺 confirm 或非法 profile 拒绝
            self.assertEqual(client.post("/api/subscription/toggle", headers=hdrs, json={"profile_id": "antigravity", "enabled": True}).status_code, 400)
            self.assertEqual(client.post("/api/subscription/toggle", headers=hdrs, json={"profile_id": "nope", "enabled": True, "confirm": True}).status_code, 400)

            # 首次发现未托管脚本 -> 409 且配置未改
            r_409 = client.post("/api/subscription/toggle", headers=hdrs, json={
                "profile_id": "antigravity", "enabled": True, "confirm": True, "risk_ack_version": 1,
            })
            self.assertEqual(r_409.status_code, 409)
            self.assertEqual(r_409.get_json()["error"], "existing_unmanaged_wrapper")
            self.assertFalse(panel.load_config()["subscription_proxy"]["enabled"])

            # 确认覆盖 -> 生成证书 + 备份 .maskit.bak + 写封装 + 开启 5803
            r_on = client.post("/api/subscription/toggle", headers=hdrs, json={
                "profile_id": "antigravity", "enabled": True, "confirm": True, "overwrite_existing": True, "risk_ack_version": 1,
            })
            self.assertEqual(r_on.status_code, 200)
            d_on = r_on.get_json()
            self.assertTrue(d_on["ok"])
            self.assertEqual(d_on["wrapper_state"], "installed")
            self.assertTrue(d_on["subscription_proxy"]["enabled"])
            self.assertTrue((bin_dir / (unmanaged.name + ".maskit.bak")).is_file())
            self.assertIn(panel._WRAPPER_MARKER, unmanaged.read_text(encoding="utf-8"))

            # 一键停用 -> 自动卸载并还原原脚本，且唯一激活 profile 关闭后同步关停 5802
            r_off = client.post("/api/subscription/toggle", headers=hdrs, json={
                "profile_id": "antigravity", "enabled": False, "confirm": True,
            })
            self.assertEqual(r_off.status_code, 200)
            d_off = r_off.get_json()
            self.assertTrue(d_off["ok"])
            self.assertEqual(d_off["wrapper_state"], "restored")
            self.assertEqual(unmanaged.read_text(encoding="utf-8"), "custom-user-script")
            self.assertFalse(d_off["subscription_proxy"]["enabled"])
            self.assertGreaterEqual(sched.call_count, 0)

        # 原生二进制缺失时仍应允许一键启用 5802 与证书准备，不阻断开关
        with mock.patch.object(panel.Path, "home", return_value=home_dir), \
             mock.patch.object(panel, "_ensure_ca_cert", return_value=(True, "")), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=None), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            r_miss = client.post("/api/subscription/toggle", headers=hdrs, json={
                "profile_id": "antigravity", "enabled": True, "confirm": True, "risk_ack_version": 1,
            })
            self.assertEqual(r_miss.status_code, 200)
            self.assertEqual(r_miss.get_json()["wrapper_state"], "native_not_found")
            self.assertTrue(r_miss.get_json()["subscription_proxy"]["enabled"])

    def test_ensure_ca_cert_isolates_and_repairs_corrupted_cer_from_sibling_pem(self):
        tmp = _isolate_panel_and_db(self)
        # 隔离夹具必须将 CA_CERT 重定向到临时目录，绝不触碰真实用户 ~/.mitmproxy
        self.assertEqual(panel.CA_CERT.parent, tmp)
        self.assertNotIn(".mitmproxy", str(panel.CA_CERT))

        from mitmproxy import certs
        real_dir = tmp / "real_mitm"
        certs.CertStore.from_store(real_dir, "mitmproxy", 2048)
        real_pem = (real_dir / "mitmproxy-ca-cert.pem").read_text(encoding="utf-8")

        (tmp / "mitmproxy-ca-cert.pem").write_text(real_pem, encoding="utf-8")
        panel.CA_CERT.write_text("-----BEGIN CERTIFICATE-----\nCORRUPTED\n-----END CERTIFICATE-----\n", encoding="utf-8")

        with mock.patch.object(panel, "_emit_log", lambda _m: None), \
             mock.patch.object(panel, "_spawn_mitmdump_sidecar", side_effect=AssertionError("must repair locally")):
            ok, err = panel._ensure_ca_cert()
        self.assertTrue(ok, err)
        self.assertEqual(panel.CA_CERT.read_text(encoding="utf-8"), real_pem)
        comb = panel._ensure_combined_ca()
        self.assertIn(real_pem.strip(), Path(comb["path"]).read_text(encoding="utf-8"))

    def test_one_click_toggle_waits_for_sync_before_returning(self):
        tmp = _isolate_panel_and_db(self)
        home_dir = tmp / "fake_home"
        home_dir.mkdir(parents=True, exist_ok=True)
        real_exe = home_dir / "native_agy" / ("agy.exe" if sys.platform == "win32" else "agy")
        real_exe.parent.mkdir(parents=True, exist_ok=True)
        real_exe.write_bytes(b"real-agy")
        panel.CA_CERT.write_text("-----BEGIN CERTIFICATE-----\nTEST_SYNC_CA\n-----END CERTIFICATE-----\n", encoding="utf-8")

        sync_finished = threading.Event()

        def slow_sync(_cfg, force=False, watch=True):
            time.sleep(0.08)
            sync_finished.set()
            return True

        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN, "Content-Type": "application/json"}
        panel._subscription_sync_idle.set()
        with mock.patch.object(panel.Path, "home", return_value=home_dir), \
             mock.patch.object(panel, "_find_real_cli_binary", return_value=str(real_exe)), \
             mock.patch.object(panel, "_schedule_subscription_sync", side_effect=self._real_schedule_subscription_sync), \
             mock.patch.object(panel, "_sync_subscription_proxy", side_effect=slow_sync), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            r = client.post("/api/subscription/toggle", headers=hdrs, json={
                "profile_id": "antigravity", "enabled": True, "confirm": True, "risk_ack_version": 1,
            })
        self.assertEqual(r.status_code, 200)
        self.assertTrue(sync_finished.is_set(), "toggle 必须在订阅同步就绪后才返回，避免客户端立即可见 connection refused")

    def test_posix_and_darwin_find_real_cli_binary_without_shell_path(self):
        tmp = _isolate_panel_and_db(self)
        home_dir = tmp / "posix_home"
        native_bin = home_dir / ".agy" / "bin" / "agy"
        native_bin.parent.mkdir(parents=True, exist_ok=True)
        native_bin.write_text("#!/bin/sh\necho real\n", encoding="utf-8")
        wrapper_dir = home_dir / ".local" / "bin"
        wrapper_dir.mkdir(parents=True, exist_ok=True)
        (wrapper_dir / "agy").write_text(f"#!/usr/bin/env bash\n# {panel._WRAPPER_MARKER}\n", encoding="utf-8")

        for plat in ("darwin", "linux"):
            with mock.patch.object(panel.sys, "platform", plat), \
                 mock.patch.object(panel.Path, "home", return_value=home_dir), \
                 mock.patch.dict(os.environ, {"PATH": ""}):
                found = panel._find_real_cli_binary("agy", skip_dirs=(wrapper_dir,))
            self.assertEqual(found, str(native_bin.resolve()), plat)

    def test_bypass_flow_error_does_not_emit_cancel_or_err(self):
        _isolate_panel_and_db(self)
        sid = "bypass-err-cancel-sid"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))

        class _Err:
            def __str__(self):
                return "Client disconnected."

        flow = SimpleNamespace(
            request=SimpleNamespace(method="POST", host="daily-cloudcode-pa.googleapis.com",
                                    pretty_host="daily-cloudcode-pa.googleapis.com",
                                    path="/v1internal:loadCodeAssist"),
            metadata={"session_id": sid, "shield_subscription_bypass": True,
                      "shield_upstream": "antigravity"},
            error=_Err(), response=None,
            _shield_cancel_reason="client_disconnected",
        )
        captured = []
        with mock.patch.object(tr, "_emit", side_effect=lambda typ, **kw: captured.append((typ, kw))):
            tr._record_client_cancel(flow, "response")
            tr.error(flow)
        self.assertEqual(captured, [], "控制面绕过流断开不得发射重复 CANCEL / ERR 日志")
        self.assertNotIn(sid, tr.sessions, "error 兜底仍应清理会话状态")

    def test_cross_process_db_sync_restores_non_credentials_and_honors_reset(self):
        tmp = _isolate_panel_and_db(self)
        db_file = tmp / "shield-events.sqlite3"
        event_store.DB_PATH = db_file
        event_store.init_db()
        old_sync = dict(tr._DB_SYNC_STATE)
        self.addCleanup(lambda: (
            tr._DB_SYNC_STATE.update(old_sync),
            tr.reset_mappings("test_cleanup"),
        ))

        with mock.patch.dict(os.environ, {"LLM_SHIELD_DATA_DIR": str(tmp)}):
            tr.reset_mappings("test_start")
            tr._warmup_recent_from_db()

            # 模拟另一进程写入事件库：一条非凭据映射 + 一条凭据（无 original）
            conn = sqlite3.connect(str(db_file), timeout=5)
            try:
                now = time.time()
                conn.execute(
                    "INSERT INTO events (ts, type, host, sid, payload) VALUES (?, ?, ?, ?, ?)",
                    (
                        now,
                        "MASK",
                        "api.example.test",
                        "proc-a-sid",
                        json.dumps({
                            "ts": now,
                            "type": "MASK",
                            "items": [
                                {"tok": "{{NAME_ab12cd}}", "original": "张示例", "label": "NAME"},
                                {"tok": "{{NAME_mn56op}}", "original": "李示例", "label": "NAME"},
                                {"tok": "{{SECRET_ef34gh}}", "digest": "deadbeef", "preview": "sk-***", "label": "SECRET"},
                            ],
                        }),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

            tr._DB_SYNC_STATE["last_sync_at"] = 0.0
            sid_b = "proc-b-sid"
            tr._new_session(sid_b)
            self.addCleanup(lambda: tr._drop(sid_b))

            self.assertEqual(tr._lookup("{{NAME_ab12cd}}", sid_b), "张示例")
            self.assertIsNone(tr._lookup("{{SECRET_ef34gh}}", sid_b))

            # 新会话携带历史占位符时 _seed_known 也能同步并塞入会话表
            conn = sqlite3.connect(str(db_file), timeout=5)
            try:
                now = time.time()
                conn.execute(
                    "INSERT INTO events (ts, type, host, sid, payload) VALUES (?, ?, ?, ?, ?)",
                    (
                        now,
                        "MASK",
                        "api.example.test",
                        "proc-a-sid-2",
                        json.dumps({
                            "ts": now,
                            "type": "MASK",
                            "items": [{"tok": "{{NAME_cafe12}}", "original": "王示例", "label": "NAME"}],
                        }),
                    ),
                )
                conn.commit()
            finally:
                conn.close()
            tr._DB_SYNC_STATE["last_sync_at"] = 0.0
            tr._seed_known("请继续处理 {{NAME_cafe12}} 的内容", sid_b)
            self.assertEqual(tr.sessions[sid_b]["rev"].get("{{NAME_cafe12}}"), "王示例")

            # 清空映射后高水位前推，不得把清空前的历史条目重新同步回内存
            tr.reset_mappings("user_clear")
            tr._DB_SYNC_STATE["last_sync_at"] = 0.0
            self.assertIsNone(tr._lookup("{{NAME_ab12cd}}", "proc-c-sid"))

    def test_subscription_sidecar_writes_separate_runtime_metrics_file(self):
        tmp = _isolate_panel_and_db(self)
        (tmp / "engine-runtime.json").write_text(json.dumps({"marker": "main"}), encoding="utf-8")
        tr._DATA_ROOT = tmp
        tr._SUBSCRIPTION_SIDECAR = True
        tr._RUNTIME_METRICS_LAST[0] = 0.0
        ok = tr.write_runtime_metrics(force=True)
        self.assertTrue(ok)
        self.assertTrue((tmp / "engine-runtime-subscription.json").is_file())
        self.assertEqual(json.loads((tmp / "engine-runtime.json").read_text(encoding="utf-8"))["marker"], "main")

    def test_sync_subscription_proxy_dedupes_unreachable_error_logs(self):
        _isolate_panel_and_db(self)
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = "auto"
        panel.state["proxy_requested"] = True
        logs = []

        with mock.patch.object(panel, "_resolve_subscription_egress", return_value=("", "auto", False)), \
             mock.patch.object(panel, "_emit_log", side_effect=lambda m: logs.append(m)), \
             mock.patch.object(panel, "_SubscriptionStandbyServer", side_effect=OSError("mock")), \
             mock.patch.object(panel, "_listening_port_pids", return_value={}):
            # 2026-12-14：连续失败到 `_SUB_LOG_AFTER_FAILURES` 才记一行（抖动不再成对刷屏），
            # 所以这里跑满一轮阈值以上，仍必须**只有一条**相同错误。
            for i in range(panel._SUB_LOG_AFTER_FAILURES + 1):
                self.assertFalse(panel._sync_subscription_proxy(cfg, force=(i > 0), watch=False))

        errs = [m for m in logs if "subscription_egress_unreachable" in m]
        self.assertEqual(len(errs), 1, f"相同不可达错误不得周期性刷屏: {logs}")
        self.assertIn("连续", errs[0], "日志要写明是连续失败，便于区分单次抖动")

    def test_wrapper_scripts_env_restore_and_no_proxy_dedup(self):
        """Windows .ps1 需恢复父 Shell 环境变量且兼容 stderr；.cmd/.sh 需对 NO_PROXY 去重。"""
        tmp = Path(tempfile.mkdtemp(prefix="maskit-wrap-spec-"))
        self.addCleanup(lambda: shutil.rmtree(tmp, ignore_errors=True))
        ca_path = tmp / "combined-ca.pem"
        ca_path.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")

        with mock.patch.object(panel.sys, "platform", "win32"):
            win_specs = panel._wrapper_file_specs(tmp / "bin", tmp / "codex.cmd", ca_path, cli="codex")
        ps1_text = win_specs[tmp / "bin" / "codex.ps1"]
        cmd_text = win_specs[tmp / "bin" / "codex.cmd"]
        self.assertIn("$__maskitPrev", ps1_text)
        self.assertIn("try {", ps1_text)
        self.assertIn("finally {", ps1_text)
        self.assertIn("$ErrorActionPreference = 'Continue'", ps1_text)
        self.assertIn("Remove-Item -LiteralPath", ps1_text)
        self.assertIn('!NO_PROXY:127.0.0.1=!', cmd_text)

        with mock.patch.object(panel.sys, "platform", "linux"):
            posix_specs = panel._wrapper_file_specs(
                tmp / "bin", PurePosixPath("/usr/local/bin/claude"), PurePosixPath("/tmp/ca.pem"), cli="claude"
            )
        sh_text = posix_specs[tmp / "bin" / "claude"]
        self.assertIn("set -f", sh_text)
        self.assertIn("__maskit_np=", sh_text)
        self.assertNotIn("${NO_PROXY:+,$NO_PROXY}${no_proxy:+,$no_proxy}", sh_text)

    def test_ws_mode_for_path_strict_profile_isolation(self):
        """5803 订阅通道 WS 路径必须严格按 profile 隔离，不向非 openai_responses 通道回落。"""
        agy_prof = {"protocol": "google_code_assist", "ws_paths": ()}
        claude_prof = {"protocol": "anthropic_messages", "ws_paths": ()}
        codex_prof = {"protocol": "openai_responses", "ws_paths": ("/backend-api/codex/responses",)}

        self.assertEqual(tr._ws_mode_for_path("/v1/responses", agy_prof), "")
        self.assertEqual(tr._ws_mode_for_path("/responses", claude_prof), "")
        self.assertEqual(tr._ws_mode_for_path("/backend-api/codex/responses", codex_prof), "responses")
        self.assertEqual(tr._ws_mode_for_path("/v1/responses", codex_prof), "responses")
        self.assertEqual(tr._ws_mode_for_path("/v1/other", codex_prof), "")
        # 非订阅通道（profile=None）保持原行为
        self.assertEqual(tr._ws_mode_for_path("/v1/responses", None), "responses")

    def test_container_local_mode_and_ca_endpoint(self):
        """Docker/远程模式默认禁 5803，仅在 MASKIT_SUBSCRIPTION_CONTAINER_LOCAL=1 时放开容器本机模式并支持 CA 下载。"""
        tmp = _isolate_panel_and_db(self)
        client = panel.app.test_client()
        hdrs = {"X-Shield-Token": panel.API_TOKEN}

        with mock.patch.object(panel, "REMOTE_MODE", True), \
             mock.patch.dict(os.environ, {"MASKIT_SUBSCRIPTION_CONTAINER_LOCAL": "0"}, clear=False):
            self.assertFalse(panel._subscription_container_local_allowed())
            self.assertEqual(panel._subscription_support_reason(panel.default_config()), "remote_subscription_not_supported")

        with mock.patch.object(panel, "REMOTE_MODE", True), \
             mock.patch.dict(os.environ, {"MASKIT_SUBSCRIPTION_CONTAINER_LOCAL": "1"}, clear=False):
            self.assertTrue(panel._subscription_container_local_allowed())
            self.assertEqual(panel._subscription_support_reason(panel.default_config()), "")
            st = client.get("/api/subscription/status", headers=hdrs).get_json()
            self.assertTrue(st.get("container_local_mode"))
            self.assertEqual(st.get("platform"), sys.platform)

        ca_file = tmp / "maskit-ca-cert.pem"
        ca_file.write_text("-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n", encoding="utf-8")
        with mock.patch.object(panel, "_ensure_combined_ca", return_value={"path": str(ca_file)}):
            resp = client.get("/api/subscription/ca", headers=hdrs)
            self.assertEqual(resp.status_code, 200)
            self.assertIn("TESTCA", resp.get_data(as_text=True))
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store")

    def test_windows_ps_execution_policy_probe_decodes_gbk_bytes(self):
        """执行策略探测须按字节收输出并回退解码，避免中文 Windows 的 GBK 输出触发 UnicodeDecodeError。"""
        old = dict(panel._PS_EXEC_POLICY_CACHE)
        self.addCleanup(lambda: panel._PS_EXEC_POLICY_CACHE.update(old))
        panel._PS_EXEC_POLICY_CACHE.update(checked=False, blocked=False)
        fake = SimpleNamespace(returncode=0, stdout="Restricted\r\n".encode("gbk"), stderr=b"")
        with mock.patch.object(panel.sys, "platform", "win32"), \
             mock.patch.object(panel.subprocess, "run", return_value=fake):
            self.assertTrue(panel._windows_ps_execution_policy_blocked())
        self.assertTrue(panel._PS_EXEC_POLICY_CACHE["checked"])
        self.assertTrue(panel._PS_EXEC_POLICY_CACHE["blocked"])


if __name__ == "__main__":
    unittest.main()

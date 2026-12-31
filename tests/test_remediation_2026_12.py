"""2026-12-30 整改批次 A/B 专项回归测试。

覆盖：
- OpenBLAS 线程上限在 numpy 导入前生效；
- Gemini 经 OpenAI 兼容端点的 thought_signature 槽位级豁免（防签名破坏且不豁免业务区）；
- 订阅看门狗对出口 TCP 探活抖动不误杀健康监听、不降级为直连（fail-closed 边界保持）；
- combined-ca.pem 合并环境私有根 CA 与 PowerShell 片段前置捕获会话 CA；
- AstrLink 本地钉死 commit/SHA256 校验、跨进程迁移互斥与备份清理。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "tests"))

import protocol_contracts as pc  # noqa: E402
import transparent as tr  # noqa: E402
import ner_engine  # noqa: E402
import panel  # noqa: E402


def _fake_phone() -> str:
    return "1" + "3" + "8" + "0" * 8


def _assert_brace_token_present(testcase: unittest.TestCase, value: str):
    # 不写字面量占位符：检查标签结构是否存在
    testcase.assertIn("{" * 2, value)
    testcase.assertIn("}" * 2, value)


class OpenBlasThreadEnvTests(unittest.TestCase):
    def test_openblas_cap_precedes_numpy_in_entry_modules(self):
        for rel in ("engine/engine_entry.py", "engine/panel.py", "engine/transparent.py"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            cap_idx = text.find('os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")')
            if cap_idx < 0:
                cap_idx = text.find('"OPENBLAS_NUM_THREADS", "1"')
            self.assertGreater(cap_idx, 0, f"{rel} 缺少 OPENBLAS_NUM_THREADS 限制")
            np_idx = text.find("import numpy")
            if np_idx < 0:
                # 懒加载形式 import numpy as np
                np_idx = text.find("import numpy")
            self.assertTrue(np_idx == -1 or cap_idx < np_idx, f"{rel} 必须在 numpy 导入前限制 OpenBLAS")
            self.assertIn("MASKIT_OPENBLAS_THREADS", text, f"{rel} 应支持 MASKIT_OPENBLAS_THREADS 覆盖")


class GeminiOpenAIThoughtSignatureTests(unittest.TestCase):
    def test_carrier_registered_with_https_source(self):
        names = {c.name for c in pc.CARRIERS}
        self.assertIn("openai_gemini_thought_signature", names)

    def test_tool_call_signature_preserved_but_siblings_and_business_scanned(self):
        phone = _fake_phone()
        business_payload = json.dumps({
            "query": phone,
            "extra_content": {"google": {"thought_signature": phone}},
        }, ensure_ascii=False)
        tree = {
            "messages": [
                {"role": "assistant", "tool_calls": [
                    {
                        "id": "call_1", "type": "function",
                        "extra_content": {"google": {
                            "thought_signature": "SG." + phone,
                            "sibling_note": phone,
                        }},
                        "function": {"name": "f", "arguments": business_payload},
                    }
                ]},
                {"role": "user", "extra_content": {"google": {"thought_signature": phone}}},
            ]
        }
        out = tr._mask_tree(tree, "testrem001", None, None, (), 0, None, "assistant", False)
        # 顶层 _mask_tree 若 role 参数仅用于当前层，则用完整消息结构再跑一次真实 messages 根扫描
        out_root = tr._mask_tree({"messages": tree["messages"]}, "testrem002", None, None, (), 0, None, None, False)
        msgs = out_root["messages"]
        google_obj = msgs[0]["tool_calls"][0]["extra_content"]["google"]
        self.assertEqual(google_obj["thought_signature"], "SG." + phone, "签名槽位必须原样保留")
        _assert_brace_token_present(self, google_obj["sibling_note"])
        self.assertNotIn(phone, google_obj["sibling_note"], "兄弟字段不属于签名，应照常脱敏")
        args_after = json.loads(msgs[0]["tool_calls"][0]["function"]["arguments"])
        _assert_brace_token_present(self, args_after["query"])
        self.assertNotIn(phone, args_after["query"])
        self.assertNotIn(phone, args_after["extra_content"]["google"]["thought_signature"],
                         "业务参数里的同名字段不得豁免")
        user_ts = msgs[1]["extra_content"]["google"]["thought_signature"]
        self.assertNotIn(phone, user_ts, "user 角色伪造的签名槽位不得豁免")


class SubscriptionWatchdogJitterTests(unittest.TestCase):
    def _cfg(self, mode="auto"):
        cfg = panel.default_config()
        cfg["subscription_proxy"]["enabled"] = True
        cfg["subscription_proxy"]["egress_mode"] = mode
        return cfg

    def test_watchdog_keeps_healthy_listener_during_auto_unreachable_blip(self):
        import threading
        main_t = threading.current_thread()
        healthy_eg = ("http://127.0.0.1:7897", "env_upstream", True)
        cfg = self._cfg("auto")
        sub_cfg = panel.normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
        # 显式给定 resolved_url 计算基准签名，避免依赖测试机真实代理环境
        sig = panel._subscription_restart_signature(cfg, resolved_url=healthy_eg[0])
        runtime_sig = panel._subscription_restart_signature(cfg, resolved_url=healthy_eg[0])
        gen = int(panel._subscription.get("generation") or 0) + 100

        def _ports(ports, fresh=False):
            return {int(p): {4321} for p in ports}

        sync_calls_main = []
        logs = []

        def _sync_stub(*args, **kwargs):
            # 只统计本测试主线程发起的重启；后台残留 watchdog 若调桩函数不计入（其 generation 不匹配随即退出）
            if threading.current_thread() is main_t:
                sync_calls_main.append((args, kwargs))
            return True

        def _log(msg):
            if threading.current_thread() is main_t:
                logs.append(str(msg))

        orig_sub = dict(panel._subscription)
        orig_req = panel.state.get("proxy_requested")
        self.addCleanup(lambda: (
            panel._subscription.clear(), panel._subscription.update(orig_sub),
            panel.state.__setitem__("proxy_requested", orig_req),
        ))
        panel._subscription.update({
            "p": mock.Mock(poll=lambda: None, pid=4321),
            "generation": gen,
            "signature": sig,
            "runtime_signature": runtime_sig,
            "runtime_egress": "http://127.0.0.1:7897",
            "egress_degraded": False,
            "port": sub_cfg["port"],
            "restarts": 0,
            "standby": None,
        })
        panel.state["proxy_requested"] = True
        sleep_rounds = {"n": 0}
        probes = {"n": 0}

        def _sleep(_s):
            # time.sleep 是进程全局函数：后台 daemon 线程的 sleep 不计数也不改状态，避免干扰测试时序
            if threading.current_thread() is not main_t:
                return
            sleep_rounds["n"] += 1
            # 第 1 轮（不可达→标记降级）与第 2 轮（恢复→清除降级）都跑完循环体，第 3 轮 sleep 时退出
            if sleep_rounds["n"] >= 3:
                panel.state["proxy_requested"] = False

        def _resolve(*_a, **kw):
            if threading.current_thread() is not main_t:
                return healthy_eg
            # cur_sig = _subscription_restart_signature(cfg) 内部以 probe=False 隐式解析签名上游：
            # 恒定返回与 sig 一致的基准值，保证 config_changed 始终为 False；只有 probe=True 的探活消费抖动序列
            if not kw.get("probe", True):
                return healthy_eg
            probes["n"] += 1
            # 第 1 次真正探活不可达返回空 URL（auto_unreachable），第 2 次起恢复可达
            return ("", "auto_unreachable", False) if probes["n"] == 1 else healthy_eg

        with mock.patch.object(panel, "load_config", return_value=cfg), \
             mock.patch.object(panel.time, "sleep", side_effect=_sleep), \
             mock.patch.object(panel, "_listening_port_pids", side_effect=_ports), \
             mock.patch.object(panel, "_resolve_subscription_egress", side_effect=_resolve), \
             mock.patch.object(panel, "_sync_subscription_proxy", side_effect=_sync_stub), \
             mock.patch.object(panel, "_emit_log", side_effect=_log):
            panel._subscription_watchdog(generation=gen)

        self.assertTrue(any("出口探活暂时未通" in m for m in logs), "第 1 轮探活不可达应真实进入降级分支")
        self.assertTrue(any("出口代理探活已恢复" in m for m in logs), "第 2 轮恢复可达应真实清除降级")
        self.assertEqual(len(sync_calls_main), 0, "探活抖动且随后恢复，都不应重启健康的监听进程")
        self.assertEqual(panel._subscription.get("restarts"), 0)
        self.assertFalse(panel._subscription.get("egress_degraded"), "上游恢复后降级标志应清除")

    def test_watchdog_degraded_flag_set_during_ongoing_blip(self):
        cfg = self._cfg("custom")
        cfg["subscription_proxy"]["egress_url"] = "http://127.0.0.1:7899"
        sub_cfg = panel.normalize_subscription_proxy_config(cfg.get("subscription_proxy"))
        sig = panel._subscription_restart_signature(cfg)
        runtime_sig = panel._subscription_restart_signature(cfg, resolved_url="http://127.0.0.1:7899")
        orig_sub = dict(panel._subscription)
        orig_req = panel.state.get("proxy_requested")
        self.addCleanup(lambda: (
            panel._subscription.clear(), panel._subscription.update(orig_sub),
            panel.state.__setitem__("proxy_requested", orig_req),
        ))
        panel._subscription.update({
            "p": mock.Mock(poll=lambda: None, pid=4321),
            "generation": 55,
            "signature": sig,
            "runtime_signature": runtime_sig,
            "runtime_egress": "http://127.0.0.1:7899",
            "egress_degraded": False,
            "port": sub_cfg["port"],
        })
        panel.state["proxy_requested"] = True
        rounds = {"n": 0}

        def _sleep(_s):
            rounds["n"] += 1
            if rounds["n"] >= 2:
                panel.state["proxy_requested"] = False

        sync_mock = mock.Mock(return_value=True)
        with mock.patch.object(panel, "load_config", return_value=cfg), \
             mock.patch.object(panel.time, "sleep", side_effect=_sleep), \
             mock.patch.object(panel, "_listening_port_pids", return_value={sub_cfg["port"]: {4321}}), \
             mock.patch.object(panel, "_resolve_subscription_egress", return_value=("http://127.0.0.1:7899", "custom", False)), \
             mock.patch.object(panel, "_sync_subscription_proxy", sync_mock), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            panel._subscription_watchdog(generation=55)

        self.assertEqual(sync_mock.call_count, 0)
        self.assertTrue(panel._subscription.get("egress_degraded"))

    def test_sync_still_fail_closed_for_empty_unreachable_url(self):
        cfg = self._cfg("auto")
        orig_sub = dict(panel._subscription)
        self.addCleanup(lambda: (panel._subscription.clear(), panel._subscription.update(orig_sub)))
        orig_req = panel.state.get("proxy_requested")
        self.addCleanup(lambda: panel.state.__setitem__("proxy_requested", orig_req))
        panel.state["proxy_requested"] = True
        with mock.patch.object(panel, "REMOTE_MODE", False), \
             mock.patch.object(panel, "_subscription_support_reason", return_value=""), \
             mock.patch.object(panel, "_stop_subscription_proxy"), \
             mock.patch.object(panel, "_listening_port_pids", return_value={}), \
             mock.patch.object(panel, "_resolve_subscription_egress", return_value=("", "auto_unreachable", False)), \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            ok = panel._sync_subscription_proxy(cfg, force=True, watch=False)
        self.assertFalse(ok, "空 URL 且不可达必须 fail-closed 拒绝启动")

    def test_sync_still_fail_closed_for_custom_unreachable_url(self):
        # 与 smoke_subscription.py 契约一致：启动/同步时 custom 出口探活不可达，拒绝启动 upstream 监听。
        # 运行中已健康监听的抖动保护在 watchdog 层（见上面两个 watchdog 测试），二者职责分离。
        cfg = self._cfg("custom")
        cfg["subscription_proxy"]["egress_url"] = "http://127.0.0.1:17899"
        orig_sub = dict(panel._subscription)
        self.addCleanup(lambda: (panel._subscription.clear(), panel._subscription.update(orig_sub)))
        orig_req = panel.state.get("proxy_requested")
        self.addCleanup(lambda: panel.state.__setitem__("proxy_requested", orig_req))
        panel.state["proxy_requested"] = True
        with mock.patch.object(panel, "REMOTE_MODE", False), \
             mock.patch.object(panel, "_subscription_support_reason", return_value=""), \
             mock.patch.object(panel, "_stop_subscription_proxy") as stop_mock, \
             mock.patch.object(panel, "_listening_port_pids", return_value={}), \
             mock.patch.object(panel, "_resolve_subscription_egress", return_value=("http://127.0.0.1:17899", "custom", False)), \
             mock.patch("subprocess.Popen") as popen_mock, \
             mock.patch.object(panel, "_emit_log", lambda _m: None):
            ok = panel._sync_subscription_proxy(cfg, force=True, watch=False)
        self.assertFalse(ok)
        popen_mock.assert_not_called()
        self.assertTrue(stop_mock.called, "出口不可达必须进入 standby（503 blocking）兜底")

    def test_mitmdump_argv0_prefers_current_interpreter_scripts(self):
        import shutil
        fake_exe_dir = Path(tempfile.mkdtemp(prefix="maskit-mitmdump-argv0-"))
        self.addCleanup(lambda: shutil.rmtree(fake_exe_dir, ignore_errors=True))
        fake_python = fake_exe_dir / ("python.exe" if os.name == "nt" else "python")
        fake_python.write_bytes(b"")
        script_dir = fake_exe_dir / "Scripts" if os.name == "nt" else fake_exe_dir
        script_dir.mkdir(parents=True, exist_ok=True)
        fake_dump = script_dir / ("mitmdump.exe" if os.name == "nt" else "mitmdump")
        fake_dump.write_bytes(b"")
        with mock.patch.object(panel.sys, "executable", str(fake_python)), \
             mock.patch.object(panel.sys, "frozen", False, create=True):
            self.assertEqual(panel._mitmdump_argv0(), [str(fake_dump)])
        # 同目录不存在 mitmdump 时回退 PATH 裸命令名
        fake_dump.unlink()
        with mock.patch.object(panel.sys, "executable", str(fake_python)), \
             mock.patch.object(panel.sys, "frozen", False, create=True):
            self.assertEqual(panel._mitmdump_argv0(), ["mitmdump"])


class CombinedCaExtraTests(unittest.TestCase):
    @staticmethod
    def _make_pem_cert(cn: str) -> str:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        import datetime
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1))
            .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    def test_inherited_extra_ca_merged_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as td:
            t = Path(td)
            extra_cert_pem = self._make_pem_cert("Maskit-Test-Enterprise-Root")
            extra_file = t / "corp-root.pem"
            extra_file.write_text(extra_cert_pem, encoding="utf-8")
            bad_file = t / "bad.pem"
            bad_file.write_text("-----BEGIN CERTIFICATE-----\n!!!!notbase64!!!!\n-----END CERTIFICATE-----\n", encoding="utf-8")
            ca_cert = t / "mitm-ca.pem"
            ca_cert.write_text(self._make_pem_cert("Maskit-Test-Mitm-CA"), encoding="utf-8")
            out_ca = t / "combined-ca.pem"
            root_text = self._make_pem_cert("Maskit-Test-Mozilla-Root")
            with mock.patch.object(panel, "_ensure_ca_cert", return_value=(True, "")), \
                 mock.patch.object(panel, "CA_CERT", ca_cert), \
                 mock.patch.object(panel, "_combined_ca_path", return_value=out_ca), \
                 mock.patch.object(panel, "_certifi_bundle_text", return_value=root_text), \
                 mock.patch.dict(os.environ, {
                     "NODE_EXTRA_CA_CERTS": str(extra_file),
                     "SSL_CERT_FILE": str(bad_file),
                 }, clear=False):
                os.environ.pop("CURL_CA_BUNDLE", None)
                os.environ.pop("REQUESTS_CA_BUNDLE", None)
                info1 = panel._ensure_combined_ca()
                self.assertEqual(info1["extra_ca_count"], 1, "应恰好合并 1 张企业私有根，非法 PEM 被跳过")
                body1 = out_ca.read_text(encoding="utf-8")
                self.assertEqual(body1.count(extra_cert_pem.strip().splitlines()[1][:24]), 1)
                info2 = panel._ensure_combined_ca()
                self.assertEqual(info2["extra_ca_count"], 1, "重复生成不得重复追加同一证书")

    def test_ps_snippet_captures_prev_ca_before_override(self):
        with mock.patch.object(panel.sys, "platform", "win32"):
            _env, snip = panel._build_subscription_env("C:/tmp/combined-ca.pem", cli="claude")
        ps = snip["powershell"]
        cap_pos = ps.find("$__maskitPrevSslCa = $env:SSL_CERT_FILE")
        ov_pos = ps.find("$env:SSL_CERT_FILE = '")
        self.assertGreater(cap_pos, 0)
        self.assertGreater(ov_pos, cap_pos, "必须先捕获原 SSL_CERT_FILE 再覆盖")
        self.assertIn("finally", ps)
        self.assertIn("& __MASKIT_CLI__", ps)


class AstrLinkPinAndLockTests(unittest.TestCase):
    def test_pinned_metadata_and_revision_consistent(self):
        info = ner_engine.NER_BACKENDS[ner_engine.BACKEND_ASTR]
        pinned = info["pinned_files"]
        self.assertEqual(set(pinned.keys()), set(info["files"]))
        commit = info["source"]["revision"]
        self.assertEqual(len(commit), 40)
        self.assertIn(commit, info["source"]["base"])
        self.assertNotIn("resolve/main/", info["source"]["base"])
        for fname, meta in pinned.items():
            self.assertEqual(len(meta["sha256"]), 64)
            self.assertGreater(meta["size"], 0)

    def test_install_uses_local_pin_never_fetches_checksums_and_rolls_back_safely(self):
        info = ner_engine.NER_BACKENDS[ner_engine.BACKEND_ASTR]
        payload_map = {f: ("bytes-of-" + f).encode() for f in info["files"]}
        test_pin = {
            f: {"size": len(b), "sha256": hashlib.sha256(b).hexdigest()} for f, b in payload_map.items()
        }
        test_info = dict(info, pinned_files=test_pin)

        with tempfile.TemporaryDirectory() as td:
            install_root = Path(td) / "ner-models"
            target = install_root / info["dir"]
            target.mkdir(parents=True)
            (target / "model_int8.onnx").write_bytes(b"OLD_GOOD_MODEL")
            # 预置一个历史遗留的 .bak 目录（模拟旧版秒级冲突残留）
            stale = install_root / (info["dir"] + ".bak-1796790407")
            stale.mkdir()
            (stale / "junk.txt").write_text("stale", encoding="utf-8")

            fetched = []

            def good_dl(url, dest, timeout=180, progress=None):
                fetched.append(str(url))
                fname = str(url).rsplit("/", 1)[-1]
                data = payload_map[fname]
                Path(dest).write_bytes(data)
                if progress:
                    progress(len(data), len(data))

            orig_state = dict(ner_engine._INSTALL_STATE)
            self.addCleanup(lambda: (ner_engine._INSTALL_STATE.clear(), ner_engine._INSTALL_STATE.update(orig_state)))
            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_REQUESTED_BACKEND", ner_engine.BACKEND_ASTR), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=good_dl):
                res = ner_engine.install_backend(ner_engine.BACKEND_ASTR) if False else None
                # 用定制 test_info 走内部安装入口（含外层 _install_begin/_install_finish 等价状态）
                ner_engine._install_begin(ner_engine.BACKEND_ASTR, test_info)
                try:
                    inner_res = ner_engine._install_backend_inner(ner_engine.BACKEND_ASTR, test_info)
                    ner_engine._install_finish(True)
                except Exception as exc:
                    ner_engine._install_finish(False, str(exc))
                    raise

            self.assertTrue(inner_res["ok"])
            self.assertFalse(any("CHECKSUMS.json" in u for u in fetched), "pin 模式不得下载远端 CHECKSUMS.json")
            self.assertFalse(any("/main/" in u for u in fetched), "不得从可变 main 分支下载")
            self.assertFalse(stale.exists(), "替换成功后应清理历史遗留的 .bak-* 目录")
            self.assertFalse(list(install_root.glob(info["dir"] + ".bak-*")), "成功后不得残留本次备份")
            self.assertEqual((target / "model_int8.onnx").read_bytes(), payload_map["model_int8.onnx"])
            st = ner_engine.install_status()
            self.assertIn("migrating", st)
            self.assertFalse(st["migrating"])
            self.assertEqual(st["total"], sum(m["size"] for m in test_pin.values()))

            # 现在注入被篡改字节：必须抛 SHA256 错误、原目录保持不变、不产生残留备份
            def bad_dl(url, dest, timeout=180, progress=None):
                fname = str(url).rsplit("/", 1)[-1]
                orig = payload_map[fname]
                # 等长篡改首字节，确保越过 size 检查后命中 SHA256 校验失败
                data = b"X" + orig[1:]
                Path(dest).write_bytes(data)
                if progress:
                    progress(len(data), len(data))

            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=bad_dl):
                with self.assertRaisesRegex(ValueError, "SHA256"):
                    ner_engine._install_backend_inner(ner_engine.BACKEND_ASTR, test_info)
            self.assertEqual((target / "model_int8.onnx").read_bytes(), payload_map["model_int8.onnx"],
                             "下载/校验失败时旧模型目录绝不能被碰")
            self.assertFalse(list(install_root.glob(info["dir"] + ".bak-*")), "未发生替换不得留下孤儿备份")

    def test_cross_process_lock_blocks_concurrent_migration(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            legacy = root / "legacy"
            install_root = root / "ner-models"
            ldir = legacy / "ner_mini_zh"
            ldir.mkdir(parents=True)
            binfo = ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]
            for fname in binfo["files"]:
                (ldir / fname).write_bytes(b"legacy-model")

            # 模拟另一进程正持有迁移排他锁（本进程内用独立 fd 持锁，非阻塞重入会失败即代表跨进程锁语义生效）
            with ner_engine._model_dir_file_lock(install_root / ner_engine._MIGRATE_LOCK_FILE, exclusive=True, timeout_s=-1):
                moved = ner_engine._migrate_legacy_bundled_models(legacy, install_root)
            self.assertEqual(moved, [], "另一进程持有迁移锁时，本进程必须放弃迁移而不是并发搬目录")
            self.assertTrue(ldir.exists(), "放弃迁移时旧目录必须完整保留以便兜底读取")

    def test_disable_hf_mirror_env(self):
        hf = "https://huggingface.co/example/repo/resolve/main/a.bin"
        with mock.patch.dict(os.environ, {"MASKIT_NER_DISABLE_MIRROR": "1"}):
            self.assertEqual(ner_engine._download_candidates(hf), [hf])
        with mock.patch.dict(os.environ, {"MASKIT_NER_DISABLE_MIRROR": "0"}):
            urls = ner_engine._download_candidates(hf)
            self.assertTrue(any("hf-mirror.com" in u for u in urls))


class PackagingTrimSpecTests(unittest.TestCase):
    def test_spec_excludes_and_upx_and_platform_guard(self):
        src = (ROOT / "engine" / "maskit-engine.spec").read_text(encoding="utf-8")
        self.assertIn("upx=False", src)
        self.assertNotIn("upx=sys.platform", src)
        self.assertIn('sys.platform == "win32"', src, "onnxruntime.dll 裁剪必须有 win32 平台保护")
        for mod in ("lxml", "urwid", "tornado", "pkg_resources"):
            self.assertIn("'%s'" % mod, src)
        # 模型按需下载红线：spec 不得引入模型目录 datas
        self.assertNotIn("_model_resources", src)

    def test_build_script_invokes_frozen_feature_smoke_and_smoke_supports_model_dir(self):
        ps = (ROOT / "build.ps1").read_text(encoding="utf-8")
        self.assertIn("tests\\smoke_frozen_features.py", ps)
        self.assertIn("--ner-model-dir", ps)
        smoke_src = (ROOT / "tests" / "smoke_transport.py").read_text(encoding="utf-8")
        self.assertIn("--ner-model-dir", smoke_src)
        self.assertTrue((ROOT / "tests" / "smoke_frozen_features.py").is_file())

    def test_cargo_release_profile_present_and_no_new_deps(self):
        cargo = (ROOT / "src-tauri" / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("[profile.release]", cargo)
        self.assertIn('strip = "debuginfo"', cargo)
        self.assertIn('opt-level = "z"', cargo)
        self.assertIn("lto = true", cargo)
        self.assertNotIn('panic = "abort"', cargo)


class ExtTokenRejectVisibilityTests(unittest.TestCase):
    """扩展令牌失配可见性：只统计浏览器扩展 Origin 的 invalid_token，窗口外自动消退。"""

    def setUp(self):
        with panel._EXT_TOKEN_REJECTS_LOCK:
            self._saved = list(panel._EXT_TOKEN_REJECTS)
            panel._EXT_TOKEN_REJECTS.clear()
        self._saved_enabled = panel._ext_cfg_state.get("ext_bridge_enabled")
        panel._ext_cfg_state["ext_bridge_enabled"] = True
        self.client = panel.app.test_client()

    def tearDown(self):
        with panel._EXT_TOKEN_REJECTS_LOCK:
            panel._EXT_TOKEN_REJECTS[:] = self._saved
        panel._ext_cfg_state["ext_bridge_enabled"] = self._saved_enabled

    def test_origin_allowlist_and_active_window_and_api_exposure(self):
        # load_config() 内部会调 _sync_runtime_config 从磁盘覆盖 _ext_cfg_state；
        # 用内存副本 patch load_config 返回 ext_bridge_enabled=True，绝不写盘或改用户配置。
        base_cfg = dict(panel.load_config())
        cfg_with_ext = {**base_cfg, "ext_bridge_enabled": True}
        with mock.patch.object(panel, "load_config", return_value=cfg_with_ext):
            panel._ext_cfg_state["ext_bridge_enabled"] = True
            # 1) 普通网页 Origin 与无 Origin 的 403 一律不计入（防止普通网页循环错 token 触发面板红条）
            for origin in ("https://evil.example.com", ""):
                headers = {"X-Shield-Token": "wrong-token-0000"}
                if origin:
                    headers["Origin"] = origin
                r = self.client.get("/api/ext/ping", headers=headers)
                self.assertEqual(r.status_code, 403)
            summary = panel._ext_token_reject_summary()
            self.assertEqual(summary["count_recent"], 0)
            self.assertFalse(summary["active"])

            # 2) 合法扩展 Origin + 错误 token → 计入且 active=True，并透出到 /api/ext/ping 与 /api/status
            ext_origin = "chrome-extension://lifbdjlbpgcmbaakbjncjhekbgbkonfo"
            for _ in range(3):
                r = self.client.get(
                    "/api/ext/ping",
                    headers={"X-Shield-Token": "wrong-token-0000", "Origin": ext_origin},
                )
                self.assertEqual(r.status_code, 403)
                self.assertEqual((r.get_json() or {}).get("error"), "invalid_token")

            summary = panel._ext_token_reject_summary()
            self.assertTrue(summary["active"])
            self.assertEqual(summary["count_recent"], 3)
            self.assertEqual(summary["count_10m"], 3)

            ping_resp = self.client.get(
                "/api/ext/ping",
                headers={"X-Shield-Token": panel.API_TOKEN, "Origin": ext_origin},
            )
            self.assertEqual(ping_resp.status_code, 200, ping_resp.get_data(as_text=True))
            self.assertTrue(ping_resp.get_json()["token_rejects"]["active"])

            status_resp = self.client.get(
                "/api/status",
                headers={"X-Shield-Token": panel.API_TOKEN},
            )
            self.assertEqual(status_resp.status_code, 200, status_resp.get_data(as_text=True))
            self.assertTrue(status_resp.get_json()["ext_token_reject_active"])

            # 3) 超过活跃窗口（90s）但不足 10 分钟的旧记录：active=False 自动消退，10m 计数仍在
            now = time.time()
            with panel._EXT_TOKEN_REJECTS_LOCK:
                panel._EXT_TOKEN_REJECTS[:] = [(now - 120.0, "/api/ext/mask")]
            summary2 = panel._ext_token_reject_summary()
            self.assertFalse(summary2["active"])
            self.assertEqual(summary2["count_recent"], 0)
            self.assertEqual(summary2["count_10m"], 1)

            # 4) 用户主动关闭扩展桥接总开关：立即不告警、也不再累计新拒绝（直通是用户主动选择）
            with panel._EXT_TOKEN_REJECTS_LOCK:
                panel._EXT_TOKEN_REJECTS[:] = [(time.time(), "/api/ext/ping")]
            panel._ext_cfg_state["ext_bridge_enabled"] = False
            self.assertFalse(panel._ext_token_reject_summary()["active"])
            self.client.get(
                "/api/ext/ping",
                headers={"X-Shield-Token": "wrong-token-0000", "Origin": ext_origin},
            )
            self.assertEqual(panel._ext_token_reject_summary()["count_10m"], 1)


if __name__ == "__main__":
    unittest.main()

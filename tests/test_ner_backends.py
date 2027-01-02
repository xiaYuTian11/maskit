"""NER 后端注册与切换的最小门禁：不依赖模型文件/推理依赖。"""
import errno
import hashlib
import io
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import ner_engine  # noqa: E402


class NerBackendTests(unittest.TestCase):
    def tearDown(self):
        ner_engine.set_backend("builtin")

    def test_registry_has_two_backends(self):
        backends = {b["id"] for b in ner_engine.list_backends()}
        self.assertEqual({"builtin", "astrlink"}, backends)
        self.assertEqual(ner_engine.BACKEND_BUILTIN, "builtin")
        self.assertEqual(ner_engine.BACKEND_ASTR, "astrlink")

    def test_unknown_backend_falls_back(self):
        self.assertEqual(ner_engine.set_backend("not-a-model"), "builtin")
        self.assertEqual(ner_engine.status()["backend"], "builtin")

    def test_uninstalled_backend_keeps_last_available(self):
        """未安装的后端不得把当前可用后端顶掉：`ner_require_complete` 开着时
        切到一个空目录会让每个请求 503（一次误点就打挂整条链路）。"""
        ner_engine.set_backend("builtin")
        with mock.patch.object(ner_engine, "_backend_installed",
                              side_effect=lambda b: b == "builtin"):
            active = ner_engine.set_backend("astrlink")
        self.assertEqual("builtin", active)
        st = ner_engine.status()
        self.assertEqual("builtin", st["backend"])
        self.assertEqual("astrlink", st["requested_backend"])
        self.assertIn("未安装", st["backend_fallback"])

    def test_switch_backend_updates_status_and_clears_session(self):
        ner_engine.set_backend("builtin")
        ner_engine._SESSION = object()
        with mock.patch.object(ner_engine, "_backend_installed", return_value=True):
            ner_engine.set_backend("astrlink")
        st = ner_engine.status()
        self.assertEqual("astrlink", st["backend"])
        self.assertIsNone(ner_engine._SESSION)
        self.assertTrue(st["model_dir"].endswith("astrlink_guard"))

    def test_astrlink_noise_filters_reject_common_false_positives(self):
        b = ner_engine.BACKEND_ASTR
        # URL：本机环回 / 碎片版本路径过滤，真实内网域名保留
        self.assertTrue(ner_engine._is_false_positive_entity("URL", "https" + "://" + "127." + "0." + "0.1:8080/api", b))
        self.assertTrue(ner_engine._is_false_positive_entity("URL", "v1.2/users", b))
        self.assertFalse(ner_engine._is_false_positive_entity("URL", "https" + "://intranet.company.example/admin", b))
        # DATE：只保留完整日期形态，过滤裸季度/短月片段
        self.assertTrue(ner_engine._is_false_positive_entity("DATE", "Q4", b))
        self.assertTrue(ner_engine._is_false_positive_entity("DATE", "12月", b))
        self.assertFalse(ner_engine._is_false_positive_entity("DATE", "1992年5月18日", b))
        # ADDR / SECRET
        self.assertTrue(ner_engine._is_false_positive_entity("ADDR", "12号", b))
        self.assertFalse(ner_engine._is_false_positive_entity("ADDR", "示例市示例区示例路88号", b))
        self.assertTrue(ner_engine._is_false_positive_entity("SECRET", "--no-verify", b))
        self.assertTrue(ner_engine._is_false_positive_entity("SECRET", "model_dir", b))
        self.assertFalse(ner_engine._is_false_positive_entity("SECRET", "x9K2mZp" + "Q7w4Rt8", b))

    def test_missing_deps_is_distinct_from_missing_model_in_init(self):
        """模型齐备、只缺推理依赖 → 报「推理依赖缺失」。

        模型目录必须自己造：`engine/models/` 被 gitignore，CI 检出后不存在，
        若依赖本机模型文件，本机绿而 CI 红（2026-12-11 实测）。用空占位文件
        走通「文件齐备」这条路即可，_init_ner_locked 在缺依赖时不会读文件内容。
        """
        with tempfile.TemporaryDirectory() as tmp:
            model_dir = Path(tmp)
            (model_dir / "tokenizer.json").write_text("{}", encoding="utf-8")
            (model_dir / "model_quantized.onnx").write_bytes(b"")
            (model_dir / "config.json").write_text('{"id2label": {"0": "O"}}', encoding="utf-8")
            with mock.patch.object(ner_engine, "_MODEL_DIR", model_dir), \
                 mock.patch.object(ner_engine, "_missing_deps", return_value=["onnxruntime"]):
                with ner_engine._INIT_LOCK:
                    ner_engine._INITIALIZED = False
                    ner_engine._SESSION = None
                    ner_engine._INIT_FAILED = False
                    ok = ner_engine._init_ner_locked()
                self.assertFalse(ok)
                self.assertTrue(ner_engine._INIT_FAILED)
                self.assertIn("推理依赖缺失", ner_engine.status()["last_error"])
        ner_engine._INIT_FAILED = False
        ner_engine._LAST_ERROR = ""

    def test_transparent_normalize_ner_entity_respects_builtin_rules(self):
        import transparent as tr

        old_rules = dict(tr.BUILTIN_RULES)
        try:
            priv_ip = ".".join(["192", "168", "1", "10"])
            int_ip = ".".join(["10", "0", "0", "8"])
            loop_ip = ".".join(["127", "0", "0", "1"])

            tr.BUILTIN_RULES = dict(old_rules, IP_PRIVATE=False, IP_INTERNAL=False, CARD=True)
            self.assertIsNone(tr._normalize_ner_entity(priv_ip, "IP"))
            self.assertIsNone(tr._normalize_ner_entity(int_ip, "IP"))
            self.assertIsNone(tr._normalize_ner_entity(loop_ip, "IP"))

            tr.BUILTIN_RULES["IP_PRIVATE"] = True
            self.assertEqual(tr._normalize_ner_entity(priv_ip, "IP"), "IP_PRIVATE")
            self.assertIsNone(tr._normalize_ner_entity(loop_ip, "IP"))

            tr.BUILTIN_RULES["IP_INTERNAL"] = True
            self.assertEqual(tr._normalize_ner_entity(int_ip, "IP"), "IP_INTERNAL")

            # 非法 Luhn 卡号即使由 NER 检出也必须被过滤；关闭 CARD 开关时合法卡号也跳过
            bad_card = "4" + "1" * 14 + "2"
            good_card = "4" + "1" * 15
            self.assertIsNone(tr._normalize_ner_entity(bad_card, "CARD"))
            self.assertEqual(tr._normalize_ner_entity(good_card, "CARD"), "CARD")
            tr.BUILTIN_RULES["CARD"] = False
            self.assertIsNone(tr._normalize_ner_entity(good_card, "CARD"))
        finally:
            tr.BUILTIN_RULES = old_rules


class NerInstallTests(unittest.TestCase):
    """按需下载：校验（大小 + SHA256）、坏包不毁旧模型、旧内置模型迁移、异步进度。"""

    FILES = ("model_quantized.onnx", "tokenizer.json", "config.json")

    def tearDown(self):
        with ner_engine._INSTALL_STATE_LOCK:
            ner_engine._INSTALL_STATE.update({
                "active": False, "backend": "", "phase": "", "bytes": 0, "total": 0,
                "started_at": 0.0, "finished_at": 0.0, "ok": None, "error": "",
            })

    def _make_zip(self, directory, content=b"synthetic model"):
        archive = Path(directory) / "ner.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name in self.FILES:
                z.writestr(name, content if name.endswith(".onnx") else "{}")
        data = archive.read_bytes()
        return archive, len(data), hashlib.sha256(data).hexdigest()

    def _builtin_source(self, archive, size, sha256):
        return {
            "type": "zip", "url": "https://example.invalid/ner_mini_zh.zip",
            "size": size, "sha256": sha256,
            "note": "synthetic",
        }

    def test_zip_install_verifies_size_and_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_root = root / "ner-models"
            archive, size, sha = self._make_zip(root)
            src = self._builtin_source(archive, size, sha)
            info = dict(ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN], source=src)
            seen_progress = []

            def fake_download(url, dest, timeout=180, progress=None):
                shutil.copyfile(archive, dest)
                if progress:
                    progress(size, size)
                seen_progress.append((url, size))

            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_REQUESTED_BACKEND", "astrlink"), \
                 mock.patch.dict(ner_engine.NER_BACKENDS, {ner_engine.BACKEND_BUILTIN: info}), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=fake_download):
                result = ner_engine.install_backend(ner_engine.BACKEND_BUILTIN)
                self.assertTrue(result["ok"])
                target = install_root / "ner_mini_zh"
                for name in self.FILES:
                    self.assertTrue((target / name).is_file(), name)
                self.assertEqual((target / "model_quantized.onnx").read_bytes(), b"synthetic model")
                st = ner_engine.install_status()
                self.assertFalse(st["active"])
                self.assertTrue(st["ok"])
                self.assertEqual(st["backend"], "builtin")

    def test_bad_digest_or_size_keeps_previous_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_root = root / "ner-models"
            archive, size, sha = self._make_zip(root, content=b"good model")
            good = self._builtin_source(archive, size, sha)
            info = dict(ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN], source=good)

            def fake_download(url, dest, timeout=180, progress=None):
                shutil.copyfile(url, dest) if str(url).startswith("file://") else shutil.copyfile(archive, dest)
                if progress:
                    progress(dest.stat().st_size, dest.stat().st_size)

            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_REQUESTED_BACKEND", "astrlink"), \
                 mock.patch.dict(ner_engine.NER_BACKENDS, {ner_engine.BACKEND_BUILTIN: info}), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=fake_download):
                ner_engine.install_backend(ner_engine.BACKEND_BUILTIN)
                target = install_root / "ner_mini_zh"
                self.assertEqual((target / "model_quantized.onnx").read_bytes(), b"good model")

                # 1) SHA256 不符
                bad_sha = self._builtin_source(archive, size, "0" * 64)
                ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]["source"] = bad_sha
                with self.assertRaisesRegex(ValueError, "SHA256"):
                    ner_engine.install_backend(ner_engine.BACKEND_BUILTIN)
                self.assertEqual((target / "model_quantized.onnx").read_bytes(), b"good model")
                st = ner_engine.install_status()
                self.assertFalse(st["active"])
                self.assertFalse(st["ok"])
                self.assertIn("SHA256", st["error"])

                # 2) 大小不符
                bad_size = self._builtin_source(archive, size + 1, sha)
                ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]["source"] = bad_size
                with self.assertRaisesRegex(ValueError, "大小不符"):
                    ner_engine.install_backend(ner_engine.BACKEND_BUILTIN)
                self.assertEqual((target / "model_quantized.onnx").read_bytes(), b"good model")
                # 失败后目录里不残留 .download-* 临时目录
                leftovers = [p.name for p in install_root.iterdir() if p.name.startswith(".download-")]
                self.assertEqual(leftovers, [])

    def test_migrate_legacy_bundled_models(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = root / "legacy"
            install_root = root / "ner-models"
            ldir = legacy / "ner_mini_zh"
            ldir.mkdir(parents=True)
            for name in self.FILES:
                (ldir / name).write_text("legacy-" + name, encoding="utf-8")

            # 1) 迁移成功：搬进数据目录并清掉旧目录
            moved = ner_engine._migrate_legacy_bundled_models(legacy, install_root)
            self.assertEqual(moved, ["builtin"])
            target = install_root / "ner_mini_zh"
            for name in self.FILES:
                self.assertEqual((target / name).read_text(encoding="utf-8"), "legacy-" + name)
            self.assertFalse(ldir.exists())

            # 2) 旧模型不完整：不动、返回空、保留旧目录
            partial = root / "legacy2" / "ner_mini_zh"
            partial.mkdir(parents=True)
            (partial / "model_quantized.onnx").write_text("only-one", encoding="utf-8")
            self.assertEqual(ner_engine._migrate_legacy_bundled_models(root / "legacy2", install_root), [])
            self.assertTrue((partial / "model_quantized.onnx").exists())

            # 3) 目标已完整：不覆盖新模型，只清理旧目录
            legacy3 = root / "legacy3"
            l3 = legacy3 / "ner_mini_zh"
            l3.mkdir(parents=True)
            for name in self.FILES:
                (l3 / name).write_text("old-" + name, encoding="utf-8")
            moved3 = ner_engine._migrate_legacy_bundled_models(legacy3, install_root)
            self.assertEqual(moved3, [])
            for name in self.FILES:
                self.assertEqual((target / name).read_text(encoding="utf-8"), "legacy-" + name)
            self.assertFalse(l3.exists())

    def test_async_install_progress_and_mutual_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_root = root / "ner-models"
            archive, size, sha = self._make_zip(root)
            src = self._builtin_source(archive, size, sha)
            info = dict(ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN], source=src)
            gate = threading.Event()
            entered = threading.Event()

            def fake_download(url, dest, timeout=180, progress=None):
                shutil.copyfile(archive, dest)
                if progress:
                    progress(size, size)
                entered.set()
                gate.wait(5)

            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_REQUESTED_BACKEND", "astrlink"), \
                 mock.patch.dict(ner_engine.NER_BACKENDS, {ner_engine.BACKEND_BUILTIN: info}), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=fake_download):
                try:
                    started, state = ner_engine.start_install_backend(ner_engine.BACKEND_BUILTIN)
                    self.assertTrue(started)
                    self.assertTrue(state["active"])
                    self.assertEqual(state["backend"], "builtin")
                    self.assertTrue(entered.wait(5))
                    # 已有任务在跑时再次启动：不抛错，返回 started=False 与当前状态
                    started2, state2 = ner_engine.start_install_backend(ner_engine.BACKEND_BUILTIN)
                    self.assertFalse(started2)
                    self.assertTrue(state2["active"])
                    snapshot = ner_engine.install_status()
                    self.assertEqual(snapshot["phase"], "download")
                    self.assertEqual(snapshot["bytes"], size)
                    self.assertEqual(snapshot["total"], size)
                finally:
                    gate.set()
                deadline = time.time() + 5
                while time.time() < deadline and ner_engine.install_status()["active"]:
                    time.sleep(0.02)
                st = ner_engine.install_status()
                self.assertFalse(st["active"])
                self.assertTrue(st["ok"], st.get("error"))
                self.assertEqual(st["phase"], "done")
                self.assertTrue((install_root / "ner_mini_zh" / "model_quantized.onnx").is_file())

    def test_download_candidates_override_and_mirrors(self):
        builtin_url = ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]["source"]["url"]
        with mock.patch.dict(os.environ, {"MASKIT_NER_MODEL_URL": "", "MASKIT_NER_GH_MIRROR": ""}):
            self.assertEqual(ner_engine._download_candidates(builtin_url), [builtin_url])
        override = "https://example.invalid/custom-model.zip"
        mirror = "https://mirror.invalid"
        with mock.patch.dict(os.environ, {"MASKIT_NER_MODEL_URL": override,
                                          "MASKIT_NER_GH_MIRROR": mirror}):
            urls = ner_engine._download_candidates(builtin_url)
            self.assertEqual(urls[0], override)
            self.assertEqual(urls[1], builtin_url)
            self.assertEqual(urls[2], mirror + "/" + builtin_url)
        hf = "https://huggingface.co/example/repo/resolve/main/model.onnx"
        with mock.patch.dict(os.environ, {"MASKIT_NER_MODEL_URL": "", "MASKIT_NER_GH_MIRROR": ""}):
            self.assertEqual(ner_engine._download_candidates(hf),
                             [hf, hf.replace("https://huggingface.co", "https://hf-mirror.com", 1)])

    # ── 失败原因归类、重试策略、进度单调、临时目录清理、手动安装元数据 ──────────

    class _FakeResponse:
        """可编排的 urlopen 返回值：按 chunk 吐出数据，可在中途抛读取异常。"""

        def __init__(self, chunks, total, fail_after=None, fail_exc=None):
            self._chunks = list(chunks)
            self._idx = 0
            self._total = total
            self._fail_after = fail_after
            self._fail_exc = fail_exc
            self.headers = {"Content-Length": str(total)} if total else {}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, _n=-1):
            if self._fail_after is not None and self._idx >= self._fail_after:
                raise self._fail_exc
            if self._idx >= len(self._chunks):
                return b""
            chunk = self._chunks[self._idx]
            self._idx += 1
            return chunk

    def _download_with_mock(self, side_effect):
        """在清空调候选环境变量的前提下，用 mock 替换 urlopen 调 `_download_file`。"""
        from unittest import mock as _mock

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "model.bin"
            with _mock.patch.dict(os.environ, {"MASKIT_NER_MODEL_URL": "",
                                               "MASKIT_NER_GH_MIRROR": "",
                                               "MASKIT_NER_DISABLE_MIRROR": "1"}), \
                 _mock.patch.object(ner_engine.urllib.request, "urlopen", side_effect=side_effect) as m:
                url = ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]["source"]["url"]
                try:
                    ner_engine._download_file(url, dest)
                except Exception as exc:  # noqa: BLE001 —— 由调用方断言类型与文案
                    return exc, m.call_count, dest
                return None, m.call_count, dest

    @staticmethod
    def _http_error(code):
        return urllib.error.HTTPError("https://example.invalid/x.zip", code, "err",
                                      hdrs={}, fp=io.BytesIO(b""))

    def test_404_is_classified_and_not_retried(self):
        exc, calls, _ = self._download_with_mock(side_effect=lambda *a, **k: (_ for _ in ()).throw(self._http_error(404)))
        self.assertIsInstance(exc, ner_engine.ModelInstallError)
        self.assertIsInstance(exc, ValueError)  # 兼容既有按 ValueError 捕获的调用方
        self.assertEqual(calls, 1, "4xx 不应重试同一地址")
        self.assertIn("HTTP 404", str(exc))
        self.assertIn("手动安装", str(exc))

    def test_5xx_is_retried_then_classified(self):
        exc, calls, _ = self._download_with_mock(side_effect=lambda *a, **k: (_ for _ in ()).throw(self._http_error(503)))
        self.assertIsInstance(exc, ner_engine.ModelInstallError)
        self.assertEqual(calls, 2, "5xx 应按每地址 2 次重试")
        self.assertIn("HTTP 503", str(exc))
        self.assertIn("暂时不可用", str(exc))

    def test_timeout_and_ssl_errors_are_classified(self):
        import ssl

        exc, calls, _ = self._download_with_mock(
            side_effect=lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError(TimeoutError("timed out"))))
        self.assertIn("超时", str(exc))
        self.assertEqual(calls, 2)

        cert_err = ssl.SSLCertVerificationError(1, "certificate verify failed")
        exc_ssl, _, _ = self._download_with_mock(
            side_effect=lambda *a, **k: (_ for _ in ()).throw(urllib.error.URLError(cert_err)))
        self.assertIn("证书校验失败", str(exc_ssl))

    def test_connection_reset_mid_download_is_classified(self):
        def fake_urlopen(*_a, **_k):
            raise ConnectionResetError("connection reset by peer")

        exc, calls, _ = self._download_with_mock(side_effect=fake_urlopen)
        self.assertIsInstance(exc, ner_engine.ModelInstallError)
        self.assertEqual(calls, 2, "连接中断属于可重试的网络错误")
        self.assertIn("连接中断", str(exc))

    def test_disk_full_aborts_without_retry(self):
        exc, calls, _ = self._download_with_mock(
            side_effect=lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENOSPC, "No space left on device")))
        self.assertIsInstance(exc, ner_engine.ModelInstallError)
        self.assertEqual(calls, 1, "本地写盘失败换镜像重试无意义")
        self.assertIn("磁盘空间不足", str(exc))

    def test_partial_progress_is_monotonic_across_retry(self):
        chunk = b"x" * 1024 * 1024
        first = self._FakeResponse([chunk, chunk], 5 * 1024 * 1024,
                                   fail_after=2, fail_exc=ConnectionResetError("reset"))
        second = self._FakeResponse([chunk] * 5, 5 * 1024 * 1024)
        responses = [first, second]

        def fake_urlopen(*_a, **_k):
            return responses.pop(0)

        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "model.bin"
            seen = []
            with mock.patch.dict(os.environ, {"MASKIT_NER_MODEL_URL": "",
                                              "MASKIT_NER_GH_MIRROR": "",
                                              "MASKIT_NER_DISABLE_MIRROR": "1"}), \
                 mock.patch.object(ner_engine.urllib.request, "urlopen", side_effect=fake_urlopen):
                url = ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN]["source"]["url"]
                ner_engine._download_file(url, dest, progress=lambda read, total: seen.append(read))
            self.assertEqual(dest.stat().st_size, 5 * 1024 * 1024)
        self.assertTrue(seen)
        self.assertEqual(seen, sorted(seen), "重试后进度条不得回跳")
        self.assertEqual(seen[-1], 5 * 1024 * 1024)

    def test_stale_temp_dirs_cleaned_on_install_begin(self):
        with tempfile.TemporaryDirectory() as tmp:
            install_root = Path(tmp) / "ner-models"
            old_dir = install_root / ".download-builtin-old"
            fresh_dir = install_root / ".download-builtin-fresh"
            migrate_old = install_root / ".migrate-ner_mini_zh-old"
            keep = install_root / "ner_mini_zh"
            for p in (old_dir, fresh_dir, migrate_old, keep):
                p.mkdir(parents=True)
            (old_dir / "half.zip").write_bytes(b"partial")
            old_ts = time.time() - 7200
            os.utime(old_dir, (old_ts, old_ts))
            os.utime(migrate_old, (old_ts, old_ts))

            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root):
                ner_engine._install_begin("builtin", ner_engine.NER_BACKENDS[ner_engine.BACKEND_BUILTIN])
                try:
                    self.assertFalse(old_dir.exists(), "过期下载临时目录应被清理")
                    self.assertFalse(migrate_old.exists(), "过期迁移临时目录应被清理")
                    self.assertTrue(fresh_dir.exists(), "新近的临时目录不得误删")
                    self.assertTrue(keep.exists(), "正式模型目录不得误删")
                finally:
                    ner_engine._install_finish(True)

    def test_list_backends_exposes_manual_install_metadata(self):
        by_id = {b["id"]: b for b in ner_engine.list_backends()}
        builtin = by_id["builtin"]
        self.assertEqual(builtin["download_kind"], "zip")
        self.assertEqual(len(builtin["download_files"]), 1)
        bf = builtin["download_files"][0]
        self.assertEqual(bf["name"], "ner_mini_zh.zip")
        self.assertTrue(bf["url"].endswith("/ner_mini_zh.zip"))
        self.assertEqual(bf["size"], 77076064)
        self.assertEqual(bf["sha256"], ner_engine.NER_BACKENDS["builtin"]["source"]["sha256"])

        astr = by_id["astrlink"]
        self.assertEqual(astr["download_kind"], "files")
        self.assertEqual([f["name"] for f in astr["download_files"]], list(astr["files"]))
        base = ner_engine.NER_BACKENDS["astrlink"]["source"]["base"]
        for f in astr["download_files"]:
            self.assertTrue(f["url"].startswith(base))
            self.assertEqual(len(f["sha256"]), 64)
            self.assertGreater(f["size"], 0)

    def test_install_failure_state_carries_readable_reason(self):
        err = ner_engine.ModelInstallError("连接下载服务器超时，请检查网络或代理设置后重试",
                                           "TimeoutError: timed out")

        def fake_download(url, dest, timeout=30, progress=None):
            raise err

        with tempfile.TemporaryDirectory() as tmp:
            install_root = Path(tmp) / "ner-models"
            with mock.patch.object(ner_engine, "_INSTALL_ROOT", install_root), \
                 mock.patch.object(ner_engine, "_REQUESTED_BACKEND", "astrlink"), \
                 mock.patch.object(ner_engine, "_download_file", side_effect=fake_download):
                with self.assertRaises(ner_engine.ModelInstallError):
                    ner_engine.install_backend(ner_engine.BACKEND_BUILTIN)
                st = ner_engine.install_status()
                self.assertFalse(st["active"])
                self.assertFalse(st["ok"])
                self.assertIn("连接下载服务器超时", st["error"])
                self.assertIn("TimeoutError", st["error"], "技术细节应保留在括号里可追查")


if __name__ == "__main__":
    unittest.main()

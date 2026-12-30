"""NER 后端注册与切换的最小门禁：不依赖模型文件/推理依赖。"""
import hashlib
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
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


if __name__ == "__main__":
    unittest.main()

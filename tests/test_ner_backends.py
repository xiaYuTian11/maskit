"""NER 后端注册与切换的最小门禁：不依赖模型文件/推理依赖。"""
import sys
import unittest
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


if __name__ == "__main__":
    unittest.main()

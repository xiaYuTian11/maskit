"""NER 后端注册与切换的最小门禁：不依赖模型文件/推理依赖。"""
import sys
import tempfile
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


if __name__ == "__main__":
    unittest.main()

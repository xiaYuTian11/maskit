"""本地 OCR 空闲自动释放与再激活契约测试。

锁四条红线：
1. 正在借用（inflight > 0）时绝不释放，即使 force=True；
2. 闲置满 TTL 后释放单例，且旧引用不被破坏；
3. 释放后下一次调用（available / _load_backend）自动重新加载激活；
4. TTL=0 禁用自动释放，环境变量优先于配置，配置归一化拒绝非法值。
"""
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ocr_engine as E  # noqa: E402


class _FakeEngine:
    """模拟轻量模型实例：只跟踪是否被真实使用过与实例身份。"""

    def __init__(self, tag):
        self.tag = tag
        self.calls = 0

    def __call__(self, _payload):
        self.calls += 1
        return ([], 0.01)


class OcrIdleReleaseTests(unittest.TestCase):
    def setUp(self):
        self._old_cfg_ttl = E._CFG_IDLE_TTL_S
        E.reset_for_tests()
        with E._ENGINE_LOCK:
            E._LAST_USED_AT = time.monotonic()

    def tearDown(self):
        E.set_idle_release_ttl(self._old_cfg_ttl)
        E.reset_for_tests()

    def _install_fake_rapidocr(self):
        created = []

        def _factory(*_a, **_kw):
            inst = _FakeEngine(len(created) + 1)
            created.append(inst)
            return inst

        fake_mod = types.SimpleNamespace(RapidOCR=_factory)
        # 注意：绝不能用 mock.patch.dict(sys.modules, ...) 整体快照回滚——
        # E.available() 内部会顺带 import numpy / cv2，快照退出时会把这些新 import 的
        # C 扩展模块从 sys.modules 抹掉，后续用例二次 import numpy 会因 np._NoValue
        # 实例身份不一致触发 TypeError。这里只精确替换/还原 rapidocr_onnxruntime 单键。
        sentinel = object()
        orig = sys.modules.get("rapidocr_onnxruntime", sentinel)
        sys.modules["rapidocr_onnxruntime"] = fake_mod

        def _restore():
            if orig is sentinel:
                sys.modules.pop("rapidocr_onnxruntime", None)
            else:
                sys.modules["rapidocr_onnxruntime"] = orig

        self.addCleanup(_restore)
        patcher_ensure = mock.patch("ocr_runtime._ensure_on_syspath", return_value=None)
        self.addCleanup(patcher_ensure.stop)
        patcher_ensure.start()
        return created

    def test_default_ttl_is_600s(self):
        with mock.patch.dict("os.environ", {}, clear=False):
            import os
            os.environ.pop(E._IDLE_TTL_ENV, None)
            E.set_idle_release_ttl(600)
            self.assertEqual(E._effective_idle_ttl_s(), 600.0)

    def test_never_release_while_inflight_even_force(self):
        with E._ENGINE_LOCK:
            E._ENGINE = object()
            E._INFLIGHT = 1
            E._LAST_USED_AT = time.monotonic() - 10000
        try:
            self.assertFalse(E._release_idle_if_expired(force=True))
            self.assertIsNotNone(E._ENGINE)
            # 普通超时路径也不释放
            self.assertFalse(E._release_idle_if_expired())
        finally:
            with E._ENGINE_LOCK:
                E._INFLIGHT = 0
        # 借用归还后立即可以释放
        self.assertTrue(E._release_idle_if_expired())
        self.assertIsNone(E._ENGINE)

    def test_concurrent_borrow_blocks_release_until_finished(self):
        entered = threading.Event()
        release_event = threading.Event()

        with E._ENGINE_LOCK:
            E._ENGINE = object()
            E._LAST_USED_AT = time.monotonic() - 10000

        def _worker():
            with E._borrow_active():
                entered.set()
                release_event.wait(timeout=3.0)

        t = threading.Thread(target=_worker)
        t.start()
        self.assertTrue(entered.wait(timeout=2.0))
        try:
            # 模拟用户正在跑 OCR 时，回收线程尝试回收（TTL 设成极短或已超时）
            self.assertFalse(E._release_idle_if_expired(force=True))
            self.assertFalse(E._release_idle_if_expired())
        finally:
            release_event.set()
            t.join(timeout=3.0)

        # worker 归还借用后，下一拍回收成功
        with E._ENGINE_LOCK:
            E._LAST_USED_AT = time.monotonic() - 10000
        self.assertTrue(E._release_idle_if_expired())

    def test_idle_release_then_lazy_reload_reactivates(self):
        # 清理由 addCleanup 在本用例结束后自动完成
        created = self._install_fake_rapidocr()
        ok1, why1 = E.available()
        self.assertTrue(ok1)
        self.assertEqual(why1, "")
        self.assertEqual(len(created), 1)
        first_engine = created[0]

        # 未到期前不释放
        self.assertFalse(E._release_idle_if_expired())
        self.assertIs(E._ENGINE, first_engine)

        # 推进虚拟时钟到 TTL 之后 → 释放
        future = time.monotonic() + E._effective_idle_ttl_s() + 5
        self.assertTrue(E._release_idle_if_expired(now=future))
        self.assertIsNone(E._ENGINE)
        self.assertFalse(E._WARMED[0])
        # 旧引用本身未被破坏（CPython 局部引用仍可正常使用）
        self.assertEqual(first_engine.tag, 1)

        # 用户再次发起图片请求 → available() / 加载自动重新创建模型并激活
        ok2, why2 = E.available()
        self.assertTrue(ok2, why2)
        self.assertEqual(len(created), 2)
        self.assertIsNot(E._ENGINE, first_engine)
        self.assertIs(E._ENGINE, created[1])

    def test_ttl_zero_disables_auto_release(self):
        with E._ENGINE_LOCK:
            E._ENGINE = object()
            E._LAST_USED_AT = time.monotonic() - 99999
        E.set_idle_release_ttl(0)
        self.assertFalse(E._release_idle_if_expired())
        self.assertIsNotNone(E._ENGINE)
        # 显式 force 释放仅用于测试/运维，仍可用
        self.assertTrue(E._release_idle_if_expired(force=True))

    def test_env_ttl_overrides_config_and_invalid_values_ignored(self):
        E.set_idle_release_ttl(600)
        with mock.patch.dict("os.environ", {E._IDLE_TTL_ENV: "45"}):
            self.assertEqual(E._effective_idle_ttl_s(), 45.0)
        with mock.patch.dict("os.environ", {E._IDLE_TTL_ENV: "0"}):
            self.assertEqual(E._effective_idle_ttl_s(), 0.0)
        E.set_idle_release_ttl("not-a-number")
        self.assertEqual(E._effective_idle_ttl_s(), 600.0)
        E.set_idle_release_ttl(float("nan"))
        self.assertEqual(E._effective_idle_ttl_s(), 600.0)


class OcrIdleConfigParityTests(unittest.TestCase):
    def test_panel_defaults_and_normalization(self):
        import panel

        d = panel.default_config()
        self.assertIs(d["ui_idle_release"], True)
        self.assertEqual(d["ui_idle_release_minutes"], 10)
        self.assertEqual(d["ocr_idle_release_s"], 600)

        n = panel.normalize_config({
            "ui_idle_release": False,
            "ui_idle_release_minutes": "abc",
            "ocr_idle_release_s": 0,
        }, [])
        self.assertIs(n["ui_idle_release"], False)
        self.assertEqual(n["ui_idle_release_minutes"], 10)
        self.assertEqual(n["ocr_idle_release_s"], 0)

        n2 = panel.normalize_config({
            "ui_idle_release_minutes": 9999,
            "ocr_idle_release_s": 99999999,
        }, [])
        self.assertEqual(n2["ui_idle_release_minutes"], 120)
        self.assertEqual(n2["ocr_idle_release_s"], 86400)

    def test_transparent_publishes_ttl_in_reload_path(self):
        import ast
        import panel

        root = Path(__file__).resolve().parents[1]
        src = (root / "engine" / "transparent.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        reload_fn = next(
            (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_maybe_reload"),
            None,
        )
        self.assertIsNotNone(reload_fn, "transparent._maybe_reload 不存在")
        seg = ast.get_source_segment(src, reload_fn)
        self.assertIn("set_idle_release_ttl", seg)
        # 快照读取函数也必须把配置项传进 s
        settings_fn = next(
            (n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_read_settings"),
            None,
        )
        self.assertIsNotNone(settings_fn)
        sseg = ast.get_source_segment(src, settings_fn)
        self.assertIn("ocr_idle_release_s", sseg)
        self.assertIs(panel.default_config()["ui_idle_release"], True)



class OcrIdleCapTests(unittest.TestCase):
    """低内存画像的空闲卸载上限（与 NER 同一口径）。"""

    def setUp(self):
        self._old_cfg = E._CFG_IDLE_TTL_S
        self._old_cap = E._IDLE_TTL_CAP_S
        E._IDLE_TTL_CAP_S = 120
        E.set_idle_release_ttl(600)

    def tearDown(self):
        E._IDLE_TTL_CAP_S = self._old_cap
        E.set_idle_release_ttl(self._old_cfg)

    def test_configured_ttl_is_capped(self):
        self.assertEqual(E._effective_idle_ttl_s(), 120)

    def test_never_release_is_respected(self):
        E.set_idle_release_ttl(0)
        self.assertEqual(E._effective_idle_ttl_s(), 0)

    def test_no_cap_keeps_configured_value(self):
        E._IDLE_TTL_CAP_S = None
        self.assertEqual(E._effective_idle_ttl_s(), 600)
if __name__ == "__main__":
    unittest.main()

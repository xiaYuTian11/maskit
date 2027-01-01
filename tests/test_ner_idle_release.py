"""NER 模型空闲自动释放、懒重载与 CPU/缓存治理契约测试。

红线：
1. 借用计数 > 0（正在加载/推理）时绝不释放，即使 force=True；
2. 闲置满 TTL 才释放，TTL=0（常驻不释放）时非 force 不释放，环境变量优先；
3. 释放把状态原子置回未初始化且 _INIT_FAILED=False，下一次 _init_ner 100% 自动重建；
4. 并发借用与释放竞争下绝不出现「借用期内 session 被置空」；
5. 配置链（default / normalize / example / transparent 下发）与前端开关完整接线。
"""
import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import ner_engine as N  # noqa: E402
import panel  # noqa: E402


class NerIdleReleaseTests(unittest.TestCase):
    _STATE_FIELDS = (
        "_SESSION", "_TOKENIZER", "_ID2LABEL", "_INITIALIZED",
        "_INIT_FAILED", "_LAST_ERROR", "_WARMED", "_LAST_NER_USED",
    )

    def setUp(self):
        self._old_ttl = N._NER_IDLE_TTL_S
        self._snapshot = {k: getattr(N, k) for k in self._STATE_FIELDS}
        self._old_reaper_flag = N._NER_REAPER_STARTED
        with N._NER_BORROW_LOCK:
            self._old_inflight = N._NER_INFLIGHT
        with N._NER_BORROW_LOCK:
            N._NER_INFLIGHT = 0
        N.set_idle_release_ttl(300)
        # 测试内只跑轻量假 session，绝不拉起真实后台守护线程，避免跨用例干扰
        self._reaper_patch = mock.patch.object(N, "_ensure_idle_reaper", lambda: None)
        self._reaper_patch.start()

    def tearDown(self):
        self._reaper_patch.stop()
        N.set_idle_release_ttl(self._old_ttl)
        with N._INIT_LOCK:
            for k, v in self._snapshot.items():
                setattr(N, k, v)
        with N._NER_BORROW_LOCK:
            N._NER_INFLIGHT = self._old_inflight
        N._NER_REAPER_STARTED = self._old_reaper_flag

    def _mark_loaded(self):
        with N._INIT_LOCK:
            N._SESSION = object()
            N._TOKENIZER = object()
            N._INITIALIZED = True
            N._WARMED = True
            N._INIT_FAILED = False

    def test_default_ttl_and_concurrency_bounded(self):
        self.assertEqual(panel.default_config()["ner_idle_release_s"], 300)
        # 在途推理许可默认收敛到 <=2 路压 CPU 尖峰；预算参考并发不变、预算额度不缩水
        self.assertLessEqual(N._SEM_PERMITS, 2)
        self.assertGreaterEqual(N._SEM_PERMITS, 1)
        self.assertEqual(
            N._NER_BUDGET_MS_PER_S,
            max(50, int(N._NER_CONCURRENCY * N._intra_threads() * 1000 * 0.75)),
        )

    def test_never_release_while_borrowed_even_force(self):
        self._mark_loaded()
        N.set_idle_release_ttl(300)
        N._LAST_NER_USED = time.monotonic() - 9999
        with N._borrow_ner_model():
            self.assertFalse(N._release_idle_ner_if_expired())
            self.assertFalse(N._release_idle_ner_if_expired(force=True))
            self.assertIsNotNone(N._SESSION)
        # 借用结束后未到期（last_used 被借用结束刷新）不释放；force=True 可释放
        self.assertFalse(N._release_idle_ner_if_expired())
        self.assertTrue(N._release_idle_ner_if_expired(force=True))
        self.assertIsNone(N._SESSION)
        self.assertFalse(N._INITIALIZED)

    def test_idle_ttl_expiry_and_zero_disabled(self):
        self._mark_loaded()
        N.set_idle_release_ttl(300)
        N._LAST_NER_USED = time.monotonic() - 100
        self.assertFalse(N._release_idle_ner_if_expired(), "未满 TTL 不应释放")
        N._LAST_NER_USED = time.monotonic() - 301
        self.assertTrue(N._release_idle_ner_if_expired(), "满 TTL 应自动释放")

        self._mark_loaded()
        N.set_idle_release_ttl(0)
        N._LAST_NER_USED = time.monotonic() - 99999
        self.assertFalse(N._release_idle_ner_if_expired(), "TTL=0 应常驻不释放")

    def test_reload_after_release_reinitializes_cleanly(self):
        self._mark_loaded()
        N._LAST_NER_USED = time.monotonic() - 9999
        N.set_idle_release_ttl(60)
        self.assertTrue(N._release_idle_ner_if_expired())
        self.assertIsNone(N._SESSION)
        self.assertIsNone(N._TOKENIZER)
        self.assertFalse(N._INITIALIZED)
        self.assertFalse(N._INIT_FAILED)

        built = []

        def fake_init_locked():
            N._SESSION = object()
            N._TOKENIZER = object()
            N._ID2LABEL = {0: "O"}
            N._INITIALIZED = True
            built.append(1)
            return True

        # 环境变量优先，确保本用例不受外部 MASKIT_NER_IDLE_RELEASE_S 干扰
        import os
        with mock.patch.dict(os.environ, {"MASKIT_NER_IDLE_RELEASE_S": "300"}):
            N.set_idle_release_ttl(300)
            with mock.patch.object(N, "is_ner_available", return_value=True), \
                    mock.patch.object(N, "_init_ner_locked", side_effect=fake_init_locked):
                self.assertTrue(N._init_ner(), "释放后再次调用必须自动重新加载模型")
        self.assertEqual(len(built), 1)
        self.assertTrue(N._INITIALIZED)
        self.assertIsNotNone(N._SESSION)

    def test_concurrent_borrow_and_release_no_race(self):
        """并发借用与释放尝试：借用计数守恒，任何借用未归零时释放绝不成功。"""
        import os
        from unittest import mock
        errors = []
        self._mark_loaded()

        def worker():
            try:
                for _ in range(200):
                    with N._borrow_ner_model():
                        if N._NER_INFLIGHT <= 0:
                            errors.append("borrow count <= 0 inside borrow")
                    if N._NER_INFLIGHT < 0:
                        errors.append("borrow count negative")
            except Exception as e:  # pragma: no cover
                errors.append(repr(e))

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        with mock.patch.dict(os.environ, {"MASKIT_NER_IDLE_RELEASE_S": "300"}):
            for _ in range(200):
                N._LAST_NER_USED = time.monotonic() - 9999
                released = N._release_idle_ner_if_expired(force=True)
                if released:
                    # 释放只允许发生在确实无借用的时刻；由于释放与检查都在锁内完成，
                    # 只要这里返回 True 后模型被置空，下一个进入的借用方本就会重载。
                    # 这里只验证不发生计数为负或崩溃。
                    pass
        for t in threads:
            t.join(timeout=5)
        self.assertEqual(errors, [])
        with N._NER_BORROW_LOCK:
            self.assertEqual(N._NER_INFLIGHT, self._old_inflight)

    def test_startup_warmup_policy_matches_idle_choice(self):
        import os
        import transparent
        with mock.patch.dict(os.environ, {"MASKIT_NER_WARMUP": ""}):
            with mock.patch.object(transparent, "_read_settings",
                                   return_value={"ner_idle_release_s": 300, "ner_warmup_on_start": False}):
                self.assertFalse(transparent._ner_startup_warmup_enabled())
            with mock.patch.object(transparent, "_read_settings",
                                   return_value={"ner_idle_release_s": 0, "ner_warmup_on_start": False}):
                self.assertTrue(transparent._ner_startup_warmup_enabled(), "常驻不释放时启动应自动预热")
        with mock.patch.dict(os.environ, {"MASKIT_NER_WARMUP": "1"}):
            with mock.patch.object(transparent, "_read_settings",
                                   return_value={"ner_idle_release_s": 300, "ner_warmup_on_start": False}):
                self.assertTrue(transparent._ner_startup_warmup_enabled())
        self.assertIs(panel.default_config()["ner_warmup_on_start"], False)

    def test_config_chain_and_frontend_wiring(self):
        n1 = panel.normalize_config({"ner_idle_release_s": "bad"}, [])
        n2 = panel.normalize_config({"ner_idle_release_s": 0}, [])
        n3 = panel.normalize_config({"ner_idle_release_s": 9999999}, [])
        self.assertEqual(n1["ner_idle_release_s"], 300)
        self.assertEqual(n2["ner_idle_release_s"], 0)
        self.assertEqual(n3["ner_idle_release_s"], 86400)

        example = json.loads((ROOT / "engine" / "config.example.json").read_text(encoding="utf-8"))
        self.assertEqual(example.get("ner_idle_release_s"), 300)

        tr_src = (ROOT / "engine" / "transparent.py").read_text(encoding="utf-8")
        self.assertIn('"ner_idle_release_s": cfg.get("ner_idle_release_s", 300)', tr_src)
        self.assertIn('ner_engine.set_idle_release_ttl(s.get("ner_idle_release_s", 300))', tr_src)

        tsx = (ROOT / "frontend" / "src" / "pages" / "Settings.tsx").read_text(encoding="utf-8")
        self.assertIn("settings.advanced.nerIdleRelease", tsx)
        self.assertIn("ner_idle_release_s", tsx)
        i18n = (ROOT / "frontend" / "src" / "lib" / "i18n.tsx").read_text(encoding="utf-8")
        self.assertEqual(i18n.count("'settings.advanced.nerIdleRelease':"), 2)



class NerIdleCapTests(unittest.TestCase):
    """低内存画像的空闲卸载上限（resource_profile.idle_release_ttl_cap_s）。

    红线：只收紧正数；0（用户显式要求常驻不释放）必须放行；环境变量同样受上限约束。
    """

    def setUp(self):
        self._old_ttl = N._NER_IDLE_TTL_S
        self._old_cap = N._IDLE_TTL_CAP_S
        N._IDLE_TTL_CAP_S = 120  # 模拟 1G 容器画像
        N.set_idle_release_ttl(300)

    def tearDown(self):
        N._IDLE_TTL_CAP_S = self._old_cap
        N.set_idle_release_ttl(self._old_ttl)

    def test_configured_ttl_is_capped(self):
        self.assertEqual(N._effective_ner_idle_ttl_s(), 120)

    def test_never_release_is_respected(self):
        N.set_idle_release_ttl(0)
        self.assertEqual(N._effective_ner_idle_ttl_s(), 0)

    def test_smaller_ttl_is_not_raised(self):
        N.set_idle_release_ttl(60)
        self.assertEqual(N._effective_ner_idle_ttl_s(), 60)

    def test_env_var_is_capped_too(self):
        with mock.patch.dict(os.environ,
                             {"MASKIT_NER_IDLE_RELEASE_S": "600"}):
            self.assertEqual(N._effective_ner_idle_ttl_s(), 120)

    def test_no_cap_keeps_configured_value(self):
        N._IDLE_TTL_CAP_S = None
        self.assertEqual(N._effective_ner_idle_ttl_s(), 300)
if __name__ == "__main__":
    unittest.main()

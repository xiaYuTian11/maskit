"""NER 后台补全（2027-01-01）：队列边界、低配机隔离、缓存回填与前台让路。

锁住四条不变量：
1. 低配机（`_SEM_PERMITS < 2`）恒关 —— 后台占住唯一槽位会让前台等 2s 后
   按 `sem_timeout` 降级，反而制造漏码；
2. 队列有界、去重、满时丢新的（老的那批才是每轮都被截断的历史叶子）；
3. drain 真的把结果写进了 L1 缓存，且跑完后队列/字符账归零；
4. 后台线程自己不再入队（否则自激），且前台一开工就在窗口边界让路。
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

import ner_engine as N  # noqa: E402


_ORIG_PERMITS = N._SEM_PERMITS
_ORIG_MODE = N._BACKFILL_MODE


def _reset(permits=None, mode=None):
    """恢复模块状态：默认回到**进程初始值**，不写死 2（1 核 CI 上就是 1）。"""
    N._backfill_reset()
    N._BG_PREEMPT.clear()
    N._BACKFILL_MODE = _ORIG_MODE if mode is None else mode
    N._SEM_PERMITS = _ORIG_PERMITS if permits is None else permits


class GateTests(unittest.TestCase):
    def tearDown(self):
        _reset()

    def test_disabled_when_only_one_permit(self):
        """1~4 核（只有一路并发许可）必须恒关：后台占槽位 = 前台 sem_timeout。"""
        _reset(permits=1)
        self.assertFalse(N._backfill_allowed())
        with mock.patch.object(N, "_ensure_backfill_worker") as started:
            self.assertFalse(N._enqueue_backfill("张三的手机号是13800000000", "k1"))
            started.assert_not_called()
        self.assertEqual(N._backfill_stats()["queued_now"], 0)

    def test_enabled_with_two_permits(self):
        _reset(permits=2)
        self.assertTrue(N._backfill_allowed())

    def test_env_override_can_force_off_and_on(self):
        _reset(permits=2, mode="0")
        self.assertFalse(N._backfill_allowed())
        _reset(permits=1, mode="1")
        self.assertTrue(N._backfill_allowed())


class QueueTests(unittest.TestCase):
    def tearDown(self):
        _reset()

    def test_queue_is_bounded_deduped_and_drops_new(self):
        _reset(permits=2)
        with mock.patch.object(N, "_ensure_backfill_worker"):
            with mock.patch.object(N, "_BACKFILL_MAX_ITEMS", 2):
                text = "客户张伟" * 8
                self.assertTrue(N._enqueue_backfill(text, "k1"))
                self.assertFalse(N._enqueue_backfill(text, "k1"), "同一个键必须去重")
                self.assertTrue(N._enqueue_backfill(text, "k2"))
                self.assertFalse(N._enqueue_backfill(text, "k3"), "队列满时丢新的")
        st = N._backfill_stats()
        self.assertEqual(st["queued_now"], 2)
        self.assertEqual(st["deduped"], 1)
        self.assertEqual(st["dropped"], 1)

    def test_char_budget_is_enforced(self):
        _reset(permits=2)
        with mock.patch.object(N, "_ensure_backfill_worker"):
            with mock.patch.object(N, "_BACKFILL_MAX_CHARS", 100):
                self.assertFalse(N._enqueue_backfill("字" * 200, "k1"))
        self.assertEqual(N._backfill_stats()["queued_now"], 0)

    def test_background_thread_never_enqueues_itself(self):
        _reset(permits=2)
        N._local.is_bg = True
        try:
            with mock.patch.object(N, "_ensure_backfill_worker"):
                self.assertFalse(N._enqueue_backfill("客户张伟的手机号是13800000000", "k1"))
        finally:
            N._local.is_bg = False
        self.assertEqual(N._backfill_stats()["queued_now"], 0)


class DrainTests(unittest.TestCase):
    def setUp(self):
        _reset(permits=2)
        self._saved = (N._INITIALIZED, N._SESSION, dict(N._CACHE_STATS))

    def tearDown(self):
        N._INITIALIZED, N._SESSION, _stats = self._saved
        N._CACHE_STATS.update(_stats)
        _reset()

    def test_drain_writes_complete_result_into_cache(self):
        """补全走的必须是同一条 `_extract_uncached` 路径（结果入 L1 缓存）。"""
        text = "客户张伟来自杭州云启科技，电话13800000000。" * 3
        fp = N._cache_fingerprint(text)
        with mock.patch.object(N, "_ensure_backfill_worker"), \
             mock.patch.object(N, "_bucket_take", return_value=True), \
             mock.patch.object(N, "_bucket_settle"), \
             mock.patch.object(N, "_init_ner", return_value=True), \
             mock.patch.object(N, "_decode_chunks",
                               return_value=([{"type": "NAME", "start": 2, "end": 4,
                                               "text": text[2:4]}], True)):
            self.assertTrue(N._enqueue_backfill(text, fp))
            self.assertEqual(N._backfill_drain_once(timeout=0), "done")
        with N._CACHE_LOCK:
            self.assertIn(fp, N._CACHE, "补全结果必须进 L1 缓存（下一轮直接命中）")
        st = N._backfill_stats()
        self.assertEqual(st["done"], 1)
        self.assertEqual(st["filled"], 1)
        self.assertEqual(st["queued_now"], 0)
        self.assertEqual(st["queued_chars"], 0, "字符账必须归零（否则队列会自我锁死）")

    def test_drain_skips_while_foreground_is_running(self):
        """前台在跑（`_BG_PREEMPT`）时不得 pop，也不得推理。"""
        with mock.patch.object(N, "_ensure_backfill_worker"), \
             mock.patch.object(N, "_run_backfill_item") as runner:
            self.assertTrue(N._enqueue_backfill("客户张伟的手机号是13800000000", "k1"))
            N._BG_PREEMPT.set()
            self.assertEqual(N._backfill_drain_once(timeout=0), "preempted")
            runner.assert_not_called()
            self.assertEqual(N._backfill_stats()["queued_now"], 1, "让路时不能丢项")
            N._BG_PREEMPT.clear()
            self.assertEqual(N._backfill_drain_once(timeout=0), "done")

    def test_drain_drops_items_when_disabled(self):
        N._BACKFILL_MODE = "1"
        with mock.patch.object(N, "_ensure_backfill_worker"):
            self.assertTrue(N._enqueue_backfill("客户张伟的手机号是13800000000", "k1"))
            N._BACKFILL_MODE = "0"
            self.assertEqual(N._backfill_drain_once(timeout=0), "disabled")
        self.assertEqual(N._backfill_stats()["queued_now"], 0)


class PreemptTests(unittest.TestCase):
    def tearDown(self):
        N._BG_PREEMPT.clear()
        N._local.is_bg = False

    def test_stopped_preempts_only_background_threads(self):
        import time
        far = time.monotonic() + 60
        N._BG_PREEMPT.set()
        N._local.is_bg = True
        self.assertTrue(N._stopped(far), "后台必须让路")
        N._local.is_bg = False
        self.assertFalse(N._stopped(far), "前台自己的 deadline 语义不得改变")

    def test_note_skip_from_background_does_not_pollute_front_stats(self):
        before = dict(N._SKIP_STATS)
        N._local.is_bg = True
        try:
            N._note_skip("budget_exhausted")
        finally:
            N._local.is_bg = False
        self.assertEqual(dict(N._SKIP_STATS), before)


if __name__ == "__main__":
    unittest.main()

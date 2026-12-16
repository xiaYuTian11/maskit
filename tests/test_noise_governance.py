"""告警/日志降噪与体积治理（2026-12-14 用户反馈「警告日志太多」）。

真机背景（近 7 天）：
  · SCAN_WARN 2043 条 / 5158 项，其中 SECRET 4985 项（96.6%），4987 项长度恰为 6，
    **4646 个互不相同的值指纹**，`suppressed` 合计 0 —— 12-09 引入的降频完全失效，
    因为旧指纹用 digest，每个短值都不一样；噪声实际来自代码类模型写 `token=abc123` 示例。
  · BLOCK 864 条里 844 条是 `reason=egress_verify` + `decision=flagged`（请求照常上行），
    却与真阻断同一个类型，列表整片红色「阻断」。
  · engine.log 单日 2158 行：812 行订阅通道抖动、714 行启动竞态期的 invalid_token。

本模块只钉「治理口径」，不重复钉已有用例里的判定能力。
"""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "engine"))
sys.path.insert(0, ROOT)

import transparent as tr  # noqa: E402


class ScanWarnShapeDedupTests(unittest.TestCase):
    """短凭据必须按形状归并，否则降频表永远命中不了。"""

    def setUp(self):
        tr._scan_warn_reset()

    def tearDown(self):
        tr._scan_warn_reset()

    @staticmethod
    def _cred(digest, length=6):
        return {"label": "SECRET", "cred": True, "digest": digest,
                "preview": "ab**", "length": length}

    def test_distinct_short_credentials_collapse_into_one_row(self):
        first, sup0 = tr._scan_warn_dedup("h", [self._cred("a" * 16)])
        self.assertTrue(first)
        self.assertEqual(sup0, 0)
        # 同一 host、同样 6 位、不同 digest：旧口径会当成新问题，逐条放行
        for i in range(5):
            new, _ = tr._scan_warn_dedup("h", [self._cred(("%x" % (i + 1)) * 16)])
            self.assertFalse(new, "第 %d 个 6 位凭据不应再单独占一行" % (i + 1))

    def test_long_credentials_stay_distinct(self):
        """真 key（长值）换了必须看得见 —— 归并只针对短示例串。"""
        self.assertTrue(tr._scan_warn_dedup("h2", [self._cred("b" * 16, length=40)])[0])
        self.assertTrue(tr._scan_warn_dedup("h2", [self._cred("c" * 16, length=40)])[0],
                        "长度超阈值的不同凭据不能合并")

    def test_suppressed_counter_still_reported(self):
        tr._scan_warn_dedup("h3", [self._cred("d" * 16)])
        for _ in range(2):
            tr._scan_warn_dedup("h3", [self._cred("e" * 16)])
        # 窗口过后再来一条：必须把累计被抑制数带出来（「发生了几次」仍可查）
        tr._SCAN_WARN_SEEN[("h3", (("SECRET", "short", 6),))] = (
            time.time() - (tr._SCAN_WARN_DEDUP_WINDOW_S + 1), 2)
        new, suppressed = tr._scan_warn_dedup("h3", [self._cred("f" * 16)])
        self.assertTrue(new)
        self.assertEqual(suppressed, 2)


class RestoreDialogClipTests(unittest.TestCase):
    """RESTORE 的 dialog_req 是 MASK 对话的重复副本，写侧只留开头一段。"""

    def test_long_text_is_clipped_with_marker(self):
        out = tr._clip_restore_dialog_req("字" * 5000)
        self.assertTrue(out.startswith("字" * 600))
        self.assertIn("完整内容见配对的请求事件", out)
        self.assertLess(len(out), 700)

    def test_short_text_passes_through_untouched(self):
        self.assertEqual(tr._clip_restore_dialog_req("【用户】\n你好"), "【用户】\n你好")

    def test_empty_and_none(self):
        self.assertEqual(tr._clip_restore_dialog_req(""), "")
        self.assertEqual(tr._clip_restore_dialog_req(None), "")


class EgressNoteDecisionCountTests(unittest.TestCase):
    """flagged 改记 EGRESS_NOTE 后，统计口径仍要把它算回 flagged。"""

    def setUp(self):
        import event_store
        self.es = event_store
        self.tmp = tempfile.mkdtemp()
        self._orig_db = event_store.DB_PATH
        event_store.DB_PATH = type(self._orig_db)(os.path.join(self.tmp, "t.sqlite3"))
        event_store._DB_INITIALIZED = False
        event_store.init_db()

    def tearDown(self):
        self.es._DB_INITIALIZED = False
        self.es.DB_PATH = self._orig_db
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _counts(self):
        conn = self.es._connect()
        try:
            return self.es._decision_counts(conn, time.time() - 60)
        finally:
            conn.close()

    def test_egress_note_counts_as_flagged_and_block_as_blocked(self):
        now = time.time()
        self.es.append_event({"ts": now, "type": "BLOCK", "reason": "non_json_body",
                              "decision": "blocked", "host": "h", "path": "/p"})
        self.es.append_event({"ts": now, "type": "EGRESS_NOTE", "reason": "egress_verify",
                              "decision": "flagged", "host": "h", "path": "/p",
                              "leaked": [{"label": "NAME", "length": 3, "count": 1}]})
        self.assertEqual(self._counts(), (1, 1))

    def test_legacy_flagged_block_rows_still_counted(self):
        """升级前的历史行仍是 BLOCK + decision=flagged，不能因为换了类型就归零。"""
        now = time.time()
        self.es.append_event({"ts": now, "type": "BLOCK", "reason": "egress_verify",
                              "decision": "flagged", "host": "h", "path": "/p"})
        self.assertEqual(self._counts(), (0, 1))


class NerWindowShapeTests(unittest.TestCase):
    """NER 分块参数的不变量（2026-12-14 由 400/350 调到 480/420）。

    真机 `ner_windows` p50 26 / p90 152 / p99 702，每次 ONNX run ≈20ms 固定开销，
    窗口数直接等于耗时。放大窗口是纯性能改动，但**两条边界不能被顺手改坏**：
    重叠必须够宽（跨窗实体不被切断），窗口不得超过模型位置上限。
    """

    def test_overlap_is_wide_enough(self):
        import ner_engine as ner
        self.assertGreaterEqual(ner.CHUNK_SIZE - ner.STRIDE, 50,
                                "重叠低于 50 字会让跨窗实体被切断（旧值就是 50）")

    def test_chunk_stays_within_model_positions(self):
        import ner_engine as ner
        self.assertLessEqual(ner.CHUNK_SIZE + 2, ner._MAX_WINDOW_TOKENS,
                             "中文≈1 token/字，窗口 + 2 个特殊 token 必须仍在位置上限内")

    def test_fewer_windows_for_the_same_text(self):
        """同样 4800 字：旧 400/350 需 14 窗，新 480/420 只需 12 窗。"""

        def windows(n, size, stride):
            pos, cnt = 0, 0
            while pos < n:
                cnt += 1
                if pos + size >= n:
                    break
                pos += stride
            return cnt

        self.assertLess(windows(4800, 480, 420), windows(4800, 400, 350))


class GuardRejectThrottleTests(unittest.TestCase):
    """invalid_token 是启动竞态（不是攻击信号）：按窗口降频，条数仍可查。"""

    def setUp(self):
        import panel
        self.panel = panel
        self.lines = []
        self._orig_emit = panel._emit_log
        panel._emit_log = lambda msg: self.lines.append(str(msg))
        panel._REJECT_LOG_SEEN.clear()

    def tearDown(self):
        self.panel._emit_log = self._orig_emit
        self.panel._REJECT_LOG_SEEN.clear()

    def _reject(self, reason="invalid_token", path="/api/status"):
        with self.panel.app.test_request_context(path, method="GET"):
            self.panel._guard_reject(reason, None)

    def test_same_path_is_logged_once_per_window(self):
        for _ in range(5):
            self._reject()
        self.assertEqual(len(self.lines), 1, "窗口内同一 (reason, method, path) 只该留一行")
        # 窗口过后再拒一次：必须带上被抑制条数，别让「一共拒了几次」消失
        key = ("invalid_token", "GET", "/api/status")
        ts, n = self.panel._REJECT_LOG_SEEN[key]
        self.panel._REJECT_LOG_SEEN[key] = (ts - self.panel._REJECT_LOG_WINDOW_S - 1, n)
        self._reject()
        self.assertEqual(len(self.lines), 2)
        self.assertIn("suppressed=4", self.lines[-1])

    def test_security_rejections_are_never_throttled(self):
        for _ in range(3):
            self._reject("host_rejected")
        self.assertEqual(len(self.lines), 3, "host_rejected 是可疑来源的直接证据，不得降频")


if __name__ == "__main__":
    unittest.main()
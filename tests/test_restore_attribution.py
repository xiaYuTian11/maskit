"""还原失败归因：把「没还原」拆成可行动的原因。

## 真机日志分析结论（2026-10-25，43763 条事件只读复盘）

本机事件库 `~/.local/share/maskit/shield-events.sqlite3` 的统计：

| 指标 | 数值 |
|---|---|
| RESTORE 事件总数 | 21,267 |
| `restore_status = restored` | 13,930（65.5%） |
| `restore_status = no_placeholder_in_response` | **7,192（33.8%）** |
| `restore_status = unresolved`（真·映射丢失） | **3（0.01%）** |
| 最终响应里仍残留严格形态占位符 | **1 条** |

也就是说：

1. **「占位符没被还原」几乎不存在**（1/21267）。用户看到的 `{{...}}` 残留不是主因。
2. **`unresolved` 只有 3 条**，且都不是台账丢失（86 条 `foreign` 全是模型自造 token）。
3. 大头是 `no_placeholder_in_response`（7192 条，34%），它的语义是
   「**这次请求遮了东西，但模型回答里一个占位符都没提**」。

这个数字本身没错，但它把**三种完全不同的事**混成了一个：
   · 模型压根没提到那些值（正常，占绝大多数）；
   · 模型提到了，但改写了占位符形态（宽松正则没兜住 —— 真问题）；
   · 响应根本没走到还原（流中断 / 客户端断开 / 上游 5xx）。

用户看到「33% 没还原」只会以为引擎坏了。必须细分。

## 本文件锁的契约

1. `no_placeholder_in_response` 必须**细分**为可归因的子状态。
2. 细分**不能改变**「有没有真的漏还原」的判定（`unresolved` 仍是唯一告警态）。
3. 归因字段必须进事件白名单（否则「发了但看不见」）。
"""
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))


def _engine():
    import transparent as tr
    return tr


tr = _engine()


class RestoreStatusTests(unittest.TestCase):
    """`_restore_status_of` 的细分判据。"""

    def _status(self, **kw):
        return tr._restore_status_of(**kw)

    def test_no_masks_is_no_sensitive_data(self):
        self.assertEqual(self._status(masked_count=0), "no_sensitive_data")

    def test_unresolved_wins(self):
        """`unresolved` 仍是**唯一**告警态，优先级最高。"""
        self.assertEqual(
            self._status(masked_count=5, unresolved=1, restored_count=3),
            "unresolved",
        )

    def test_restored(self):
        self.assertEqual(
            self._status(masked_count=5, restored_count=3), "restored"
        )

    def test_not_mentioned_substatus(self):
        """模型压根没提那些值 —— 正常情况，不该被当成失败。

        `model_mentioned_none` 必须存在，且与「模型提了但形态坏了」区分开。
        """
        self.assertEqual(
            self._status(masked_count=5, restored_count=0, placeholder_seen=False),
            "not_mentioned",
        )

    def test_rewritten_placeholder_substatus(self):
        """模型提了占位符、但形态被改写且没兜住 —— 这才是需要关注的。

        判据：响应里出现了「像占位符」的片段（宽松形态），但严格/宽松都没替换成功。
        """
        self.assertEqual(
            self._status(masked_count=5, restored_count=0, placeholder_seen=True),
            "placeholder_rewritten",
        )

    def test_incomplete_response_substatus(self):
        """响应没走完（流中断/客户端断开）—— 不是引擎的还原能力问题。"""
        self.assertEqual(
            self._status(masked_count=5, restored_count=0, complete=False),
            "response_incomplete",
        )

    def test_priority_order(self):
        """优先级：unresolved > response_incomplete > placeholder_rewritten > not_mentioned。"""
        self.assertEqual(
            self._status(masked_count=5, unresolved=1, complete=False,
                         placeholder_seen=True),
            "unresolved",
        )
        self.assertEqual(
            self._status(masked_count=5, complete=False, placeholder_seen=True),
            "response_incomplete",
        )
        self.assertEqual(
            self._status(masked_count=5, placeholder_seen=True),
            "placeholder_rewritten",
        )

    def test_upstream_failure_is_its_own_state(self):
        """上游 4xx/5xx 必须单开一态，不能落进 `not_mentioned`。

        为什么（2026-12-09 真机）：agy 当日 39 条 500/503 全部被计成
        `not_mentioned`，而那个指标的含义是「模型没提占位符」。上游挂了时模型
        根本没给出回复，把它们算成「模型没提」等于持续污染归因结论。

        它**不是** `unresolved`：本机没有任何占位符没还原，不该计入还原失败/告警。
        """
        for code in (400, 403, 422, 500, 502, 503, 529):
            self.assertEqual(
                self._status(masked_count=5, upstream_status=code),
                "upstream_failed",
                f"HTTP {code} 必须归为 upstream_failed",
            )

    def test_upstream_failure_beats_every_other_state(self):
        """上游失败优先级最高：连「有占位符没还原」也盖过。

        理由：上游都没给回复，那些「未还原」本身就是不可信的（流被截断）。
        但下游聚合时仍靠 `unresolved` 计数做告警，所以这一态只影响归因，
        不影响告警口径（见 `test_upstream_failure_not_alerted`）。
        """
        self.assertEqual(
            self._status(masked_count=5, unresolved=1, restored_count=2,
                         placeholder_seen=True, upstream_status=500),
            "upstream_failed",
        )

    def test_upstream_success_keeps_old_behaviour(self):
        """2xx 与缺省值必须与改动前完全一致（不改变存量行为）。"""
        self.assertEqual(
            self._status(masked_count=5, restored_count=2, upstream_status=200),
            "restored",
        )
        self.assertEqual(
            self._status(masked_count=5, upstream_status=200), "not_mentioned"
        )
        self.assertEqual(self._status(masked_count=5), "not_mentioned")
        self.assertEqual(
            self._status(masked_count=5, restored_count=1), "restored"
        )

    def test_non_integer_upstream_status_is_ignored(self):
        """非整数（None / 字符串）按「无上游失败信息」处理，不能误伤。"""
        for bad in (None, "500", 500.0, ""):
            self.assertEqual(
                self._status(masked_count=5, restored_count=1, upstream_status=bad),
                "restored",
                f"upstream_status={bad!r} 不应改变判定",
            )

    def test_upstream_failure_not_alerted(self):
        """`upstream_failed` 不进 `restore_failed` / `alerts`（聚合层口径）。

        聚合只读 `status_map['unresolved']`，本态与它无关；这里把契约钉住：
        新增一个状态不得让告警数凭空变化。
        """
        self.assertNotEqual(self._status(masked_count=5, upstream_status=500),
                            "unresolved")
        self.assertNotEqual(self._status(masked_count=5, upstream_status=500),
                            "no_sensitive_data")

    def test_long_response_scans_beyond_4000_chars_for_placeholder_shape(self):
        """超过 4000 字预览窗的长响应末尾被模型改写占位符时，不得误归因成 not_mentioned。"""
        from types import SimpleNamespace
        from unittest import mock

        sid = "long-resp-attr"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))
        sfx = "a1b2c3"
        with tr._STATE_LOCK:
            tr.sessions[sid]["fwd"]["13800001111"] = f"{{{{PHONE_{sfx}}}}}"
            tr.sessions[sid]["rev"][f"{{{{PHONE_{sfx}}}}}"] = "13800001111"
            tr._note_issued_suffix(sfx)
        self.addCleanup(lambda: tr._ISSUED_SUFFIXES.pop(sfx, None))

        long_body = ("正常长文本。" * 900) + f"\n联系号已被改写为 PHONE_{sfx}"
        flow = SimpleNamespace(
            response=SimpleNamespace(status_code=200, content=b""),
            metadata={},
        )
        captured = []
        with mock.patch.object(tr, "_emit", side_effect=lambda typ, **kw: captured.append((typ, kw))):
            tr._emit_restore_summary(flow, sid, "h", "POST", "/p", {},
                                     ok=True, stream_actual="stream", streamed_text=long_body)
        restore = [kw for typ, kw in captured if typ == "RESTORE"]
        self.assertEqual(len(restore), 1)
        self.assertTrue(restore[0]["placeholder_seen"])
        self.assertEqual(restore[0]["restore_status"], "placeholder_rewritten")


class OddAlphabetPlaceholderTests(unittest.TestCase):
    """模型自造 / 抄错后缀的占位符（2026-12-21 真机）。

    真机样本：Gemini 回复里出现 `{{ORGNAME_ykhxjk}}`（后缀带 `y`，不在签发
    字母表 `bcdfghjkmnpqrstvwxz` 里）和 `{{ORGNAME_mhtpjj}}`（字母表合法但
    从未签发）。旧行为：`y` 过不了 `_SUFFIX_PAT`，严格/宽松/归因正则全不认 →
    `placeholder_seen=False`，状态被错记成 `not_mentioned`（「模型没提占位符」），
    `foreign=0`——真实发生的事（模型自造占位符）在归因里完全消失。

    新契约：
      1. 归因认得它（placeholder_seen=True → placeholder_rewritten）；
      2. 计数记进 `foreign`（不是本机签发、绝不还原），且合法后缀不重复计；
      3. 绝不还原（没有映射可查，原文照旧透传）。
    """

    def test_shape_detects_odd_alphabet_braced_placeholder(self):
        self.assertTrue(tr._response_has_placeholder_shape("在 {{ORGNAME_ykhxjk}} 银企互联客户端"))
        self.assertTrue(tr._response_has_placeholder_shape("{{ORGNAME_ykhxjk}}"))
        # 合法后缀的本来就认
        self.assertTrue(tr._response_has_placeholder_shape("{{ORGNAME_mhtpjj}}"))

    def test_odd_alphabet_yields_placeholder_rewritten_status(self):
        seen = tr._response_has_placeholder_shape("本次在 {{ORGNAME_ykhxjk}} 银企互联客户端")
        self.assertTrue(seen)
        self.assertEqual(
            tr._restore_status_of(masked_count=5, restored_count=0, placeholder_seen=seen),
            "placeholder_rewritten",
            "字母表外后缀的模型自造占位符被错归因为 not_mentioned",
        )

    def test_templates_are_not_placeholder_shape(self):
        """Jinja 模板 / 单花括号 / 全大写后缀不算占位符（避免重蹈 10-27 假阳性覆辙）。"""
        for text in ("{{ app_config }}", "{{ user_secret }}", "{{APP_CONFIG}}",
                     "{ORGNAME_ykhxjk}", "{{ORGNAME_ykhxjk"):
            self.assertFalse(
                tr._response_has_placeholder_shape(text),
                "模板/普通文本被误判成占位符：%r" % text,
            )

    def test_restore_counts_odd_alphabet_as_foreign_and_never_restores(self):
        sid = "odd-shape-foreign"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))
        text = "在 {{ORGNAME_ykhxjk}} 银企互联客户端，另见 {{ORGNAME_mhtpjj}}。"
        out = tr.restore(text, sid, final=True)
        self.assertEqual(out, text, "无映射的占位符必须原样透传，不能猜原文")
        s = tr._session_get(sid)
        self.assertEqual(int(s.get("unresolved") or 0), 0,
                         "字母表外后缀不能被算成「本机签发过、映射丢了」")
        self.assertEqual(int(s.get("foreign") or 0), 2)
        self.assertIn("{{ORGNAME_ykhxjk}}", s.get("foreign_samples") or [])
        self.assertIn("{{ORGNAME_mhtpjj}}", s.get("foreign_samples") or [])

    def test_valid_suffix_foreign_not_double_counted(self):
        """合法后缀（纯辅音/hex6）第一遍已计数，第五遍不得再计一次。"""
        sid = "odd-shape-dedup"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))
        tr.restore("见 {{ORGNAME_mhtpjj}}", sid, final=True)
        s = tr._session_get(sid)
        self.assertEqual(int(s.get("foreign") or 0), 1, "合法自造占位符被重复计数")

    def test_no_session_orphans_count_odd_alphabet_as_foreign(self):
        """会话不存在（只计数不还原）的兜底路径同样认字母表外后缀。"""
        sid = "odd-shape-nosess"
        tr._count_orphans_without_session(sid, "在 {{ORGNAME_ykhxjk}} 这里")
        n, _us, f, fsamples = tr._take_orphans_without_session(sid)
        self.assertEqual((n, f), (0, 1))
        self.assertIn("{{ORGNAME_ykhxjk}}", fsamples)


class EventFieldTests(unittest.TestCase):
    """归因字段必须真的进事件、且进白名单。"""

    def test_placeholder_seen_helper_exists(self):
        self.assertTrue(
            hasattr(tr, "_response_has_placeholder_shape"),
            "缺少 `_response_has_placeholder_shape`（判定「模型提没提占位符」）",
        )

    def test_detects_strict_placeholder(self):
        self.assertTrue(tr._response_has_placeholder_shape("见 {{PHONE_abcdef}}"))
        self.assertTrue(tr._response_has_placeholder_shape("见 {{PHONE_abcd12}}"))

    def test_detects_loose_placeholder_only_for_issued_suffix(self):
        """模型剥掉花括号时，只有**本机签发过**的后缀才算「提了」。

        判据不能只看形态（2026-10-29 收紧）：后缀分支包含 `[0-9a-fA-F]{6}`，
        裸形态 + 未知后缀会把 `call_417868` 这类工具调用 ID 也吃进来，
        真机回放 2026-10-27 单日 1069 条 `placeholder_rewritten` 全是这种假阳性。
        """
        sfx = "zwndfk"
        with tr._STATE_LOCK:
            tr._ISSUED_SUFFIXES.pop(sfx, None)
        self.assertFalse(
            tr._response_has_placeholder_shape("见 PHONE_%s" % sfx),
            "未签发过的后缀不能算占位符（否则普通标识符全被误报）",
        )
        with tr._STATE_LOCK:
            tr._note_issued_suffix(sfx)
        try:
            self.assertTrue(tr._response_has_placeholder_shape("见 PHONE_%s" % sfx))
            self.assertTrue(tr._response_has_placeholder_shape("见 PHONE-%s" % sfx))
        finally:
            with tr._STATE_LOCK:
                tr._ISSUED_SUFFIXES.pop(sfx, None)

    def test_ignores_identifiers_that_look_like_placeholders(self):
        """工具调用 ID / 版本串 / 日期串 / 凭证片段不是占位符（真机假阳性回归）。

        这些串都是 2026-10-27 / 10-28 的 `placeholder_rewritten` 样本里实际
        出现过的：宽松正则的后缀分支把 6 位数字也算 hex6，于是它们全命中。
        """
        for text in (
            "call_417868",
            "gen-179315",
            "V19511040_202211",
            "garKuE-DnrfcP",
            "aoTtG8K12roP_PvFkQQ",
            "cMTharr6A-TKrfcP",
            "QE5GY0-kPvrDf",
            "{{call_417868}}",
        ):
            self.assertFalse(
                tr._response_has_placeholder_shape(text),
                "普通标识符被误判成占位符：%r" % text,
            )

    def test_ignores_normal_text(self):
        for text in ("这里没有占位符", "UTF_8 编码", "HTTP_status 500", ""):
            self.assertFalse(
                tr._response_has_placeholder_shape(text),
                f"普通文本被误判成占位符：{text!r}",
            )

    def test_fields_are_in_summary_whitelist(self):
        """新增归因字段必须在 summary 白名单里（否则「发了但看不见」）。"""
        src = (ROOT / "engine" / "event_store.py").read_text(encoding="utf-8")
        block = src.split("_SUMMARY_KEEP_FIELDS = frozenset({", 1)[1].split("})", 1)[0]
        for field in ("restore_status", "placeholder_seen"):
            self.assertIn('"%s"' % field, block, f"summary 白名单缺 {field}")


class EgressPreviewTests(unittest.TestCase):
    """脱敏取证：内存留最近 N 条「厂商实际收到的 body」。"""

    def test_ring_buffer_exists(self):
        self.assertTrue(hasattr(tr, "_EGRESS_PREVIEW_MAX"), "缺少取证缓冲上限")
        self.assertTrue(hasattr(tr, "_egress_preview_add"), "缺少取证缓冲写入")
        self.assertTrue(hasattr(tr, "_egress_preview_list"), "缺少取证缓冲读取")

    def test_buffer_is_bounded(self):
        self.assertGreater(tr._EGRESS_PREVIEW_MAX, 0)
        self.assertLessEqual(tr._EGRESS_PREVIEW_MAX, 200)

    def test_buffer_holds_no_plaintext_of_credentials(self):
        """凭据类原文**不**进缓冲（它会被 UI 展示，等于把凭据放进诊断面）。"""
        tr._egress_preview_reset()
        tr._egress_preview_add(
            sid="s1", host="api.example.com", path="/v1/messages",
            masked="x {{SECRET_abcdef}} y", labels={"x": "SECRET"},
        )
        items = tr._egress_preview_list()
        self.assertEqual(len(items), 1)
        self.assertIn("{{SECRET_", items[0]["masked"], "占位符形态应当保留（供对照）")

    def test_ring_buffer_drops_oldest(self):
        tr._egress_preview_reset()
        for i in range(tr._EGRESS_PREVIEW_MAX + 5):
            tr._egress_preview_add(
                sid=f"s{i}", host="h", path="/p", masked=f"body {i}", labels={},
            )
        items = tr._egress_preview_list()
        self.assertEqual(len(items), tr._EGRESS_PREVIEW_MAX, "缓冲没有按上限淘汰")
        # 最新的一定在
        self.assertIn(f"body {tr._EGRESS_PREVIEW_MAX + 4}", items[-1]["masked"])


class EgressFlaggedDedupTests(unittest.TestCase):
    """`egress_verify` flagged 事件的降频（防告警刷屏）。

    设计依据（2026-12-09 真机）：930 条 flagged 事件里只有 10 个不同的值指纹，
    同一批账号/手机号在长会话里每轮重发，于是每隔十几秒就报一次完全相同的内容。
    告警页被刷满后用户不再看任何告警（与 `not_mentioned` 当年占 34% 同一类失效）。
    """

    LEAK = [{"label": "ACCOUNT", "length": 8, "count": 2, "preview": "m******p"}]

    def setUp(self):
        tr._egress_flagged_reset()
        self._saved = tr._MASK_EGRESS_DEDUP_WINDOW_S

    def tearDown(self):
        tr._MASK_EGRESS_DEDUP_WINDOW_S = self._saved
        tr._egress_flagged_reset()

    def test_same_fingerprint_is_suppressed_within_window(self):
        self.assertEqual(tr._egress_flagged_dedup("h", self.LEAK), (True, 0))
        for _ in range(3):
            self.assertEqual(
                tr._egress_flagged_dedup("h", self.LEAK), (False, 0),
                "窗口内同一指纹必须被抑制（否则告警被同一问题刷满）",
            )

    def test_different_hosts_are_independent(self):
        self.assertEqual(tr._egress_flagged_dedup("h1", self.LEAK), (True, 0))
        self.assertEqual(
            tr._egress_flagged_dedup("h2", self.LEAK), (True, 0),
            "不同上游是不同问题，不得互相抑制",
        )

    def test_different_fingerprints_are_independent(self):
        other = [{"label": "PHONE", "length": 11, "count": 1, "preview": "1****1"}]
        self.assertEqual(tr._egress_flagged_dedup("h", self.LEAK), (True, 0))
        self.assertEqual(tr._egress_flagged_dedup("h", other), (True, 0))

    def test_order_does_not_matter(self):
        """指纹按集合比较：`_leaked_values` 的顺序随 needle 遍历变化。"""
        a = [{"label": "A", "length": 1, "preview": "a"},
             {"label": "B", "length": 2, "preview": "b"}]
        self.assertEqual(tr._egress_flagged_dedup("h", a), (True, 0))
        self.assertEqual(
            tr._egress_flagged_dedup("h", list(reversed(a))), (False, 0),
            "同一批值换个顺序不得算作新问题",
        )

    def test_suppressed_count_is_carried_on_next_emit(self):
        """被抑制的条数不能丢：过期后第一条要带上累计值。"""
        tr._egress_flagged_dedup("h", self.LEAK)
        for _ in range(4):
            tr._egress_flagged_dedup("h", self.LEAK)
        # 模拟窗口过期：直接把记录时间推到很早
        key = ("h", tuple(sorted((x["label"], x["length"], x["preview"])
                                 for x in self.LEAK)))
        ts, sup = tr._EGRESS_FLAGGED_SEEN[key]
        tr._EGRESS_FLAGGED_SEEN[key] = (0.0, sup)
        ok, suppressed = tr._egress_flagged_dedup("h", self.LEAK)
        self.assertTrue(ok, "窗口过期后必须重新放行")
        self.assertEqual(suppressed, 4, "被抑制的 4 条必须累加到下一条事件上")

    def test_empty_leaked_always_passes(self):
        self.assertEqual(tr._egress_flagged_dedup("h", []), (True, 0))
        self.assertEqual(tr._egress_flagged_dedup("h", None), (True, 0))

    def test_window_zero_disables_dedup(self):
        """窗口设 0 = 关闭降频（保留排障时逐条看的能力）。"""
        tr._MASK_EGRESS_DEDUP_WINDOW_S = 0.0
        self.assertEqual(tr._egress_flagged_dedup("h", self.LEAK), (True, 0))
        self.assertEqual(tr._egress_flagged_dedup("h", self.LEAK), (True, 0))

    def test_table_is_bounded(self):
        """降频表不得无界增长（长跑进程里 host × 指纹 理论上可无限多）。"""
        tr._MASK_EGRESS_DEDUP_WINDOW_S = 0.001
        for i in range(tr._EGRESS_FLAGGED_SEEN_MAX + 50):
            tr._egress_flagged_dedup(
                f"h{i}", [{"label": "L", "length": 1, "preview": f"p{i}"}],
            )
        self.assertLessEqual(len(tr._EGRESS_FLAGGED_SEEN),
                             tr._EGRESS_FLAGGED_SEEN_MAX,
                             "降频表没有上限淘汰，长跑进程会内存泄漏")


class ScanWarnDedupTests(unittest.TestCase):
    """`SCAN_WARN` 降频：只抑制重复行，**不改判定**。

    设计依据（2026-12-09 真机）：切 astrlink 后端后当天 SCAN_WARN 里 SECRET
    从 3 条涨到 216 条，511 次命中全是同一个 6 位形态（模型在讨论脱敏代码，
    回复里反复写 `token=xxx` 示例）。判定本身没错，错的是每轮都占一行。
    """

    ITEMS = [{"label": "SECRET", "cred": True, "digest": "abc123",
              "preview": "<SECRET 6 位>", "length": 6}]

    def setUp(self):
        tr._scan_warn_reset()
        self._saved = tr._SCAN_WARN_DEDUP_WINDOW_S

    def tearDown(self):
        tr._SCAN_WARN_DEDUP_WINDOW_S = self._saved
        tr._scan_warn_reset()

    def test_same_fingerprint_is_suppressed(self):
        self.assertEqual(tr._scan_warn_dedup("ciyuan", self.ITEMS), (True, 0))
        for _ in range(3):
            self.assertEqual(tr._scan_warn_dedup("ciyuan", self.ITEMS), (False, 0))

    def test_does_not_share_table_with_egress(self):
        """两套降频表必须独立：一边的抑制不得偷到另一边。"""
        tr._egress_flagged_reset()
        leak = [{"label": "SECRET", "length": 6, "preview": "<SECRET 6 位>"}]
        self.assertEqual(tr._egress_flagged_dedup("ciyuan", leak), (True, 0))
        self.assertEqual(
            tr._scan_warn_dedup("ciyuan", self.ITEMS), (True, 0),
            "复检放过过同指纹，不得因此把 SCAN_WARN 也吞掉",
        )
        tr._egress_flagged_reset()

    def test_fingerprint_never_uses_plaintext(self):
        """指纹只看 label/digest-or-preview/length，绝不用 `original`。

        理由：降频表是长生命周期进程内字典，用明文做键等于造一份新的明文持有面。
        两条只差 `original` 的项必须视为**同一指纹**。
        """
        a = [{"label": "EMAIL", "original": "a@x.com", "preview": "a@x.com", "length": 7}]
        b = [{"label": "EMAIL", "original": "b@y.com", "preview": "a@x.com", "length": 7}]
        self.assertEqual(tr._scan_warn_dedup("h", a), (True, 0))
        self.assertEqual(
            tr._scan_warn_dedup("h", b), (False, 0),
            "指纹不应因 original 不同而不同（否则等于用明文做键）",
        )

    def test_suppressed_count_carried_after_window(self):
        tr._scan_warn_dedup("h", self.ITEMS)
        for _ in range(5):
            tr._scan_warn_dedup("h", self.ITEMS)
        # 指纹形状由 `_scan_warn_item_fp` 决定（2026-12-14 起短凭据按形状归并），
        # 用例只关心「窗口过后要把累计被抑制数带出来」，所以直接取实际键，
        # 不再手写一份可能与实现漂移的元组。
        key = next(iter(tr._SCAN_WARN_SEEN))
        _, sup = tr._SCAN_WARN_SEEN[key]
        tr._SCAN_WARN_SEEN[key] = (0.0, sup)
        ok, suppressed = tr._scan_warn_dedup("h", self.ITEMS)
        self.assertTrue(ok)
        self.assertEqual(suppressed, 5)

    def test_table_is_bounded(self):
        tr._SCAN_WARN_DEDUP_WINDOW_S = 0.001
        for i in range(tr._SCAN_WARN_SEEN_MAX + 50):
            tr._scan_warn_dedup(
                f"h{i}", [{"label": "L", "preview": f"p{i}", "length": 1}],
            )
        self.assertLessEqual(len(tr._SCAN_WARN_SEEN), tr._SCAN_WARN_SEEN_MAX)


if __name__ == "__main__":
    unittest.main()

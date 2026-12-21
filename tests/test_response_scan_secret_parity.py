"""响应侧复检必须与脱敏路径同口径（2026-11-02）。

背景（真机实测 347 条误报）：编程助手回复里讲解 `.env` 配置时会写
`password=changeme` / `token=<your-token>` 这类**示例值**，响应侧复检把它们
当成「上游泄漏了凭据」报 MEDIUM 告警。根因是脱敏路径对 SECRET 有
`_secret_value_ok` 收窄，而**复检路径漏了这一条**——同一份判据两处各写一份，
必然漂移。

本文件锁两件事：
1. 复检对示例/低熵值**不告警**（消除误报）；
2. 复检对真凭据**仍然告警**（不能因为修误报而漏检）。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))

import transparent as TR  # noqa: E402


def _scan_like_response(body, secret_enabled=True):
    """复刻 `_scan_response` 的规则扫描段（含 SECRET 值校验）。

    刻意不直接调 `_scan_response`：那个函数要 flow.response 等一堆外部状态，
    而本用例要锁的是**判据口径**本身。判据一旦与生产实现漂移，这里会红 ——
    这也正是本文件存在的意义（用同一份 `_secret_value_ok`，不复制逻辑）。
    """
    saved = dict(TR.BUILTIN_RULES)
    TR.BUILTIN_RULES = dict(saved, SECRET=secret_enabled)
    try:
        found = {}
        for rx, label, gidx in TR.RULES:
            if not TR._rule_enabled(label):
                continue
            if not TR._rule_may_hit(body, label):
                continue
            for m in rx.finditer(body):
                orig = m.group(gidx)
                # ← 被测的那一条：复检路径必须调 `_secret_value_ok`
                # （key_name 走 `_secret_key_context`，与脱敏路径同口径——只传
                # `body[m.start():m.start(gidx)]` 会丢掉 `input_tokens` 的 `input_` 前缀）
                if label == "SECRET" and not TR._secret_value_ok(
                        orig, TR._secret_key_context(body, m.start(), m.start(gidx))):
                    continue
                found.setdefault(label, {})[orig] = None
        return found
    finally:
        TR.BUILTIN_RULES = saved


class ResponseScanSecretParityTests(unittest.TestCase):
    def setUp(self):
        TR._known_reset_for_tests()

    def test_example_values_do_not_warn(self):
        """示例/占位写法是模型讲解配置时的正常输出，不该报『凭据泄漏』。"""
        for s in (
            "password=changeme",
            "password=your-password-here",
            "SECRET=xxx",
            "token=<your-token>",
            "api_key=YOUR_API_KEY",
            "配置文件示例：SECRET=replace-me",
        ):
            self.assertEqual(_scan_like_response(s), {},
                             "示例值被误报成凭据泄漏: %r" % s)

    def test_real_credentials_still_warn(self):
        """真凭据（高熵长值）必须仍然告警 —— 修误报不能变成漏检。"""
        high_entropy = "Xk9mQ2pL7vN4wR8tY3"      # 20 字符、含数字与大小写
        api = "aB3cD7eF1gH5jK9mN2pQ6"
        found_pw = _scan_like_response("password=" + high_entropy)
        self.assertIn("SECRET", found_pw, "真密码未告警")
        found_key = _scan_like_response("api_key=" + api)
        self.assertIn("SECRET", found_key, "真 api_key 未告警")
        # 带前缀的真 token 字段（前缀不属于计数词）依然要告警
        found_acc = _scan_like_response('"access_token": "' + high_entropy + '"')
        self.assertIn("SECRET", found_acc, "access_token 真凭据未告警")
        found_bare = _scan_like_response("token=" + "123" + "456")
        self.assertIn("SECRET", found_bare, "裸 token= 纯数字仍应视为凭据")

    def test_token_usage_counters_do_not_warn(self):
        """Anthropic / OpenAI SSE 里的 usage 计数字段（≥6 位）不是凭据，不得报 SECRET。

        2026-12-21 真机复盘：响应扫描扫 SSE 原文，`"input_tokens": 123456` 的
        SECRET 正则从 `tokens` 起匹配，`_secret_value_ok` 只看到 `tokens": `，
        计数词豁免判不出来 —— 近 30 天 9775 个 SCAN_WARN 命中项里 9629 个是这类
        6 位数字。修复依赖 `_secret_key_context` 把关键词前的前缀补回 key_name。
        """
        sse = (
            'event: message_start\n'
            'data: {"type":"message_start","message":{"usage":'
            '{"input_tokens": 123456, "output_tokens": 654321, '
            '"cache_read_input_tokens": 234567, "cache_creation_input_tokens": 345678}}}\n'
        )
        self.assertEqual(_scan_like_response(sse), {},
                         "Anthropic usage 计数字段被误报成凭据")
        for s in (
            '{"max_tokens": 1000000}',
            '"max_output_tokens": 1000000',
            '"prompt_tokens": 123456',
            '"completion_tokens": 654321',
            '"total_tokens": 999999',
            '"prompt_cache_hit_tokens": 123456',
            '"prompt_cache_miss_tokens": 123456',
            'usage: {"reasoning_tokens": 100000}',
            '"cached_tokens": 123456',
            '"audio_tokens": 123456',
            '"ephemeral_5m_input_tokens": 123456',
            '"cache_read_input_tokens": 654321',
            # Gemini usageMetadata（camelCase，需拆词才不被当凭据）
            'data: {"usageMetadata": {"promptTokenCount": 123456, '
            '"candidatesTokenCount": 654321, "totalTokenCount": 999999}}',
            '"cachedContentTokenCount": 123456',
            '"thoughtsTokenCount": 123456',
            '"toolUsePromptTokenCount": 123456',
            '"inputTokens": 123456',
            '"maxTokens": 123456',
        ):
            with self.subTest(s=s):
                self.assertEqual(_scan_like_response(s), {},
                                 "计数字段被误报成凭据: %r" % s)
        # 非计数的 token 字段（值仍是纯数字，含 camelCase）不能被连带放行
        for s in ('"access_token": 123456', '"accessToken": 123456',
                  '"refreshToken": 654321', '"idToken": 234567'):
            with self.subTest(s=s):
                self.assertIn("SECRET", _scan_like_response(s),
                              "真 token 字段漏检: %r" % s)

    def test_production_scan_response_end_to_end(self):
        """直接调生产 `_scan_response`（不是复刻循环），锁住真路径的 warn / 不 warn。"""
        old_emit = TR._emit
        old_scan = TR.RESPONSE_SCAN
        old_rules = dict(TR.BUILTIN_RULES)
        events = []

        class _FakeFlow:
            metadata = {}

            class response:
                content = b""

        try:
            TR.RESPONSE_SCAN = True
            TR.BUILTIN_RULES = dict(old_rules, SECRET=True)
            TR._emit = lambda typ, **kw: events.append((typ, kw))

            # 1) Anthropic SSE usage 计数：不得报 SCAN_WARN
            TR._scan_warn_reset()
            _FakeFlow.response.content = (
                b'event: message_start\ndata: {"type":"message_start","message":'
                b'{"usage":{"input_tokens":123456,"output_tokens":654321,'
                b'"cache_read_input_tokens":234567}}}\n'
            )
            sid = "scan-usage-sse"
            TR._new_session(sid)
            TR._scan_response(_FakeFlow, sid, "api.anthropic.com", "POST", "/v1/messages", {})
            warns = [kw for typ, kw in events if typ == "SCAN_WARN"]
            self.assertEqual(warns, [], "SSE usage 计数触发 SCAN_WARN: %r" % warns)

            # 2) Gemini usageMetadata（camelCase）：不得报 SCAN_WARN
            events.clear()
            TR._scan_warn_reset()
            _FakeFlow.response.content = (
                b'data: {"usageMetadata":{"promptTokenCount":123456,'
                b'"candidatesTokenCount":654321,"totalTokenCount":777777}}\n'
            )
            TR._new_session("scan-gemini-usage")
            TR._scan_response(_FakeFlow, "scan-gemini-usage", "generativelanguage.googleapis.com",
                              "POST", "/v1beta/models/gemini:streamGenerateContent", {})
            warns = [kw for typ, kw in events if typ == "SCAN_WARN"]
            self.assertEqual(warns, [], "Gemini usageMetadata 计数触发 SCAN_WARN: %r" % warns)

            # 3) 真凭据：必须仍报 SCAN_WARN
            events.clear()
            TR._scan_warn_reset()
            _FakeFlow.response.content = (
                b'data: {"access_token": "Xk9mQ2pL7vN4wR8tY3"}\n'
            )
            TR._new_session("scan-real-cred")
            TR._scan_response(_FakeFlow, "scan-real-cred", "api.openai.com", "POST",
                              "/v1/chat/completions", {})
            warns = [kw for typ, kw in events if typ == "SCAN_WARN"]
            self.assertEqual(len(warns), 1, "真凭据未触发 SCAN_WARN: %r" % warns)
            labels = [it.get("label") for it in warns[0]["items"]]
            self.assertIn("SECRET", labels)
        finally:
            TR._emit = old_emit
            TR.RESPONSE_SCAN = old_scan
            TR.BUILTIN_RULES = old_rules
            TR._scan_warn_reset()

    def test_rule_disabled_yields_nothing(self):
        """规则关闭时复检也不该产出（与脱敏路径同口径）。"""
        self.assertEqual(
            _scan_like_response("password=" + "Xk9mQ2pL7vN4wR8tY3", secret_enabled=False), {})


if __name__ == "__main__":
    unittest.main()

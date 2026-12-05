"""分块边界上的还原行为。

已经合入的三个修复都是分块 bug（#24、#25、#44）：占位符被切成两个 SSE delta、
半截缓冲落在了错误的通道、残留缓冲被吐进了下一个字段。这些在整响应测试里全都
看不见，因为整响应测试从不切开 token。

本文件把行为钉在边界本身：像代理那样驱动 `restore()`——一次一个 delta、按通道、
只有最后才 `final=True`。
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import transparent as tr  # noqa: E402

ORIG = "my key is sk-abc123SECRETxyz and email a@b.com"


def _masked(sid):
    """新建会话并返回 (原文, 掩码后文本)。"""
    tr._new_session(sid)
    return ORIG, tr.mask(ORIG, sid)


def _drive(chunks, sid, channel="text", final=True, escape=False):
    """按代理的方式喂入分块，返回拼起来的输出。"""
    out = []
    for chunk in chunks:
        out.append(tr.restore(chunk, sid, channel=channel, escape=escape, final=False))
    if final:
        out.append(tr.restore("", sid, channel=channel, escape=escape, final=True))
    return "".join(out)


class ChunkBoundaryTests(unittest.TestCase):
    def test_placeholder_split_at_every_position_restores_exactly(self):
        """在**每一个**字节位置切开，结果都必须与原文逐字相同。

        只测一个切点会漏掉边界：占位符的 `{{`、标签、下划线、后缀各段被切开时，
        半截缓冲的判定条件并不相同。
        """
        orig, masked = _masked("split-every")
        self.assertNotEqual(masked, orig, "前置条件：这段文本必须真的被遮过")
        for cut in range(1, len(masked)):
            sid = "split-%d" % cut
            tr._new_session(sid)
            # 同一份掩码文本，换一个会话时占位符可能不同，因此按本次会话重新遮。
            _, m = orig, tr.mask(orig, sid)
            got = _drive([m[:cut], m[cut:]], sid)
            self.assertEqual(got, orig, "在第 %d 字节切开后还原错了" % cut)

    def test_partial_placeholder_emits_nothing_until_it_completes(self):
        """半截占位符不得外泄：先吞下，等闭合后整段还原。"""
        sid = "hold-1"
        tr._new_session(sid)
        masked = tr.mask(ORIG, sid)
        start = masked.index("{{")
        prefix = masked[:start]
        head, rest = masked[:start + 5], masked[start + 5:]

        first = tr.restore(head, sid, channel="text", final=False)
        self.assertEqual(first, prefix, "半截占位符必须被吞下，不能原样吐给客户端")

        tail = tr.restore(rest, sid, channel="text", final=False)
        tail += tr.restore("", sid, channel="text", final=True)
        self.assertEqual(first + tail, ORIG)

    def test_channels_do_not_share_a_partial(self):
        """正文 delta 的半截占位符，不能吞掉 tool 参数 delta 里的完整占位符。

        共用一个缓冲会把上一个字段的尾巴吐进下一个字段，正是 #25 那类错位。
        """
        tr._new_session("chan-1")
        text_masked = tr.mask("email a@b.com", "chan-1")
        cut = text_masked.index("{{") + 4
        held = tr.restore(text_masked[:cut], "chan-1", channel="text", final=False)

        args_masked = tr.mask("other c@d.com", "chan-1")
        args_out = tr.restore(args_masked, "chan-1", channel="args", final=True)

        self.assertEqual(held, "email ", "正文通道应只放行占位符之前的部分")
        self.assertEqual(args_out, "other c@d.com", "参数通道必须独立完成还原")
        self.assertNotIn("{{", args_out)

    def test_final_flushes_a_dangling_partial_verbatim(self):
        """流结束时仍不闭合的半截占位符，必须原样吐出，不能吞掉也不能猜。

        吞掉等于丢用户内容；猜等于编造从未出现过的数据。
        """
        tr._new_session("dangling-1")
        masked = tr.mask(ORIG, "dangling-1")
        start = masked.index("{{")
        truncated = masked[:start + 6]

        got = tr.restore(truncated, "dangling-1", channel="text", final=True)
        self.assertTrue(got.endswith("{{APIK"), got)
        self.assertTrue(got.startswith("my key is "), got)

    def test_escape_applies_across_a_split(self):
        """切在占位符中间时，转义仍要作用在还原后的原文上。

        tool_calls.arguments 里原文的引号必须按 JSON 转义，否则客户端解析工具参数
        直接报错。原文含引号时，这一点只能在 restore 里做。
        """
        sid = "escape-1"
        tr._new_session(sid)
        token = "{{APIKEY_ab12cd}}"
        tr.sessions[sid]["rev"][token] = 'p"a\\ss'

        got = tr.restore(token[:7], sid, channel="args", escape=True, final=False)
        got += tr.restore(token[7:], sid, channel="args", escape=True, final=True)
        self.assertEqual(got, 'p\\"a\\\\ss', "引号与反斜杠都必须按 JSON 转义")


if __name__ == "__main__":
    unittest.main()

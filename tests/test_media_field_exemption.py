"""媒体/内联二进制豁免：图片与文件字段不能被当文本脱敏改坏。

## 真机事故（2026-10-29）

Codex 里上传含图表的 Excel → Codex 把图表渲染成 PNG，base64 塞进
`input[].output[].image_url`。该字段此前不在任何豁免集合里：

- `image_url` 不在 `_MASK_SKIP_KEYS`（那一行判断根本走不到）；
- `_MASK_MEDIA_PARENTS` 只覆盖 `{"image_url": {"url": ...}}` 这种嵌套形态。

于是整段 base64 被当文本扫，用户词表里的 3 字 ASCII 短词（无边界子串匹配）
在几十万字符里必然命中，替换成占位符 → 上游 `Only base64 data is allowed` 400。
更糟的是客户端会把这份**已改坏的请求**存进历史，之后每轮重发都 400。

## 本文件锁的契约

1. 二进制 data URL（图片/Office/PDF…）与媒体字段的 http(s) 地址**原样上行**，
   且输出仍是合法 base64；
2. `text/*` 的 data URL **不豁免**（可能藏 PII），照常脱敏；
3. 普通文本里的短词/手机号照常命中，不因豁免而漏；
4. 豁免必须**计数**（`media_skipped`）并进 `reason_codes`，不静默；
5. **词边界方案已否决**（2026-10-29 实测）：给纯 ASCII 词加 `(?<![A-Za-z0-9_])`
   边界会让 20 条协议契约测试全红——它们锁死「同名键出现在编码块/标识符里也必须
   照常扫描」（`acme` 嵌在 base64 里必须被替换，见 `tests/test_protocol_contracts.py`）。
   编码块被改坏的根因是「媒体字段没有豁免」，修在 `_media_value_exempt`；
   词表匹配的子串语义保持不动。

> 按项目纪律，本文件不写任何占位符字面量与真实号码：样例用分片拼接。
"""
import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import transparent as tr  # noqa: E402
import inspection  # noqa: E402

# 合法 base64，且含 `t00`（`t00A` 是一整个 4 字符组，保证 validate=True 能解码）
B64_WITH_WORD = "t00A" + "A" * 400
DATA_URL = "data:image/png;base64," + B64_WITH_WORD
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
XLSX_URL = "data:" + XLSX_MIME + ";base64," + B64_WITH_WORD
MEDIA_HTTP = "https://cdn.example.com/t00/chart.png"
# 明显伪造的手机号（分片拼接，避免文件里出现连续 11 位数字）
PHONE = "1" + "3" + "0" + "0" * 8


class _CustomWordMixin:
    """临时把「3 字 ASCII 词」塞进自定义词表，测完还原。"""

    word = "t00"

    def setUp(self):
        self._old = dict(tr.CUSTOM_WORDS)
        tr.CUSTOM_WORDS.clear()
        tr.CUSTOM_WORDS[self.word] = "编号"
        tr._refresh_custom_words_sorted()

    def tearDown(self):
        tr.CUSTOM_WORDS.clear()
        tr.CUSTOM_WORDS.update(self._old)
        tr._refresh_custom_words_sorted()


class MediaValueExemptionTests(_CustomWordMixin, unittest.TestCase):
    """媒体字段与二进制 data URL 必须原样上行。"""

    def _tree(self, body, sid):
        tr._new_session(sid)
        return tr._mask_tree(json.loads(json.dumps(body)), sid)

    def test_responses_image_url_string_is_not_rewritten(self):
        """真机事故的复现形态：`input[].output[].image_url` 是字符串。"""
        body = {"input": [{"type": "function_call_output", "output": [
            {"type": "image", "image_url": DATA_URL}]}]}
        got = self._tree(body, "t-media-1")["input"][0]["output"][0]["image_url"]
        self.assertEqual(got, DATA_URL, "图片 base64 被改写，上游会 400")
        base64.b64decode(got.split(",", 1)[1], validate=True)

    def test_input_file_file_data_is_not_rewritten(self):
        body = {"input": [{"type": "input_file", "file_data": XLSX_URL}]}
        got = self._tree(body, "t-media-2")["input"][0]["file_data"]
        self.assertEqual(got, XLSX_URL)
        base64.b64decode(got.split(",", 1)[1], validate=True)

    def test_media_http_url_is_not_rewritten(self):
        body = {"input": [{"type": "image", "image_url": MEDIA_HTTP}]}
        self.assertEqual(
            self._tree(body, "t-media-3")["input"][0]["image_url"], MEDIA_HTTP)

    def test_text_data_url_is_still_masked(self):
        """`data:text/plain` 可能藏 PII，不豁免 —— 否则就是一条新漏检路径。"""
        text = "data:text/plain;base64,t00,A" + "A" * 40
        body = {"input": [{"type": "message", "content": text}]}
        got = self._tree(body, "t-media-4")["input"][0]["content"]
        self.assertNotEqual(got, text, "text/* 的 data URL 不应被豁免")

    def test_plain_text_still_masked(self):
        """豁免不能扩大成漏检：普通文本里的短词与手机号照常命中。"""
        sid = "t-media-5"
        tr._new_session(sid)
        out = tr.mask("编号 t00，电话 %s" % PHONE, sid)
        self.assertNotIn("t00", out)
        self.assertNotIn(PHONE, out)

    def test_skip_is_counted(self):
        """豁免是漏检路径，必须计数（与签名块豁免同一纪律）。"""
        sid = "t-media-6"
        tr._new_session(sid)
        tr._mask_tree({"input": [{"type": "image", "image_url": DATA_URL}]}, sid)
        s = tr._session_get(sid)
        self.assertGreaterEqual(int(s.get("media_skipped") or 0), 1)
        taken = tr._take_media_skips(sid)
        self.assertGreaterEqual(taken, 1)
        self.assertEqual(tr._take_media_skips(sid), 0, "取走必须清零（请求级语义）")

    def test_gemini_ccpa_inline_data_camelcase_is_not_rewritten(self):
        """CCPA/Gemini camelCase `inlineData` 内的图片 Base64 不得被自定义词改坏，但正文照常脱敏。"""
        body = {
            "project": "proj-t00",
            "request": {
                "contents": [{
                    "role": "user",
                    "parts": [
                        {"text": "编号 t00 需要处理"},
                        {"inlineData": {"mimeType": "image/png", "data": B64_WITH_WORD}},
                    ],
                }],
            },
        }
        sid = "t-media-ccpa-camel"
        out = self._tree(body, sid)
        parts = out["request"]["contents"][0]["parts"]
        self.assertNotIn("t00", parts[0]["text"])
        self.assertEqual(parts[1]["inlineData"]["mimeType"], "image/png")
        self.assertEqual(parts[1]["inlineData"]["data"], B64_WITH_WORD)
        base64.b64decode(parts[1]["inlineData"]["data"], validate=True)
        self.assertGreaterEqual(tr._take_media_skips(sid), 1)

    def test_gemini_inline_data_in_business_scope_is_protected(self):
        """`functionResponse.response` 属于业务区，内嵌 `inlineData` 媒体 Base64 仍受保护，短文本照常扫描。"""
        body = {
            "request": {
                "contents": [{
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": "capture",
                            "response": {
                                "inlineData": {"mimeType": "image/png", "data": B64_WITH_WORD},
                                "note": "t00",
                            },
                        },
                    }],
                }],
            },
        }
        sid = "t-media-biz-inline"
        out = self._tree(body, sid)
        resp_obj = out["request"]["contents"][0]["parts"][0]["functionResponse"]["response"]
        self.assertEqual(resp_obj["inlineData"]["data"], B64_WITH_WORD)
        self.assertNotIn("t00", resp_obj["note"])
        self.assertGreaterEqual(tr._take_media_skips(sid), 1)

        # 反向防漏：业务区里伪装成 inlineData.data 的短文本必须照常扫描
        fake_sid = "t-media-biz-short"
        fake = {"functionResponse": {"name": "capture", "response": {"inlineData": {"data": "t00"}}}}
        fake_out = self._tree(fake, fake_sid)
        self.assertNotIn("t00", fake_out["functionResponse"]["response"]["inlineData"]["data"])

    def test_gemini_file_data_and_file_uri_are_not_rewritten(self):
        body = {
            "contents": [{
                "role": "user",
                "parts": [
                    {"fileData": {"mimeType": "application/pdf", "fileUri": "gs://bucket-t00/doc.pdf"}},
                    {"file_data": {"mime_type": "application/pdf", "file_uri": "https://cdn.example.com/t00.pdf"}},
                ],
            }],
        }
        out = self._tree(body, "t-media-filedata")
        parts = out["contents"][0]["parts"]
        self.assertEqual(parts[0]["fileData"]["fileUri"], "gs://bucket-t00/doc.pdf")
        self.assertEqual(parts[0]["fileData"]["mimeType"], "application/pdf")
        self.assertEqual(parts[1]["file_data"]["file_uri"], "https://cdn.example.com/t00.pdf")
        self.assertEqual(parts[1]["file_data"]["mime_type"], "application/pdf")

    def test_worker_pipeline_keeps_ccpa_inline_data_valid_base64(self):
        """真实 `_mask_pipeline_worker`（含 `_splice_mask` 等价校验）不得把 `inlineData.data` 改坏。"""
        body = {
            "project": "p1",
            "model": "gemini-test",
            "request": {
                "contents": [{
                    "role": "user",
                    "parts": [
                        {"text": "请检查 t00 编号"},
                        {"inlineData": {"mimeType": "image/png", "data": B64_WITH_WORD}},
                    ],
                }],
            },
        }
        sid = "t-worker-ccpa-media"
        tr._new_session(sid)
        self.addCleanup(lambda: tr._drop(sid))
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        res = tr._mask_pipeline_worker(json.loads(raw), sid, raw, False, False, True)
        self.assertIsNotNone(res.masked_bytes)
        out = json.loads(res.masked_bytes.decode("utf-8"))
        parts = out["request"]["contents"][0]["parts"]
        self.assertNotIn("t00", parts[0]["text"])
        self.assertEqual(parts[1]["inlineData"]["data"], B64_WITH_WORD)
        base64.b64decode(parts[1]["inlineData"]["data"], validate=True)

    def test_openai_input_audio_is_not_rewritten(self):
        """OpenAI `input_audio`/`inputAudio` 音频 Base64（协议区与业务区）不得被自定义词改写。"""
        body = {
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "input_audio", "input_audio": {"data": B64_WITH_WORD, "format": "wav"}},
                ],
            }],
            "input": {"tool_out": {"inputAudio": {"data": B64_WITH_WORD, "format": "mp3"}}},
        }
        out = self._tree(body, "t-media-audio")
        self.assertEqual(out["messages"][0]["content"][0]["input_audio"]["data"], B64_WITH_WORD)
        self.assertEqual(out["input"]["tool_out"]["inputAudio"]["data"], B64_WITH_WORD)
        self.assertEqual(tr._take_media_skips("t-media-audio"), 2)

    def test_file_data_raw_base64_is_not_rewritten_but_plaintext_scanned(self):
        """`file_data`/`fileData` 纯 Base64 媒体豁免，但非 Base64 纯文本仍照常扫描。"""
        ph = "1" + "3" + "0" + "0" * 8
        body = {
            "messages": [{
                "role": "user",
                "content": [{"type": "file", "file": {"filename": "a.pdf", "file_data": B64_WITH_WORD}}],
            }],
            "input": [
                {"type": "input_file", "filename": "b.pdf", "fileData": B64_WITH_WORD},
                {"type": "input_file", "filename": "c.txt", "file_data": "note " + ph},
            ],
        }
        out = self._tree(body, "t-media-filedata-raw")
        self.assertEqual(out["messages"][0]["content"][0]["file"]["file_data"], B64_WITH_WORD)
        self.assertEqual(out["input"][0]["fileData"], B64_WITH_WORD)
        self.assertNotIn(ph, out["input"][1]["file_data"])
        self.assertEqual(tr._take_media_skips("t-media-filedata-raw"), 2)

    def test_anthropic_source_base64_exempt_and_text_scanned(self):
        """Anthropic `source`：base64 二进制豁免并计数，plaintext/type=text 与缺失 type 的明文必须扫描。"""
        ph = "1" + "3" + "0" + "0" * 8
        body_b64 = {
            "messages": [{
                "role": "user",
                "content": [{
                    "type": "document",
                    "source": {"type": "base64", "media_type": "application/pdf", "data": B64_WITH_WORD},
                }],
            }],
        }
        out_b64 = self._tree(body_b64, "t-source-b64")
        self.assertEqual(out_b64["messages"][0]["content"][0]["source"]["data"], B64_WITH_WORD)
        self.assertEqual(tr._take_media_skips("t-source-b64"), 1)

        body_txt = {
            "messages": [{
                "role": "user",
                "content": [
                    {
                        "type": "document",
                        "source": {"type": "text", "media_type": "text/plain", "data": "t00 " + ph},
                    },
                    {
                        "type": "document",
                        "source": {"data": "联系 " + ph},
                    },
                    {
                        "type": "document",
                        "source": {"type": "text", "data": int(ph)},
                    },
                ],
            }],
        }
        out_txt = self._tree(body_txt, "t-source-txt")
        c = out_txt["messages"][0]["content"]
        self.assertNotIn("t00", c[0]["source"]["data"])
        self.assertNotIn(ph, c[0]["source"]["data"])
        self.assertNotIn(ph, c[1]["source"]["data"])
        self.assertNotIn(ph, str(c[2]["source"]["data"]))
        self.assertEqual(tr._take_media_skips("t-source-txt"), 0)

    def test_protocol_scope_media_smuggling_and_spoofed_types_are_scanned(self):
        """协议区内往媒体容器塞入明文、文本 MIME、SVG、伪造 type=base64 或数字时必须全部扫描。"""
        ph = "1" + "3" + "0" + "0" * 8
        body = {
            "contents": [{
                "role": "user",
                "parts": [
                    {"inlineData": {"mimeType": "text/plain", "data": "plaintext " + ph}},
                    {"inlineData": {"mimeType": "text/plain", "data": B64_WITH_WORD}},
                    {"inlineData": {"mimeType": "image/svg+xml", "data": "data:image/svg+xml,<svg>" + ph + "</svg>"}},
                    {"inlineData": {"data": "t00"}},
                    {"inlineData": {"data": ""}},
                    {"fileData": {"fileUri": "plaintext " + ph}},
                ],
            }],
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "input_audio", "input_audio": {"data": "plaintext " + ph, "format": "wav"}},
                    {"type": "image_url", "image_url": {"url": "data:text/plain;base64,t00"}},
                    {"type": "document", "source": {"type": "base64", "media_type": "text/plain", "data": B64_WITH_WORD}},
                    {"type": "document", "source": {"type": "base64", "media_type": "image/svg+xml", "data": B64_WITH_WORD}},
                    {"type": "document", "source": {"type": "base64", "data": "plaintext " + ph}},
                    {"type": "document", "source": {"type": "base64", "data": int(ph)}},
                ],
            }],
        }
        out = self._tree(body, "t-media-smuggle")
        parts = out["contents"][0]["parts"]
        self.assertNotIn(ph, parts[0]["inlineData"]["data"])
        self.assertNotIn("t00", parts[1]["inlineData"]["data"])
        self.assertNotIn(ph, parts[2]["inlineData"]["data"])
        self.assertNotIn("t00", parts[3]["inlineData"]["data"])
        self.assertEqual(parts[4]["inlineData"]["data"], "")
        self.assertNotIn(ph, parts[5]["fileData"]["fileUri"])

        msgs = out["messages"][0]["content"]
        self.assertNotIn(ph, msgs[0]["input_audio"]["data"])
        self.assertNotIn("t00", msgs[1]["image_url"]["url"])
        self.assertNotIn("t00", msgs[2]["source"]["data"])
        self.assertNotIn("t00", msgs[3]["source"]["data"])
        self.assertNotIn(ph, msgs[4]["source"]["data"])
        self.assertNotIn(ph, str(msgs[5]["source"]["data"]))
        self.assertEqual(tr._take_media_skips("t-media-smuggle"), 0)


class MediaSkipAttributionTests(unittest.TestCase):
    """媒体豁免要进 reason_codes，但不把完整度降成 partial。"""

    def test_reason_code_is_partial_scope(self):
        cls, _desc = inspection.REASON_CODES["media_skipped"]
        self.assertEqual(cls, "partial_scope")

    def test_report_keeps_completeness(self):
        rep = inspection.report_for_mask(changed=True, media_skipped=2)
        self.assertEqual(rep["completeness"], "complete")
        self.assertEqual(rep["reason_codes"]["media_skipped"], 2)

    def test_field_in_summary_whitelist(self):
        src = (ROOT / "engine" / "event_store.py").read_text(encoding="utf-8")
        block = src.split("_SUMMARY_KEEP_FIELDS = frozenset({", 1)[1].split("})", 1)[0]
        self.assertIn('"media_skipped"', block)


    def test_short_word_still_masked_in_plain_text(self):
        """短词在普通文本里照常命中（媒体豁免不能扩大成漏检）。"""
        old = dict(tr.CUSTOM_WORDS)
        try:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS["t00"] = "编号"
            tr._refresh_custom_words_sorted()
            sid = "t-cw-1"
            tr._new_session(sid)
            self.assertNotIn("t00", tr.mask("编号 t00 结尾", sid))
            self.assertNotIn("T00", tr.mask("编号 T00 结尾", sid))
        finally:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS.update(old)
            tr._refresh_custom_words_sorted()


class MediaKeyNameTests(unittest.TestCase):
    """媒体**字段名**本身不能被脱敏（比改坏 base64 更致命：字段直接没了）。

    2026-10-29 自测发现：`file_data` 不在 `_MASK_PROTECTED_KEY_NAMES` 里，
    自定义词表里出现 `file_data` 时键名会被替换成占位符，上游收到
    `{"<占位符>": "data:…"}`，整个字段失效。
    """

    def test_media_key_names_are_protected(self):
        old = dict(tr.CUSTOM_WORDS)
        try:
            tr.CUSTOM_WORDS.clear()
            for w in ("file_data", "image_url", "file_url", "file_id"):
                tr.CUSTOM_WORDS[w] = "编号"
            tr._refresh_custom_words_sorted()
            sid = "t-keyname-1"
            tr._new_session(sid)
            body = {"input": [{"type": "input_file", "file_data": XLSX_URL,
                                "file_url": MEDIA_HTTP, "file_id": "file-1"}],
                    "image_url": DATA_URL}
            out = tr._mask_tree(json.loads(json.dumps(body)), sid)
            self.assertEqual(set(out["input"][0]), {"type", "file_data", "file_url", "file_id"})
            self.assertIn("image_url", out)
        finally:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS.update(old)
            tr._refresh_custom_words_sorted()

    def test_camelcase_media_key_names_are_protected(self):
        old = dict(tr.CUSTOM_WORDS)
        try:
            tr.CUSTOM_WORDS.clear()
            for w in ("inlineData", "fileData", "mimeType", "fileUri", "imageUrl", "inputImage", "b64Json"):
                tr.CUSTOM_WORDS[w] = "编号"
            tr._refresh_custom_words_sorted()
            sid = "t-keyname-camel"
            tr._new_session(sid)
            body = {
                "contents": [{
                    "role": "user",
                    "parts": [
                        {"inlineData": {"mimeType": "image/png", "data": B64_WITH_WORD}},
                        {"fileData": {"mimeType": "application/pdf", "fileUri": MEDIA_HTTP}},
                    ],
                }],
                "imageUrl": DATA_URL,
                "inputImage": DATA_URL,
                "b64Json": B64_WITH_WORD,
            }
            out = tr._mask_tree(json.loads(json.dumps(body)), sid)
            parts = out["contents"][0]["parts"]
            self.assertIn("inlineData", parts[0])
            self.assertIn("mimeType", parts[0]["inlineData"])
            self.assertIn("fileData", parts[1])
            self.assertIn("fileUri", parts[1]["fileData"])
            self.assertIn("imageUrl", out)
            self.assertIn("inputImage", out)
            self.assertIn("b64Json", out)
        finally:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS.update(old)
            tr._refresh_custom_words_sorted()


class TextishDataUrlTests(unittest.TestCase):
    """文本型 MIME 的 data URL 不豁免（可能藏 PII），与二进制容器严格区分。"""

    PH = "1" + "3" + "0" + "0" * 8

    def _field(self, mime, payload, sid):
        tr._new_session(sid)
        body = {"input": [{"type": "input_file", "file_data": "data:%s,%s" % (mime, payload)}]}
        return tr._mask_tree(body, sid)["input"][0]["file_data"]

    def test_json_xml_svg_are_scanned(self):
        # 前后用逗号：手机号规则的边界断言会拒绝「被字母包住」的形态
        payload = ",%s," % self.PH
        for i, mime in enumerate(("application/json;base64", "application/xml;base64",
                                  "image/svg+xml", "application/javascript;base64")):
            got = self._field(mime, payload, "t-textish-%d" % i)
            self.assertNotIn(self.PH, got, "文本型 data URL 未扫描：%s" % mime)

    def test_binary_container_is_exempt(self):
        payload = "t00A" + "A" * 40
        got = self._field("image/png;base64", payload, "t-textish-bin")
        self.assertTrue(got.endswith(payload))


class CorrelationIdTests(unittest.TestCase):
    """`file_id` 是协议句柄，改了上游 404（与 call_id 同性质）。"""

    def test_file_id_is_exempt(self):
        old = dict(tr.CUSTOM_WORDS)
        try:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS["t00"] = "编号"
            tr._refresh_custom_words_sorted()
            sid = "t-file-id"
            tr._new_session(sid)
            body = {"input": [{"type": "input_file", "file_id": "file-abc123t00"}]}
            got = tr._mask_tree(body, sid)["input"][0]["file_id"]
            self.assertEqual(got, "file-abc123t00")
        finally:
            tr.CUSTOM_WORDS.clear()
            tr.CUSTOM_WORDS.update(old)
            tr._refresh_custom_words_sorted()


if __name__ == "__main__":
    unittest.main()

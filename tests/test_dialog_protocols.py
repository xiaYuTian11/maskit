"""`_extract_chat_dialog` 全协议覆盖测试。

事件详情弹窗的「用户 / 助手回复」来自这个纯函数；各供应商的请求与响应
（流式 / 非流式 / NDJSON）形态差异很大，这里逐个协议锁定提取结果，
防止某个协议悄悄退化成空串、弹窗回退显示整包原始 JSON/SSE 预览。
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
import transparent as tr


def sse(*events):
    return "\n\n".join(
        "data: " + (e if isinstance(e, str) else json.dumps(e, ensure_ascii=False))
        for e in events) + "\n\n"


def extract(value, limit=4000):
    raw = value if isinstance(value, (str, bytes)) else json.dumps(
        value, ensure_ascii=False)
    return tr._extract_chat_dialog(raw, limit)


class OpenAIProtocolTests(unittest.TestCase):
    def test_chat_request_only_user_messages(self):
        req = {"model": "m", "messages": [
            {"role": "system", "content": "系统指令"},
            {"role": "user", "content": "第一个问题"},
            {"role": "assistant", "content": "旧回答"},
            {"role": "user", "content": [{"type": "text", "text": "第二个问题"}]},
        ]}
        self.assertEqual(extract(req), "【用户】\n第一个问题\n\n【用户】\n第二个问题")

    def test_chat_response_json_and_sse(self):
        self.assertEqual(
            extract({"choices": [{"message": {"reasoning_content": "想", "content": "答"}}]}),
            "【助手思考】\n想\n\n【助手】\n答")
        self.assertEqual(
            extract(sse({"choices": [{"delta": {"reasoning_content": "想", "content": "答"}}]},
                        "[DONE]")),
            "【助手思考】\n想\n\n【助手】\n答")

    def test_chat_response_message_content_blocks_and_openrouter_reasoning(self):
        resp = {"choices": [{"message": {
            "content": [{"type": "text", "text": "分段答"}],
            "reasoning_details": [{"type": "reasoning.text", "text": "推理详情"}],
        }}]}
        self.assertEqual(extract(resp), "【助手思考】\n推理详情\n\n【助手】\n分段答")

    def test_legacy_completions_prompt_text_and_sse(self):
        self.assertEqual(extract({"model": "m", "prompt": "旧补全问题"}),
                         "【用户】\n旧补全问题")
        self.assertEqual(extract({"choices": [{"text": "旧补全回答"}]}),
                         "【助手】\n旧补全回答")
        self.assertEqual(
            extract(sse({"choices": [{"text": "旧"}]}, {"choices": [{"text": "补全"}]})),
            "【助手】\n旧补全")


class ResponsesProtocolTests(unittest.TestCase):
    def test_request_input_string_list_and_output_envelope(self):
        self.assertEqual(extract({"model": "m", "input": "纯字符串输入"}),
                         "【用户】\n纯字符串输入")
        req = {"input": [
            {"type": "message", "role": "user",
             "content": [{"type": "input_text", "text": "列表输入"}]},
            {"type": "reasoning", "summary": [{"type": "summary_text", "text": "思考"}]},
        ]}
        self.assertEqual(extract(req), "【用户】\n列表输入")

    def test_nonstream_output_and_response_envelope(self):
        resp = {"object": "response", "output": [
            {"type": "reasoning", "summary": [{"type": "summary_text", "text": "先想"}]},
            {"type": "message", "role": "assistant",
             "content": [{"type": "output_text", "text": "再答"}]},
        ]}
        self.assertEqual(extract(resp), "【助手思考】\n先想\n\n【助手】\n再答")
        wrapped = {"response": {"output": [
            {"type": "message", "role": "assistant",
             "content": [{"type": "output_text", "text": "信封答"}]},
        ]}, "status": "completed"}
        self.assertEqual(extract(wrapped), "【助手】\n信封答")
        self.assertEqual(extract({"object": "response", "output_text": "顶层文本"}),
                         "【助手】\n顶层文本")

    def test_sse_done_completed_and_refusal_fallbacks(self):
        # 只有 .done 没有 delta：也要能抽出来
        self.assertEqual(
            extract(sse({"type": "response.output_text.done", "text": "只有done"})),
            "【助手】\n只有done")
        # 只有 response.completed 快照，没有逐字 delta
        completed = {"type": "response.completed", "response": {"output": [
            {"type": "reasoning", "content": [{"type": "text", "text": "快照思考"}]},
            {"type": "message", "role": "assistant",
             "content": [{"type": "output_text", "text": "快照正文"}]},
        ]}}
        self.assertEqual(extract(sse(completed)),
                         "【助手思考】\n快照思考\n\n【助手】\n快照正文")
        self.assertEqual(
            extract(sse({"type": "response.refusal.delta", "delta": "拒答内容"})),
            "【助手】\n拒答内容")
        # delta 与 .done 同时存在时不能重复拼接
        both = sse(
            {"type": "response.output_text.delta", "delta": "完整"},
            {"type": "response.output_text.done", "text": "完整"},
        )
        self.assertEqual(extract(both), "【助手】\n完整")


class AnthropicProtocolTests(unittest.TestCase):
    def test_request_skips_system_and_tool_result(self):
        req = {"system": "系统", "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "用户问题"},
                {"type": "tool_result", "tool_use_id": "t1", "content": "工具输出"},
            ]},
        ]}
        self.assertEqual(extract(req), "【用户】\n用户问题")

    def test_nonstream_thinking_and_text_blocks(self):
        resp = {"role": "assistant", "content": [
            {"type": "thinking", "thinking": "思考块", "signature": "sig"},
            {"type": "text", "text": "正文块"},
        ]}
        self.assertEqual(extract(resp), "【助手思考】\n思考块\n\n【助手】\n正文块")

    def test_sse_block_start_delta_and_message_start(self):
        raw = (
            'event: message_start\ndata: ' + json.dumps({"type": "message_start", "message": {
                "content": [{"type": "text", "text": "起始"}]}}) + "\n\n"
            'event: content_block_delta\ndata: ' + json.dumps({"type": "content_block_delta",
                "index": 0, "delta": {"type": "text_delta", "text": "续写"}}) + "\n\n"
            'event: content_block_delta\ndata: ' + json.dumps({"type": "content_block_delta",
                "index": 1, "delta": {"type": "thinking_delta", "thinking": "思考增量"}}) + "\n\n"
        )
        self.assertEqual(extract(raw),
                         "【助手思考】\n思考增量\n\n【助手】\n起始续写")
        start = sse({"type": "content_block_start", "index": 0,
                     "content_block": {"type": "text", "text": "块首"}})
        self.assertEqual(extract(start), "【助手】\n块首")


class GeminiCcpaProtocolTests(unittest.TestCase):
    def test_request_contents_and_ccpa_envelope(self):
        self.assertEqual(
            extract({"contents": [
                {"role": "user", "parts": [{"text": "问"}, {"text": "补"}]},
                {"role": "model", "parts": [{"text": "历史回答"}]},
            ]}),
            "【用户】\n问\n补")
        ccpa = {"project": "p", "request": {"contents": [{"parts": [{"text": "CCPA问"}]}]}}
        self.assertEqual(extract(ccpa), "【用户】\nCCPA问")

    def test_response_candidates_and_thought(self):
        self.assertEqual(
            extract({"candidates": [{"content": {"parts": [
                {"text": "内想", "thought": True}, {"text": "外答"}]}}]}),
            "【助手思考】\n内想\n\n【助手】\n外答")
        raw = sse({"candidates": [{"content": {"parts": [{"text": "流"}]}}]},
                  {"response": {"candidates": [{"content": {"parts": [{"text": "答"}]}}]}})
        self.assertEqual(extract(raw), "【助手】\n流答")


class DomesticProviderProtocolTests(unittest.TestCase):
    def test_dashscope_request_response_and_sse(self):
        self.assertEqual(extract({"input": {"messages": [{"role": "user", "content": "问"}]}}),
                         "【用户】\n问")
        self.assertEqual(extract({"input": {"prompt": "提示词"}}), "【用户】\n提示词")
        self.assertEqual(extract({"output": {"text": "原生答", "finish_reason": "stop"}}),
                         "【助手】\n原生答")
        self.assertEqual(extract({"output": {"choices": [{"message": {"content": "choices答"}}]}}),
                         "【助手】\nchoices答")
        raw = sse({"output": {"choices": [{"delta": {"content": "流"}}]}},
                  {"output": {"choices": [{"delta": {"content": "答"}}]}})
        self.assertEqual(extract(raw), "【助手】\n流答")
        self.assertEqual(extract(sse({"output": {"text": "原生流"}})),
                         "【助手】\n原生流")

    def test_spark_request_response_and_sse(self):
        self.assertEqual(extract({"payload": {"message": {"text": [
            {"role": "user", "content": "星火问"}]}}}), "【用户】\n星火问")
        self.assertEqual(extract({"payload": {"choices": {
            "text": [{"content": "星火答"}], "status": 2}}}), "【助手】\n星火答")
        raw = sse({"payload": {"choices": {"text": [{"content": "星"}]}}},
                  {"payload": {"choices": {"text": [{"content": "火"}]}}})
        self.assertEqual(extract(raw), "【助手】\n星火")

    def test_ernie_request_response_and_sse(self):
        self.assertEqual(extract({"messages": [{"role": "user", "content": "文心问"}]}),
                         "【用户】\n文心问")
        self.assertEqual(extract({"result": "文心答", "is_end": True}),
                         "【助手】\n文心答")
        raw = sse({"result": "文心", "is_end": False}, {"result": "答", "is_end": True})
        self.assertEqual(extract(raw), "【助手】\n文心答")


class CohereOllamaProtocolTests(unittest.TestCase):
    def test_cohere_v1_request_response_and_sse(self):
        req = {"model": "cmd", "message": "新问题", "chat_history": [
            {"role": "USER", "message": "旧问题"},
            {"role": "CHATBOT", "message": "旧回答"},
        ]}
        self.assertEqual(extract(req), "【用户】\n旧问题\n\n【用户】\n新问题")
        self.assertEqual(extract({"text": "Cohere答", "meta": {"tokens": {}},
                                  "finish_reason": "COMPLETE"}), "【助手】\nCohere答")
        raw = sse({"event_type": "text-generation", "text": "Co"},
                  {"event_type": "text-generation", "text": "here"},
                  {"event_type": "stream-end", "response": {"text": "Cohere"}})
        self.assertEqual(extract(raw), "【助手】\nCohere")
        # 只有 stream-end 快照
        self.assertEqual(extract(sse({"event_type": "stream-end",
                                      "response": {"text": "快照答"}})), "【助手】\n快照答")

    def test_cohere_v2_request_response_and_sse(self):
        req = {"messages": [{"role": "user",
                             "content": [{"type": "text", "text": "v2问"}]}]}
        self.assertEqual(extract(req), "【用户】\nv2问")
        resp = {"message": {"role": "assistant", "content": [
            {"type": "text", "text": "v2答"}]}}
        self.assertEqual(extract(resp), "【助手】\nv2答")
        raw = sse({"type": "content-delta",
                   "delta": {"message": {"content": {"type": "text", "text": "v2"}}}},
                  {"type": "content-delta",
                   "delta": {"message": {"content": {"type": "text", "text": "答"}}}})
        self.assertEqual(extract(raw), "【助手】\nv2答")

    def test_ollama_request_response_ndjson_and_generate(self):
        self.assertEqual(extract({"model": "m", "messages": [
            {"role": "user", "content": "Ollama问"}]}), "【用户】\nOllama问")
        self.assertEqual(extract({"model": "m", "prompt": "生成问"}),
                         "【用户】\n生成问")
        self.assertEqual(extract({"model": "m", "message": {
            "role": "assistant", "content": "Ollama答", "thinking": "Ollama想"},
            "done": True}), "【助手思考】\nOllama想\n\n【助手】\nOllama答")
        self.assertEqual(extract({"model": "m", "response": "生成答", "done": True}),
                         "【助手】\n生成答")
        ndjson_chat = (json.dumps({"message": {"role": "assistant", "content": "Ollama"}},
                                  ensure_ascii=False) + "\n" +
                       json.dumps({"message": {"role": "assistant", "content": "流答"},
                                   "thinking": "流想"}, ensure_ascii=False) + "\n" +
                       json.dumps({"done": True}) + "\n")
        self.assertEqual(extract(ndjson_chat),
                         "【助手思考】\n流想\n\n【助手】\nOllama流答")
        ndjson_gen = (json.dumps({"response": "生成"}, ensure_ascii=False) + "\n" +
                      json.dumps({"response": "流"}, ensure_ascii=False) + "\n" +
                      json.dumps({"done": True}) + "\n")
        self.assertEqual(extract(ndjson_gen), "【助手】\n生成流")


class AssistantsBedrockHuggingFaceTests(unittest.TestCase):
    def test_assistants_request_message_and_message_objects(self):
        self.assertEqual(extract({"role": "user", "content": "助手问"}),
                         "【用户】\n助手问")
        msg = {"object": "thread.message", "role": "assistant",
               "content": [{"type": "text", "text": {"value": "助手答"}}]}
        self.assertEqual(extract(msg), "【助手】\n助手答")
        listing = {"object": "list", "data": [
            {"role": "user", "content": [{"type": "text", "text": {"value": "问"}}]},
            {"role": "assistant", "content": [{"type": "text", "text": {"value": "答"}}]},
        ]}
        self.assertEqual(extract(listing), "【助手】\n答")

    def test_assistants_sse_delta_and_completed_fallback(self):
        delta = sse(
            {"object": "thread.message.delta",
             "delta": {"content": [{"index": 0, "text": {"value": "助手"}}]}},
            {"object": "thread.message.delta",
             "delta": {"content": [{"index": 0, "text": {"value": "回答"}}]}},
        )
        self.assertEqual(extract(delta), "【助手】\n助手回答")
        completed_only = sse({"event": "thread.message.completed", "data": {
            "object": "thread.message",
            "content": [{"type": "text", "text": {"value": "完整回答"}}]}})
        self.assertEqual(extract(completed_only), "【助手】\n完整回答")

    def test_bedrock_titan_and_huggingface(self):
        self.assertEqual(extract({"inputText": "titan问"}), "【用户】\ntitan问")
        self.assertEqual(extract({"results": [{"outputText": "titan答"}]}),
                         "【助手】\ntitan答")
        self.assertEqual(extract({"inputs": "hf问"}), "【用户】\nhf问")
        self.assertEqual(extract([{"generated_text": "hf答"}]), "【助手】\nhf答")


if __name__ == "__main__":
    unittest.main()
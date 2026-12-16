"""NER 批推理（U3，2026-12-15）。

契约：
  1. `NER_BATCH=4` 与 `NER_BATCH=1` 必须产出**完全相同**的实体列表
     （padding 位置的 logits 不参与解码，只遍历本窗 offsets）；
  2. 批推理抛异常时自动逐窗重跑，结果不变，`batch_fallback` 计数 +1；
  3. 纯英文跳过、缩窗、推进量等旧行为不能被批处理改掉。

等价性用真模型跑（模型缺失的环境自动跳过），回退路径用假 session 锁。
"""
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT))

import numpy as np  # noqa: E402

import ner_engine as ner  # noqa: E402

# 多窗口语料：每条都带一个可识别的中文实体，保证跨窗与窗内两种情况都覆盖。
_UNIT = "客户张伟来自重庆市渝北区，联系人李娜在招商银行重庆分行工作。"
LONG_TEXT = _UNIT * 40      # ≈1200 字，≥3 个窗口


def _norm(ents):
    return sorted((e.get("type"), e.get("start"), e.get("end"), e.get("text")) for e in ents)


class _FakeTokenizer:
    """最小 tokenizer：一字符一 token，offsets 直接给字符区间。"""

    class _Enc:
        def __init__(self, text):
            self.ids = [101] + [1000 + (ord(c) % 50) for c in text] + [102]
            self.attention_mask = [1] * len(self.ids)
            # offsets 与 ids 等长；特殊 token 给 (0,0)
            self.offsets = [(0, 0)] + [(i, i + 1) for i in range(len(text))] + [(0, 0)]

    def encode(self, text):
        return self._Enc(text)


class _FakeSession:
    """可预测的假后端：logits 只依赖 token id，与批大小无关。"""

    def __init__(self, labels, fail_on_batch=False):
        self.labels = labels
        self.fail_on_batch = fail_on_batch
        self.batch_sizes = []

    def run(self, _outputs, inputs):
        ids = np.asarray(inputs["input_ids"])
        self.batch_sizes.append(int(ids.shape[0]))
        if self.fail_on_batch and ids.shape[0] > 1:
            raise RuntimeError("batch not supported by this provider")
        b, seq = ids.shape
        logits = np.zeros((b, seq, len(self.labels)), dtype=np.float32)
        for i in range(b):
            for j in range(seq):
                # 偶数 token → 类型 1，奇数 → 类型 0，稳定可预测
                lab = 1 if (ids[i, j] % 2 == 0) else 0
                logits[i, j, lab] = 10.0
        return [logits]


class BatchEquivalenceFakeTests(unittest.TestCase):
    """用假 session 锁"批 = 逐窗"与回退路径（不依赖模型文件）。"""

    def setUp(self):
        self._orig = (ner._SESSION, ner._TOKENIZER, ner._ID2LABEL, ner._ACTIVE_BACKEND)
        ner._TOKENIZER = _FakeTokenizer()
        ner._ID2LABEL = {0: "O", 1: "B-ORG"}
        ner._ACTIVE_BACKEND = ner.BACKEND_BUILTIN

    def tearDown(self):
        (ner._SESSION, ner._TOKENIZER, ner._ID2LABEL, ner._ACTIVE_BACKEND) = self._orig

    def _run(self, batch, session):
        ner._SESSION = session
        # `_stopped(None)` 视作"预算已耗尽"（引擎内用它表示无预算），
        # 所以这里必须给一个真实的未来时刻，否则循环第一轮就退出。
        deadline = time.monotonic() + 60.0
        with mock.patch.object(ner, "NER_BATCH", batch):
            ents, complete = ner._decode_chunks(LONG_TEXT, deadline=deadline)
        return ents, complete

    def test_batch_matches_single_window(self):
        single, ok1 = self._run(1, _FakeSession(ner._ID2LABEL))
        batched, ok2 = self._run(4, _FakeSession(ner._ID2LABEL))
        self.assertTrue(ok1 and ok2)
        self.assertEqual(_norm(single), _norm(batched))

    def test_batch_reduces_run_count(self):
        s1 = _FakeSession(ner._ID2LABEL)
        self._run(1, s1)
        s4 = _FakeSession(ner._ID2LABEL)
        self._run(4, s4)
        self.assertGreater(len(s4.batch_sizes), 0)
        self.assertTrue(all(n <= 4 for n in s4.batch_sizes))
        self.assertLess(len(s4.batch_sizes), len(s1.batch_sizes),
                        "批推理必须减少 session.run 次数，否则等于没做")

    def test_fallback_on_batch_error_keeps_result(self):
        """批推理失败 → 逐窗重跑，结果与逐窗基线一致，且计数 +1。"""
        single, _ = self._run(1, _FakeSession(ner._ID2LABEL))
        ner.request_metrics(reset=True)
        fallback, ok = self._run(4, _FakeSession(ner._ID2LABEL, fail_on_batch=True))
        metrics = ner.request_metrics(reset=True)
        self.assertTrue(ok)
        self.assertEqual(_norm(single), _norm(fallback))
        self.assertGreaterEqual(metrics.get("batch_fallback", 0), 1)


class BatchEquivalenceRealModelTests(unittest.TestCase):
    """真模型下的批路径（模型缺失时跳过）。

    注意：这里**不**断言 batch=1 与 batch=4 的实体完全一致 —— 内置模型是动态量化
    的 `model_quantized.onnx`，batch 形状一变激活区间就变，输出会实质改变（实测
    1200 字文本 179 vs 160 个实体），且耗时无改善。所以线上默认 `NER_BATCH=1`，
    批路径只做"能跑、不抛、结果非空"的可用性断言，正确性由假 session 用例保证。
    """

    @classmethod
    def setUpClass(cls):
        if not ner.is_ner_available():
            raise unittest.SkipTest("NER 模型不可用")

    def test_batch_mode_runs_without_error(self):
        ner.begin_budget(60.0)
        try:
            with mock.patch.object(ner, "NER_BATCH", 4):
                ents = ner.extract_entities(LONG_TEXT)
        finally:
            ner.end_budget()
        self.assertTrue(ents, "批路径必须真的产出实体，不能静默返回空")

    def test_batch_does_not_break_stitching(self):
        """缝合逻辑在解码之后，批处理不得改变它：整词仍是一条。"""
        text = "国家税务总局重庆市税务局发布公告。"
        ner.begin_budget(30.0)
        try:
            with mock.patch.object(ner, "NER_BATCH", 4):
                ents = [e for e in ner.extract_entities(text) if e.get("type") == "ORG"]
        finally:
            ner.end_budget()
        self.assertEqual(len(ents), 1, ents)
        self.assertEqual(ents[0]["text"], "国家税务总局重庆市税务局")


class BatchDefaultTests(unittest.TestCase):
    """上线口径：默认必须逐窗（批推理在本模型上既无提速、又改变判定）。"""

    def test_default_batch_is_one(self):
        import os
        if os.environ.get("MASKIT_NER_BATCH"):
            self.skipTest("环境变量覆盖了默认值")
        self.assertEqual(ner.NER_BATCH, 1)

    def test_batch_constant_is_bounded(self):
        self.assertGreaterEqual(ner.NER_BATCH, 1)
        self.assertLessEqual(ner.NER_BATCH, 8)


if __name__ == "__main__":
    unittest.main()
"""图片链路的**性能契约**（2026-12-15，M6）。

锁四件事，每件都对应一次真机实测出来的故障：

1. `intra_op_num_threads` 必须**真的**写进 ORT session —— 上游
   `rapidocr_onnxruntime.OrtInferSession` 从不应用这个参数，导致默认开满物理核，
   实测 rec 慢 6 倍（53.2 vs 8.7 ms/行）。这条测试就是防"补丁被上游改回去"。
2. det 尺寸策略必须是 `max + 1280`。上游默认 `min + 736` 会把 772×29 的复认裁图
   放大到 6620×736（4.9MP），一次 det 0.3~1s。
3. `_pipeline` 的识别结果必须与 `engine()` **逐条一致**（并行只改耗时，不改判定）。
4. rec 分块并行必须**保序**；属性对不上时必须回退到 `engine()`，不能丢识别结果。

> 这些用例跑真模型（约 0.2~1s/张），因为"线程数有没有生效""策略有没有生效"
> 只能在真 session 上看；假对象测不出来。
"""
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import _fonts  # noqa: E402

from PIL import Image, ImageDraw  # noqa: E402

import ocr_engine as E  # noqa: E402


def _png(im):
    b = io.BytesIO()
    im.save(b, "PNG")
    return b.getvalue()


def _text_image(lines=6, size=28, wh=(900, 420)):
    im = Image.new("RGB", wh, (255, 255, 255))
    d = ImageDraw.Draw(im)
    f = _fonts.font(size)
    y = 24
    for line in lines if isinstance(lines, (list, tuple)) else ["手机 13900000000 联系人 张伟"] * lines:
        d.text((30, y), line, fill=(0, 0, 0), font=f)
        y += 46
    return im


class ThreadConfigTests(unittest.TestCase):
    def setUp(self):
        ok, why = E.available()
        if not ok:
            self.skipTest("OCR 运行时不可用：%s" % why)
        self.eng, _ = E._load_backend()

    def test_ocr_threads_is_bounded(self):
        self.assertGreaterEqual(E.OCR_THREADS, 1)
        self.assertLessEqual(E.OCR_THREADS, 8, "线程数上限 8：再多只是互相抢核")

    def test_det_session_uses_configured_threads(self):
        opts = getattr(getattr(self.eng.text_detector, "infer", None), "session", None)
        if opts is None or not hasattr(opts, "_sess_options"):
            self.skipTest("上游 session 结构变了")
        self.assertEqual(opts._sess_options.intra_op_num_threads, E.OCR_THREADS,
                         "det session 的线程数必须等于 OCR_THREADS（上游默认值会让它等于物理核数）")

    def test_rec_session_uses_configured_threads(self):
        sess = getattr(getattr(self.eng.text_recognizer, "session", None), "session", None)
        if sess is None or not hasattr(sess, "_sess_options"):
            self.skipTest("上游 session 结构变了")
        self.assertEqual(sess._sess_options.intra_op_num_threads, E.OCR_THREADS)

    def test_det_resize_policy_is_max_1280(self):
        found = 0
        for op in (getattr(self.eng.text_detector, "preprocess_op", None) or []):
            if hasattr(op, "limit_side_len") and hasattr(op, "limit_type"):
                found += 1
                self.assertEqual(op.limit_type, "max",
                                 "上游默认 min 会把小裁图放大 8 倍（det 从 30ms 变 300ms+）")
                self.assertEqual(int(op.limit_side_len), E.DET_LIMIT_SIDE)
        if not found:
            self.skipTest("上游 preprocess_op 结构变了")

    def test_rec_batch_prefers_single(self):
        self.assertGreaterEqual(getattr(self.eng.text_recognizer, "rec_batch_num", 0), 1)
        self.assertEqual(E.REC_BATCH_NUM, 1, "实测 batch=1 比 batch=6 快（长行会把整批撑宽）")

    def test_ocr_concurrency_is_bounded(self):
        self.assertLessEqual(E.WORKERS, 2, "并发上限 2：4 路 × 多线程会把 16 核抢死")


class PipelineEquivalenceTests(unittest.TestCase):
    def setUp(self):
        ok, why = E.available()
        if not ok:
            self.skipTest("OCR 运行时不可用：%s" % why)
        self.eng, _ = E._load_backend()

    def test_pipeline_text_matches_engine(self):
        """并行 rec 不能改变识别结果（顺序与文本都要一致）。"""
        im = _text_image(["手机 13900000000", "联系人 张伟", "地址 重庆市渝北区龙溪街道",
                          "订单号 2024121500012345", "备注 周五下午三点前送达", "合计 1288 元"])
        raw = _png(im)
        padded = E._to_rgb_array(im)
        engine_out, _ = self.eng(padded)
        pipe_out = E._pipeline(self.eng, padded, deadline=None)
        self.assertIsNotNone(pipe_out, "_pipeline 不能因为上游结构微调就返回 None")
        self.assertEqual([x[1] for x in (engine_out or [])], [x[1] for x in pipe_out])

    def test_pipeline_matches_engine_on_colored_text(self):
        """通道顺序必须是 RGB：`LoadImage` 对 ndarray 不做 swap。

        踩过一次：按 BGR 传时黑白截图看不出差别，彩色文字/深色底才暴露
        （det 拿到的是换过色的图）。这里用红字 + 深蓝底锁住。
        """
        for bg, fg in (((255, 255, 255), (200, 0, 0)), ((20, 40, 120), (255, 255, 255))):
            with self.subTest(bg=bg, fg=fg):
                im = Image.new("RGB", (760, 120), bg)
                ImageDraw.Draw(im).text((24, 30), "手机 13900000000",
                                        fill=fg, font=_fonts.font(30))
                arr = E._to_rgb_array(im)
                engine_out, _ = self.eng(arr)
                pipe_out = E._pipeline(self.eng, arr, deadline=None)
                self.assertEqual([x[1] for x in (engine_out or [])],
                                 [x[1] for x in (pipe_out or [])])
                joined = "".join(x[1] for x in (pipe_out or [])).replace(" ", "")
                self.assertIn("13900000000", joined)

    def test_detect_returns_blocks_with_expected_text(self):
        im = _text_image(["手机 13900000000", "联系人 张伟"])
        res = E.detect(_png(im))
        text = "".join(b.text for b in res.blocks)
        self.assertIn("13900000000", text.replace(" ", ""))

    def test_recognize_line_reads_single_line(self):
        """复认走"只识别"通道也要读得出整行（36ms vs 老路径 1s）。

        断言只看"读出了这一行的字"，不卡某个数字是否分毫不差：合成图的字距/字号
        与真截图不同，PP-OCR 在 640px 宽的行里偶尔少读一位数字。这里要锁的是
        "跳过 det 也能拿到文本"这条链路，识别率由 `test_ocr_engine` 与真实截图负责。
        """
        im = _text_image(["手机 13900000000 联系人 张伟"], wh=(640, 60))
        text = E.recognize_line(_png(im)).replace(" ", "")
        self.assertTrue(text, "只识别通道读出了空串（会退回 1s 的 det 老路径）")
        self.assertIn("手机", text)
        self.assertIn("张伟", text)


class FakeEngine:
    """只有 `_pipeline` 需要的几个属性；用来钉"保序 / 并行 / 回退"。"""

    width_height_ratio = -1
    use_text_det = True
    min_height = 30
    use_angle_cls = False
    text_score = 0.5

    def __init__(self, n=10):
        self.n = n
        self.calls = []

    def text_detector(self, img):
        import numpy as np
        return np.zeros((self.n, 4, 2), dtype="float32"), 0.0

    def sorted_boxes(self, boxes):
        return boxes

    def get_crop_img_list(self, img, boxes):
        import numpy as np
        return [np.array([i]) for i in range(len(boxes))]

    def text_cls(self, crops):
        return crops, [], 0.0

    def text_recognizer(self, crops):
        self.calls.append(len(crops))
        return [("line%d" % int(c[0]), 0.99) for c in crops], 0.0

    def filter_boxes_rec_by_score(self, boxes, rec_res):
        return boxes, rec_res


class FakeEngineBroken(FakeEngine):
    """少了 `sorted_boxes`：`_pipeline` 必须返回 None 让上层回退。"""

    sorted_boxes = None


def _fake_img():
    import numpy as np
    return np.zeros((200, 160, 3), dtype="uint8")


class RecChunkTests(unittest.TestCase):
    def test_rec_chunks_preserves_order(self):
        import numpy as np
        eng = FakeEngine(10)
        out = E._rec_chunks(eng, [np.array([i]) for i in range(10)])
        self.assertEqual([t for t, _s in out], ["line%d" % i for i in range(10)])
        if E._REC_POOL_WORKERS > 1:
            self.assertEqual(sorted(eng.calls), sorted([5, 5]), "10 行应拆成 2 块并行")

    def test_short_list_goes_serial(self):
        import numpy as np
        eng = FakeEngine(4)
        out = E._rec_chunks(eng, [np.array([i]) for i in range(4)])
        self.assertEqual([t for t, _s in out], ["line0", "line1", "line2", "line3"])
        self.assertEqual(eng.calls, [4], "少于 8 行不拆块")

    def test_pipeline_returns_none_when_attrs_missing(self):
        self.assertIsNone(E._pipeline(FakeEngineBroken(3), _fake_img()))

    def test_pipeline_serializes_equal_score_filter(self):
        out = E._pipeline(FakeEngine(3), _fake_img())
        self.assertEqual(len(out), 3)
        self.assertEqual(out[0][1], "line0")
        self.assertEqual(float(out[0][2]), 0.99)

    def test_rec_chunks_timeout_raises_ocr_timeout_without_serial_fallback(self):
        """分块识别超时必须立即抛 REASON_TIMEOUT，绝不退回无超时串行重跑。"""
        import time
        from unittest import mock
        import numpy as np

        class SlowEngine(FakeEngine):
            def text_recognizer(self, crops):
                self.calls.append(len(crops))
                time.sleep(0.25)
                return super().text_recognizer(crops)

        eng = SlowEngine(10)
        crops = [np.array([i]) for i in range(10)]
        with mock.patch.object(E, "_REC_POOL_WORKERS", 2):
            with self.assertRaises(E.OcrError) as ctx:
                E._rec_chunks(eng, crops, deadline=time.monotonic() + 0.05)
        self.assertEqual(ctx.exception.reason, E.REASON_TIMEOUT)
        # 2 个并行分块各 5 行；不得出现第 3 次长度 10 的串行兜底调用。
        self.assertNotIn(10, eng.calls, "超时后不得触发全量串行重跑：%r" % eng.calls)


class RecognizeLineArrTests(unittest.TestCase):
    """ndarray 直传通道必须与「PNG 编码再解码」逐字一致（只少一圈编解码，不改判定）。"""

    def setUp(self):
        ok, why = E.available()
        if not ok:
            self.skipTest("OCR 运行时不可用：%s" % why)
        self.eng, _ = E._load_backend()

    def test_arr_channel_reads_same_text_as_bytes(self):
        import numpy as np
        from PIL import Image

        im = _text_image(2)
        buf = io.BytesIO()
        im.save(buf, "PNG")
        png = buf.getvalue()
        arr = np.ascontiguousarray(np.asarray(Image.open(io.BytesIO(png)).convert("RGB")))
        self.assertEqual(E.recognize_line(png), E.recognize_line_arr(arr))


if __name__ == "__main__":
    unittest.main()

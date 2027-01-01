"""det 白边（`_det_pad`）的契约锁（2027-01-01）。

主检测通道的白边**不能去**：16 尺寸×字号扫描里去掉白边会在多种分辨率下整行漏检
（800×600 漏 2 行、320×240 漏 1 行）；缩到 16px 同样会漏。所以本轮只给「复认慢通道」
（裁图本身就是 det 行框的近邻）开 `pad=0`，主检测路径保持 `_det_pad(img)` 不变。
这里锁：① `pad=0` 真的不扩图，默认仍按短边补；② `recognize` 把 `pad` 透传给 `detect`；
③ 慢通道 `_recognize_full` 必须带 `pad=0`（否则优化静默失效）。
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engine"))

from PIL import Image  # noqa: E402

import ocr_engine as E  # noqa: E402


class DetPadTests(unittest.TestCase):
    def test_run_padded_honors_explicit_zero_and_auto(self):
        img = Image.new("RGB", (200, 100), (255, 255, 255))
        seen = []

        def fake_run(engine, arr, deadline):
            seen.append((arr.shape[0], arr.shape[1]))
            return []

        with mock.patch.object(E, "_run_engine", side_effect=fake_run):
            E._run_padded(None, img, None, pad=0)
            E._run_padded(None, img, None)
        pad = E._det_pad(img)
        self.assertGreaterEqual(pad, E.DET_PAD_MIN)
        self.assertEqual(seen[0], (100, 200), "pad=0 不得扩图")
        self.assertEqual(seen[1], (100 + 2 * pad, 200 + 2 * pad),
                         "默认口径仍按短边补白边（主检测通道不能改）")

    def test_recognize_forwards_pad_to_detect(self):
        calls = []

        class _R(object):
            text = ""

        def fake_detect(*a, **kw):
            calls.append(kw)
            return _R()

        with mock.patch.object(E, "detect", side_effect=fake_detect):
            E.recognize(b"x", pad=0)
        self.assertEqual(calls[0].get("pad"), 0)

    def test_detect_signature_accepts_pad(self):
        import inspect
        self.assertIn("pad", inspect.signature(E.detect).parameters)
        self.assertIn("pad", inspect.signature(E._detect_impl).parameters)


class SlowChannelPadTests(unittest.TestCase):
    def test_recognize_full_requests_no_pad(self):
        import visual_redactor as vr

        seen = {}

        def fake_recognize(payload, deadline=None, pad=None):
            seen["pad"] = pad
            return "ok"

        with mock.patch.object(E, "available", return_value=(True, "")), \
             mock.patch.object(E, "recognize", side_effect=fake_recognize), \
             mock.patch.object(vr, "engine_pref", return_value="local"):
            out = vr._recognize_full(b"x")
        self.assertEqual(out, "ok")
        self.assertEqual(seen.get("pad"), 0,
                         "复认慢通道必须 pad=0（裁图已是行框近邻，补白边把 det 面积放大 4~6 倍）")


if __name__ == "__main__":
    unittest.main()

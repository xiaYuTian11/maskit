"""图片 OCR 预算自适应（长截图 503 事故回归）。

背景（2026-12-09 真机）：切到 astrlink 后端后，Pi 侧持续收到 503
`shield_mask_failed`，事件库里 `reason=mask_pipeline_failed, msg=vision:ocr_timeout`。
根因不是后端，而是**图片预算固定 60s**：

  · `ocr_engine._tile_ranges` 按 `TILE_HEIGHT=1600` 切长图，9600px 高的整屏截图
    要切 7 片；
  · 每片独立跑 det+rec，密集图单片实测 10.1s（见 `transparent._VISION_BUDGET_S`
    的注释与 `scripts/eval_ocr.py`）；
  · 7 × 10.1s = 70.7s > 60s → 必然 `ocr_timeout` → fail-closed 阻断 503。

契约（本文件锁定）：
1. 预算按**实际切片数**派生，短图仍是 60s（不多等）；
2. 长图按每片 12s 递增，硬上限 96s（引擎端到端 120s 的 80%）；
3. `_estimate_vision_tiles` 的估算必须与 `ocr_engine._tile_ranges` **逐项一致**
   （估少了 = 预算偏小 = 仍然超时；估多了 = 白等）；
4. 任何异常一律回落 1（等于旧行为），不得因预算估算失败把请求打死。
"""
import base64
import io
import sys
import unittest
from pathlib import Path

from PIL import Image

_ENGINE = Path(__file__).parent.parent / "engine"
if str(_ENGINE) not in sys.path:
    sys.path.insert(0, str(_ENGINE))

import ocr_engine as oe  # noqa: E402
import transparent as tr  # noqa: E402


def _data_url(w, h, fmt="PNG"):
    img = Image.new("RGB", (w, h), (255, 255, 255))
    buf = io.BytesIO()
    img.save(buf, fmt)
    return "data:image/%s;base64,%s" % (fmt.lower(), base64.b64encode(buf.getvalue()).decode())


def _req(*urls):
    return {
        "model": "m",
        "messages": [{
            "role": "user",
            "content": [{"type": "image_url", "image_url": {"url": u}} for u in urls],
        }],
    }


class VisionBudgetTests(unittest.TestCase):
    """预算派生规则。"""

    def test_short_image_keeps_legacy_budget(self):
        """短图（1 片）必须仍是 60s——不要为了长图把短图的等待时间也拉长。"""
        self.assertEqual(tr._vision_budget_for(1), tr._VISION_BUDGET_S)
        self.assertEqual(tr._vision_budget_for(1), 60.0)

    def test_budget_grows_with_tiles(self):
        """多片按每片 12s 递增（单片实测上限 10.1s + 20% 余量）。"""
        self.assertEqual(tr._vision_budget_for(3), 60.0 + 12.0 * 2)

    def test_budget_is_capped_below_engine_deadline(self):
        """硬上限 96s：不能吃满引擎 120s，否则图片刚跑完就撞引擎 deadline。"""
        for tiles in (7, 9, 16, 100):
            self.assertEqual(tr._vision_budget_for(tiles), tr._VISION_BUDGET_MAX_S)
        self.assertLess(tr._VISION_BUDGET_MAX_S, 120.0)

    def test_seven_tiles_no_longer_times_out(self):
        """事故复现：7 片 × 10.1s = 70.7s，旧 60s 必超，新预算必须盖住。"""
        budget = tr._vision_budget_for(7)
        self.assertGreater(budget, 70.7, "9600px 长图的预算必须盖住 7 片实测耗时")

    def test_unknown_tiles_falls_back_to_base(self):
        for bad in (None, "", "x", 0, -5):
            self.assertEqual(tr._vision_budget_for(bad), tr._VISION_BUDGET_S)


class EstimateTilesTests(unittest.TestCase):
    """预扫估算必须与 `ocr_engine._tile_ranges` 逐项一致。"""

    def _check(self, w, h):
        est = tr._estimate_vision_tiles(_req(_data_url(w, h)))
        actual = len(oe._tile_ranges(h)) if (h > oe.TILE_HEIGHT and h >= w) else 1
        self.assertEqual(est, actual, f"{w}x{h}: 预估 {est} != 实际 {actual}")

    def test_matches_tile_ranges_exactly(self):
        for w, h in ((1440, 1000), (1440, 1600), (1440, 2000),
                     (1440, 3200), (1440, 9600), (1440, 12800)):
            self._check(w, h)

    def test_wide_image_is_not_tiled(self):
        """宽>高时不切（与 `_tile_ranges` 的 `height >= width` 判据同口径）。"""
        self._check(3000, 2000)

    def test_multiple_images_sum_up(self):
        """多张图的预算是**总和**，不是最大值。"""
        est = tr._estimate_vision_tiles(_req(_data_url(1440, 3200), _data_url(1440, 3200)))
        self.assertEqual(est, 3 + 3)

    def test_no_image_returns_one(self):
        self.assertEqual(tr._estimate_vision_tiles({"messages": [{"role": "user", "content": "hi"}]}), 1)
        self.assertEqual(tr._estimate_vision_tiles({}), 1)
        self.assertEqual(tr._estimate_vision_tiles(None), 1)

    def test_text_data_url_is_not_counted(self):
        """文本类 data URL 不是图片，不能算进图片预算。"""
        req = {"messages": [{"role": "user", "content": [
            {"type": "text", "text": "data:text/plain;base64,aGVsbG8="}]}]}
        self.assertEqual(tr._estimate_vision_tiles(req), 1)

    def test_garbage_never_raises(self):
        """估算失败一律回落 1（等于旧行为），绝不能把请求打死。"""
        for bad in ({"messages": "x"}, {"a": [object()]}, [1, 2, 3], "str"):
            self.assertEqual(tr._estimate_vision_tiles(bad), 1)

    def test_prescan_is_bounded(self):
        """预扫有上限：不能让一个塞了 50 张图的请求把热路径拖住。"""
        urls = [_data_url(1440, 2000)] * (tr._VISION_PRESCAN_MAX + 10)
        est = tr._estimate_vision_tiles(_req(*urls))
        self.assertLessEqual(est, tr._VISION_PRESCAN_MAX * 2)


if __name__ == "__main__":
    unittest.main()

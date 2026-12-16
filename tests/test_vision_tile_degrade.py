"""图片按片降级（U1 / U2，2026-12-15）。

契约（DESIGN-masking-upgrade §U1/U2）：
  1. 长图逐片扫描，**单片失败只损失那一条带**，其余片照常精确打码；
  2. 失败条带必须真的被涂掉（像素零保留），且外扩一个 `TILE_OVERLAP`；
  3. 全片失败才升级为"彻底失败"：tile 模式给说明图（placeholder），不是黑块、
     也不是 503；
  4. `vision_cover_mode=block` 时必须能回退到旧的 503 行为（可回滚）。

这些用例不依赖真实 OCR 模型：`_run_padded` / `_call_detect_blocks` 都被替换，
判据全部落在"条带有没有被记下来、有没有被涂掉"上。
"""
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

_ENGINE = Path(__file__).parent.parent / 'engine'
if str(_ENGINE) not in sys.path:
    sys.path.insert(0, str(_ENGINE))

from PIL import Image  # noqa: E402

import ocr_engine as E  # noqa: E402
import visual_redactor as vr  # noqa: E402


def _png(w, h, color='white'):
    buf = io.BytesIO()
    Image.new('RGB', (w, h), color).save(buf, 'PNG')
    return buf.getvalue()


class _FakeEngine:
    """占位后端：真正的推理被 `_run_padded` 替身接管，它只需要不为 None。"""

    def __call__(self, *_a, **_k):      # pragma: no cover - 不应被调用
        raise AssertionError('fake engine should not be invoked')


class TileIsolationTests(unittest.TestCase):
    """`ocr_engine.detect(partial=True)` 的条带隔离语义。"""

    def setUp(self):
        self._saved = E._ENGINE
        E._ENGINE = _FakeEngine()

    def tearDown(self):
        E._ENGINE = self._saved
        E._WARMED[0] = False

    def _fail_calls(self, fail_indices, reason=E.REASON_TIMEOUT):
        """替身：第 N 次调用（0 基）抛 OcrError，其余返回一行文字。"""
        calls = {'n': 0}

        def fake(engine, img, deadline):
            idx = calls['n']
            calls['n'] += 1
            if idx in fail_indices:
                raise E.OcrError(reason)
            return [((5.0, 5.0, 60.0, 20.0), 'hello', 0.99)]

        return fake, calls

    def test_middle_tile_failure_is_isolated(self):
        """7 片里坏第 3 片：其余 6 片的文字仍要拿到，失败片单独记条带。"""
        # 1080x9600 → 7 片（步长 1480，1600 高）
        png = _png(1080, 9600)
        fake, calls = self._fail_calls({2})
        with mock.patch.object(E, '_run_padded', fake):
            res = E.detect(png, partial=True)
        self.assertEqual(res.tiles, 7)
        self.assertEqual(res.degraded_tiles, 1)
        self.assertEqual(res.failed, ((2960, 4560),))
        # 其余 6 片各贡献一个块
        self.assertEqual(len(res.blocks), 6)
        self.assertEqual(calls['n'], 7)

    def test_all_tiles_failed_raises(self):
        """全片失败 = 扫描本身失败，必须上抛（不是返回"什么都没扫但成功"）。"""
        png = _png(1080, 9600)
        fake, _calls = self._fail_calls(set(range(10)))
        with mock.patch.object(E, '_run_padded', fake):
            with self.assertRaises(E.OcrError) as ctx:
                E.detect(png, partial=True)
        self.assertEqual(ctx.exception.reason, E.REASON_TIMEOUT)

    def test_partial_off_keeps_legacy_fail_fast(self):
        """`partial=False` 时第一片失败就抛——老行为逐字节不变。"""
        png = _png(1080, 9600)
        fake, calls = self._fail_calls({1})
        with mock.patch.object(E, '_run_padded', fake):
            with self.assertRaises(E.OcrError):
                E.detect(png)
        self.assertEqual(calls['n'], 2)

    def test_tail_beyond_max_tiles_is_marked_failed(self):
        """超过 `MAX_TILES` 的尾部从来没被扫过，必须算失败条带（不能静默丢弃）。"""
        # 17 片以上的高度：1600 + 16*1480 = 25280，取 26000 让尾部露出来。
        # 800x26000 超过 16MP 像素闸，这里显式放宽（本用例只关心切片口径）。
        png = _png(800, 26000)
        fake, _calls = self._fail_calls(set())
        with mock.patch.object(E, '_run_padded', fake):
            res = E.detect(png, partial=True, max_pixels=32_000_000)
        self.assertTrue(res.failed, '尾部未覆盖区域必须进 failed')
        tail_start, tail_end = res.failed[-1]
        self.assertAlmostEqual(tail_end, 26000, delta=1)
        self.assertLessEqual(tail_start, 26000)

    def test_single_tile_image_unchanged(self):
        """短图（1 片）不受 partial 影响：正常返回、failed 为空。"""
        png = _png(400, 300)
        fake, calls = self._fail_calls(set())
        with mock.patch.object(E, '_run_padded', fake):
            res = E.detect(png, partial=True)
        self.assertEqual(res.tiles, 1)
        self.assertEqual(res.failed, ())
        self.assertEqual(calls['n'], 1)


def _argb(img, xy):
    return img.convert('RGB').getpixel(xy)


class BandPaintingTests(unittest.TestCase):
    """`visual_redactor` 把失败条带真正涂掉（不是只记个数字）。"""

    def setUp(self):
        self._saved_mode = vr.cover_mode()
        vr.configure(cover_mode='tile')
        vr.clear_cache()

    def tearDown(self):
        vr.configure(cover_mode=self._saved_mode)
        vr.clear_cache()

    def _run_with_failed_band(self, bands, size=(200, 600)):
        png = _png(size[0], size[1], 'blue')

        def fake_detect(image_bytes, **kw):
            self.assertTrue(kw.get('partial'), 'tile 模式必须以 partial 调用后端')
            return (), {'backend': 'local', 'orientation': 0, 'ms': 1.0,
                        'downscaled': False, 'low_conf': 0, 'tiles': 7,
                        'failed_tiles': [list(b) for b in bands],
                        'degraded_tiles': len(bands)}

        with mock.patch.object(vr, 'available', return_value=(True, '')), \
                mock.patch.object(vr, '_call_detect_blocks', fake_detect):
            with mock.patch.object(vr, 'engine_pref', return_value='local'):
                out = vr.redact_image_bytes(png, 'ext:tile', object(), use_cache=False)
        return out, png

    def test_failed_band_is_painted_others_untouched(self):
        out, _png_bytes = self._run_with_failed_band([(200, 260)])
        self.assertEqual(out['mode'], vr.MODE_REDACTED)
        self.assertEqual(out['stats'].get('degraded_tiles'), 1)
        img = Image.open(io.BytesIO(out['bytes']))
        # 条带中心被涂成填充色
        self.assertEqual(_argb(img, (100, 230)), vr._FILL)
        # 条带之外（含上扩 120px 之外的区域）仍是原色
        self.assertEqual(_argb(img, (100, 40)), (0, 0, 255))
        self.assertEqual(_argb(img, (100, 560)), (0, 0, 255))

    def test_band_is_expanded_by_overlap(self):
        """条带上下各外扩 `TILE_OVERLAP`：边界处的坐标抖动也要盖住。"""
        band = (200, 260)
        out, _raw = self._run_with_failed_band([band])
        img = Image.open(io.BytesIO(out['bytes']))
        self.assertEqual(_argb(img, (100, band[0] - 20)), vr._FILL)
        self.assertEqual(_argb(img, (100, band[1] + 20)), vr._FILL)
        self.assertEqual(_argb(img, (100, band[0] - 140)), (0, 0, 255))

    def test_adjacent_bands_merge(self):
        """相邻条带合并后 `degraded_tiles` 仍按真实失败片数上报。"""
        out, _raw = self._run_with_failed_band([(200, 260), (260, 320)])
        self.assertEqual(out['stats'].get('degraded_tiles'), 2)
        img = Image.open(io.BytesIO(out['bytes']))
        self.assertEqual(_argb(img, (100, 280)), vr._FILL)

    def test_decode_failure_becomes_placeholder(self):
        """解码失败 → 说明图（像素零保留），不是 503、也不是黑块。"""
        with mock.patch.object(vr, 'available', return_value=(True, '')):
            out = vr.redact_image_bytes(b'not-an-image', 'ext:bad', object(), use_cache=False)
        self.assertEqual(out['mode'], vr.MODE_REDACTED)
        self.assertTrue(out['stats'].get('placeholder'))
        self.assertTrue(out['bytes'])

    def test_block_mode_still_fails_closed(self):
        """回退档：block 模式必须返回 BLOCKED（可回滚到旧行为）。"""
        vr.configure(cover_mode='block')
        try:
            with mock.patch.object(vr, 'available', return_value=(True, '')):
                out = vr.redact_image_bytes(b'not-an-image', 'ext:bad', object(),
                                            use_cache=False)
        finally:
            vr.configure(cover_mode='tile')
        self.assertEqual(out['mode'], vr.MODE_BLOCKED)
        self.assertEqual(out['reason'], vr.BLOCK_DECODE)

    def test_cache_key_separates_modes(self):
        """同一张图在不同降级模式下不能命中同一份缓存，否则"策略没生效"。"""
        vr.configure(cover_mode='block')
        with mock.patch.object(vr, 'available', return_value=(True, '')):
            blocked = vr.redact_image_bytes(b'not-an-image', 'ext:bad', object())
        vr.configure(cover_mode='placeholder')
        with mock.patch.object(vr, 'available', return_value=(True, '')):
            redacted = vr.redact_image_bytes(b'not-an-image', 'ext:bad', object())
        self.assertEqual(blocked['mode'], vr.MODE_BLOCKED)
        self.assertEqual(redacted['mode'], vr.MODE_REDACTED)


class ModeNormalizationParityTests(unittest.TestCase):
    """面板与引擎两份归一化口径必须一致（跨进程无法共享函数）。"""

    def test_mode_values_agree(self):
        import panel as P
        import transparent as T
        for raw in (None, '', 'tile', 'whole', 'placeholder', 'block', 'TILE', 'bogus', 0):
            for legacy in (False, True):
                self.assertEqual(P._normalize_vision_cover_mode(raw, legacy),
                                 T._norm_vision_cover_mode(raw, legacy_whole=legacy),
                                 msg='mode %r legacy=%r' % (raw, legacy))

    def test_tile_timeout_agrees(self):
        import panel as P
        import transparent as T
        for raw in (None, '', 'x', 0, -1, 2, 15, 15.5, 59.94, 60, 61, 999, float('nan')):
            self.assertEqual(P._normalize_vision_tile_timeout(raw),
                             T._norm_vision_tile_timeout(raw),
                             msg='timeout %r' % (raw,))


if __name__ == '__main__':
    unittest.main()
"""多模态脱敏：图片 / Office 内嵌图 / PDF 页 / 代理链路的像素级打码。

## 形态与边界（2026-10-31 重构）

只有一件事：**把像素里的敏感文字涂掉，其余一切原样**。不做意图判断、不把图转文本、
不猜用户想干什么（这三点都是需求方明确定的，改动前先确认）。

## 坐标从哪来（这是整条链路的地基）

默认走**本地 det+rec OCR**（`engine/ocr_engine.py`，PP-OCR，进程内、零出网）：

- det 给**真框**（实测误差 3~8px），rec 给文字；
- 判定沿用项目已有的规则引擎（`transparent.mask()`），与文本链路同一套命中口径。

留一条 **HTTP 后端**做兼容（自建 OCR 服务 / 老部署）：它的坐标来自模型输出的
`<loc_*>` 标记，实测**标记合规率只有 50%**（`gemini-3.8-flash` 14 行只标 3 行、
还有丢 `loc_` 前缀的），因此 HTTP 路径必须带"标记覆盖率闸门 + 一次重试"，
不达标就阻断。两条后端的下游完全共用（都是 `Block` 列表 → `locator` → 涂色）。

## 打码粒度

**实体级**：只涂敏感子串那几个字符，不是整行。实测整行遮会把 `手机：` 标签也盖掉；
实体级只遮 3.59% 画面，表头/姓名/部门仍完整可读。定位精度靠三件事保证：

1. 东亚宽度加权把行框切开（CJK=2、ASCII=1）；
2. 左右 pad 0.35em（实测宽度加权会偏窄 3~18px，宁可多遮半字也不漏字）；
3. **裁图复认**：把框裁出来再识别一次，实体串必须完整落在框里；
   否则退整行框（计数 `vision_lines_masked`），再不行就阻断。

## 失败语义

扫不了 → `vision_cover_mode`（默认 tile：失败条带按条带涂 / 彻底失败换说明图）；定位不全
（`failed`>0）且 `allow_cover=True` → 只把**失败块外扩框**与已确认的框涂掉（2026-12-22 起
不再整图涂灰：一个边缘残字块失败曾让整张截图变纯灰）。
"""

import base64
import collections
import concurrent.futures
import hashlib
import io
import ipaddress
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

import locator as _locator

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

OCR_ENDPOINT_ENV = "MASKIT_OCR_ENDPOINT"
# OCR 服务的 Bearer 密钥。只走环境变量，不进 config.json、不进 /api/config、不进事件库。
OCR_API_KEY_ENV = "MASKIT_OCR_API_KEY"
OCR_MODEL_ENV = "MASKIT_OCR_MODEL"
# OCR 后端：auto（有本地引擎就用本地）/ local / http
OCR_ENGINE_ENV = "MASKIT_OCR_ENGINE"

_DEFAULT_OCR_ENDPOINT = "http://127.0.0.1:8082/v1/chat/completions"
_DEFAULT_OCR_MODEL = "xiaomi-ocr-0"
_OCR_TIMEOUT_S = 20.0
_OCR_TOTAL_BUDGET_S = 32.0
_OCR_MAX_TOKENS = 4096
_OCR_MAX_RESPONSE = 4 * 1024 * 1024

MODE_REDACTED = "REDACTED_IMAGE"
MODE_CLEAN = "CLEAN_IMAGE"
MODE_BLOCKED = "BLOCKED"

ST_CLEAN = "clean"
ST_MASKED = "masked"
# 定位不全的兜底遮盖（2026-12-22 起为**失败块级**遮盖；字符串保留历史名，兼容事件/统计）。
ST_COVER_UNLOCALIZED = "full_cover_unlocalized"
ST_COVER_UNSUPPORTED = "full_cover_unsupported"
ST_NOT_APPLICABLE = "not_applicable"
# 彻底放弃这张图：像素零保留，换一张"说明图"（不是黑块），让模型知道有图但看不到。
ST_PLACEHOLDER = "placeholder_omitted"

BLOCK_PILLOW_MISSING = "pillow_missing"
BLOCK_NOT_LOOPBACK = "ocr_not_loopback"
BLOCK_UNAVAILABLE = "ocr_unavailable"
BLOCK_RUNTIME_MISSING = "ocr_runtime_missing"
BLOCK_TIMEOUT = "ocr_timeout"
BLOCK_BUSY = "ocr_busy"
BLOCK_BAD_RESPONSE = "ocr_bad_response"
BLOCK_TRUNCATED = "ocr_truncated"
BLOCK_GEOMETRY = "geometry_unavailable"
BLOCK_DECODE = "image_decode_failed"
BLOCK_UNSUPPORTED = "unsupported_image_format"
BLOCK_TOO_LARGE = "image_too_large"
BLOCK_BUDGET = "ocr_budget_exhausted"
BLOCK_ENGINE_ERROR = "ocr_engine_error"
BLOCK_ANIMATED = "animated_image_unsupported"
BLOCK_METADATA = "image_metadata_unwritable"

_OK_STATUSES = frozenset({ST_CLEAN, ST_MASKED, ST_COVER_UNLOCALIZED,
                          ST_COVER_UNSUPPORTED, ST_PLACEHOLDER})

# 幂等缓存键要带上"这张图会被怎么降级"，否则同一张图在 tile 模式下的结果会被
# whole 模式的调用命中（反之亦然），降级策略看上去"没生效"。
_COVER_MODE_TILE = "tile"
_COVER_MODE_WHOLE = "whole"
_COVER_MODE_PLACEHOLDER = "placeholder"
_COVER_MODE_BLOCK = "block"
_COVER_MODES = frozenset({_COVER_MODE_TILE, _COVER_MODE_WHOLE,
                          _COVER_MODE_PLACEHOLDER, _COVER_MODE_BLOCK})

# 运行时配置（由 panel / transparent 在配置热重载时注入，见 configure）
_CONFIGURED_ENDPOINT = ""
_ALLOW_REMOTE = False
_ENGINE_PREF = "auto"
# 扫描本身失败时是否整图遮盖（默认关，语义见 `redact_image_bytes`）。
_COVER_ON_SCAN_FAIL = False
# 降级方式（2026-12-15 起）：tile 按片涂 / whole 整图涂 / placeholder 说明图 / block 阻断。
_COVER_MODE = _COVER_MODE_TILE
# 单片硬超时（秒）：None = 用 ocr_engine 的默认值（15s）。
_TILE_TIMEOUT_S = None

# 打码填充色：中性灰。不透明是有意的（半透明会把文字透出来），纯黑太刺眼。
_FILL = (128, 128, 128)

_SAVE_FORMATS = frozenset({"PNG", "JPEG", "WEBP", "BMP", "TIFF"})
_EXT_TO_FORMAT = {
    "png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "webp": "WEBP",
    "bmp": "BMP", "tif": "TIFF", "tiff": "TIFF",
}
RASTER_IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".tif", ".tiff")

# HTTP 后端专用：坐标标记解析（两种写法，见 parse_located_lines）
_LOC_RX = re.compile(r"<loc_(\d{1,6})><loc_(\d{1,6})><loc_(\d{1,6})><loc_(\d{1,6})>")
_LOC_RX_NAMED = re.compile(
    r"<loc_y1>\s*(\d{1,6})\s*<loc_x1>\s*(\d{1,6})\s*"
    r"<loc_y2>\s*(\d{1,6})\s*<loc_x2>\s*(\d{1,6})", re.I)
_LOC_TAG_LEFTOVER_RX = re.compile(r"</?loc_[a-z0-9]+>", re.I)

# HTTP 提示词：实测宽松版标记合规率只有 50%，严格版 3/3（两边模型都验过）。
_OCR_PROMPT = (
    "You are a strict OCR engine. Output every text block on its own line, in this exact form:\n"
    "<loc_y1><loc_x1><loc_y2><loc_x2>text\n"
    "Coordinates are integers 0-1000, normalized to image width/height, with the origin at "
    "the TOP-LEFT of the image; y grows downward and x grows rightward. "
    "The four numbers are y1,x1,y2,x2 (top, left, bottom, right).\n"
    "Never output a line without the four location tokens. If you cannot localize a block, "
    "use <loc_0><loc_0><loc_1000><loc_1000> for it instead of omitting it. "
    "Output only those lines, nothing else."
)

_DATA_URL_RX = re.compile(
    r"^data:([a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*)((?:;[^,]*)?),(.*)$",
    re.I | re.S,
)
_RASTER_MIMES = frozenset({
    "image/png", "image/jpeg", "image/jpg", "image/webp", "image/bmp",
    "image/tiff", "image/x-tiff",
})
_MIME_TO_EXT = {
    "image/png": "png", "image/jpeg": "jpg", "image/jpg": "jpg",
    "image/webp": "webp", "image/bmp": "bmp",
    "image/tiff": "tiff", "image/x-tiff": "tiff",
}
_FORMAT_TO_MIME = {
    "PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp",
    "BMP": "image/bmp", "TIFF": "image/tiff",
}
MAX_DATA_URL_IMAGE_BYTES = 8 * 1024 * 1024


# ---------------------------------------------------------------------------
# 专职视觉线程池：将多模态 OCR 与图像重绘从主脱敏线程隔离
# ---------------------------------------------------------------------------
_VISION_POOL_WORKERS = max(1, min(4, (os.cpu_count() or 2) // 2))
_VISION_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=_VISION_POOL_WORKERS, thread_name_prefix="maskit-vision")


# ---------------------------------------------------------------------------
# 图片脱敏缓存（LRU）：基于图片 sha256 避免多轮会话重复 OCR 推理
# ---------------------------------------------------------------------------
def _env_int(name, default, minimum):
    """环境变量里的整数：填错（空串 / 非数字 / 带单位）时回退默认值。

    2026-12-16：原先直接 `int(os.environ.get(...))`，用户把 `MASKIT_IMAGE_CACHE_MB`
    写成 `48M` 或留空就会在 **import 阶段**抛 ValueError —— 引擎起不来，而设置页里
    根本看不到这个变量（它只服务排障）。阈值类环境变量一律走这里。
    """
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, value)


_IMAGE_CACHE_MAX = _env_int("MASKIT_IMAGE_CACHE_SIZE", 128, 16)
# 字节预算：**条数上限挡不住内存**。128 条 × 一张 3MB 长截图 ≈ 384MB 常驻，
# 桌面端连开几天、看图多的用户会被慢慢吃满（LRU 只按条数淘汰，条目大小差异极大：
# 一张 5KB 图标与一张 3MB 长图算同等一条）。
_IMAGE_CACHE_BUDGET = _env_int("MASKIT_IMAGE_CACHE_MB", 48, 8) * 1024 * 1024
_IMAGE_CACHE = collections.OrderedDict()
_IMAGE_CACHE_BYTES = 0
_IMAGE_CACHE_LOCK = threading.Lock()


def _entry_bytes(res):
    """一条缓存占多少内存：只算打码后的图字节（`stats`/`reason` 是常量级小对象）。"""
    try:
        return len(res.get("bytes") or b"")
    except Exception:
        return 0


def _get_image_cache(key):
    with _IMAGE_CACHE_LOCK:
        if key in _IMAGE_CACHE:
            res = _IMAGE_CACHE.pop(key)
            _IMAGE_CACHE[key] = res
            out = dict(res)
            stats = dict(res.get("stats") or {})
            stats["cached"] = True
            out["stats"] = stats
            return out
    return None


def _put_image_cache(key, res):
    global _IMAGE_CACHE_BYTES
    if not isinstance(res, dict) or res.get("mode") not in (MODE_REDACTED, MODE_CLEAN):
        return
    with _IMAGE_CACHE_LOCK:
        old = _IMAGE_CACHE.pop(key, None)
        if old is not None:
            _IMAGE_CACHE_BYTES -= _entry_bytes(old)
        _IMAGE_CACHE[key] = res
        _IMAGE_CACHE_BYTES += _entry_bytes(res)
        # 两条淘汰线：条数（防小图把 LRU 挤满）与字节（防大图把内存吃光）。
        # 永远至少留一条——单张超大图也要能命中自己，否则等于关掉缓存。
        while len(_IMAGE_CACHE) > 1 and (
                len(_IMAGE_CACHE) > _IMAGE_CACHE_MAX or _IMAGE_CACHE_BYTES > _IMAGE_CACHE_BUDGET):
            _k, _v = _IMAGE_CACHE.popitem(last=False)
            _IMAGE_CACHE_BYTES -= _entry_bytes(_v)
        if _IMAGE_CACHE_BYTES < 0:                # 记账兜底：任何漏减都不能变负数
            _IMAGE_CACHE_BYTES = 0


def clear_cache():
    """清空图片脱敏缓存（配置变更或测试重置时调用）。"""
    global _IMAGE_CACHE_BYTES
    with _IMAGE_CACHE_LOCK:
        _IMAGE_CACHE.clear()
        _IMAGE_CACHE_BYTES = 0


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------

_TILE_TIMEOUT_S = None
_OCR_IDLE_RELEASE_S = 600


def configure(ocr_endpoint=None, allow_remote=None, engine=None,
              cover_on_scan_fail=None, cover_mode=None, tile_timeout_s=None,
              ocr_idle_release_s=None):
    """注入运行时配置（面板 / 引擎在配置热重载时调用）。

    本模块不自己读 config.json：它被两个进程（面板 / mitmdump）各自加载，
    路径与锁都不一样；让调用方把已归一化的值推进来，就不会有两份读盘逻辑慢慢漂开。
    """
    global _CONFIGURED_ENDPOINT, _ALLOW_REMOTE, _ENGINE_PREF, _COVER_ON_SCAN_FAIL, _COVER_MODE
    global _TILE_TIMEOUT_S, _OCR_IDLE_RELEASE_S
    clear_cache()
    if ocr_endpoint is not None:
        _CONFIGURED_ENDPOINT = str(ocr_endpoint or "").strip()
    if allow_remote is not None:
        _ALLOW_REMOTE = bool(allow_remote)
    if engine is not None:
        choice = str(engine or "").strip().lower()
        _ENGINE_PREF = choice if choice in ("auto", "local", "http") else "auto"
    if cover_on_scan_fail is not None:
        _COVER_ON_SCAN_FAIL = bool(cover_on_scan_fail)
    if cover_mode is not None:
        choice = str(cover_mode or "").strip().lower()
        _COVER_MODE = choice if choice in _COVER_MODES else _COVER_MODE_TILE
    elif _COVER_ON_SCAN_FAIL:
        # 兼容别名：老配置只有布尔开关时，true 等价于"整图涂"。
        _COVER_MODE = _COVER_MODE_WHOLE
    if tile_timeout_s is not None:
        try:
            value = float(tile_timeout_s)
        except (TypeError, ValueError):
            value = 0.0
        _TILE_TIMEOUT_S = value if value > 0 else None
    if ocr_idle_release_s is not None:
        try:
            _OCR_IDLE_RELEASE_S = max(0, min(86400, int(ocr_idle_release_s)))
        except (TypeError, ValueError):
            pass
        import sys as _sys
        _oe = _sys.modules.get("ocr_engine")
        if _oe is not None and hasattr(_oe, "set_idle_release_ttl"):
            try:
                _oe.set_idle_release_ttl(_OCR_IDLE_RELEASE_S)
            except Exception:
                pass


def configured_ocr_idle_release_s():
    """供 ocr_engine 首次懒加载时同步读取最新配置的空闲释放秒数。"""
    return _OCR_IDLE_RELEASE_S


def cover_on_scan_fail():
    """扫描失败时是否"整图遮盖"（等价于 `vision_cover_mode=whole`）。

    保留这个布尔出口是给旧调用点用的：它们只认"遮/不遮"两态。判据必须从
    `_COVER_MODE` 推出来，否则用户在配置里显式写 `tile` 而老的布尔项还是 true 时，
    两条线会给出相反答案（实际按 whole 跑，界面却显示 tile）。
    """
    return _COVER_MODE == _COVER_MODE_WHOLE


def cover_mode():
    """当前降级方式：tile / whole / placeholder / block。"""
    return _COVER_MODE


def effective_mode(cover_on_scan_fail=False):
    """综合全局配置与调用方参数，得到本次要用的降级方式。

    优先级：调用方显式要求"遮盖"（`cover_on_scan_fail=True`）> 全局配置。
    旧调用点仍只传布尔，这里保证它们拿到的是 `whole` 而不是随手变成 tile。
    """
    if cover_on_scan_fail:
        return _COVER_MODE_WHOLE
    mode = (_COVER_MODE or "").strip().lower()
    return mode if mode in _COVER_MODES else _COVER_MODE_BLOCK


def engine_pref():
    return (os.environ.get(OCR_ENGINE_ENV) or "").strip().lower() or _ENGINE_PREF


def ocr_endpoint():
    """(可用端点, 不可用原因)。环回永远允许；非环回需显式 `ocr_allow_remote`。"""
    url = ((os.environ.get(OCR_ENDPOINT_ENV) or "").strip()
           or _CONFIGURED_ENDPOINT
           or _DEFAULT_OCR_ENDPOINT)
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:
        return None, BLOCK_NOT_LOOPBACK
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None, BLOCK_NOT_LOOPBACK
    host = parsed.hostname.strip().lower()
    if host in ("localhost", "::1"):
        return url, ""
    try:
        if ipaddress.ip_address(host).is_loopback:
            return url, ""
    except ValueError:
        pass
    if _ALLOW_REMOTE:
        return url, ""
    return None, BLOCK_NOT_LOOPBACK


def _pil():
    try:
        from PIL import Image, ImageDraw  # noqa: F401
        return Image, ImageDraw
    except Exception:
        return None, None


def available():
    """(是否可用, 原因)。按后端偏好判定：local 看引擎、http 看端点。"""
    image, _draw = _pil()
    if image is None:
        return False, BLOCK_PILLOW_MISSING
    pref = engine_pref()
    if pref in ("auto", "local"):
        import ocr_engine
        ok, why = ocr_engine.available()
        if ok:
            return True, ""
        if pref == "local":
            return False, why or BLOCK_RUNTIME_MISSING
    if pref in ("auto", "http"):
        url, why = ocr_endpoint()
        if url:
            return True, ""
        return False, why or BLOCK_UNAVAILABLE
    return False, BLOCK_RUNTIME_MISSING


# ---------------------------------------------------------------------------
# 后端：本地 det+rec / HTTP（兼容）
# ---------------------------------------------------------------------------

def _blocks_local(image_bytes, deadline, *, max_pixels=None, max_bytes=None, max_tiles=None,
                  partial=False, tile_timeout_s=None):
    import ocr_engine
    kw = {}
    if max_pixels is not None:
        kw["max_pixels"] = max_pixels
    if max_bytes is not None:
        kw["max_bytes"] = max_bytes
    if max_tiles is not None:
        kw["max_tiles"] = max_tiles
    if partial:
        kw["partial"] = True
        if tile_timeout_s is not None:
            kw["tile_timeout_s"] = tile_timeout_s
    res = ocr_engine.detect(image_bytes, deadline=deadline, **kw)
    info = {"backend": "local", "orientation": res.orientation,
            "ms": res.ms, "downscaled": res.downscaled,
            "low_conf": len(res.low_conf),
            "tiles": int(getattr(res, "tiles", 1) or 1)}
    failed = tuple(getattr(res, "failed", ()) or ())
    if failed:
        # 这些条带的像素**没做过 OCR**。下游必须整条涂掉，不能只靠 locate 的结果——
        # 失败片里的敏感值从来没被识别出来过。
        info["failed_tiles"] = [list(r) for r in failed]
        info["degraded_tiles"] = len(failed)
    return res.blocks, info


def _ocr_model():
    return (os.environ.get(OCR_MODEL_ENV) or "").strip() or _DEFAULT_OCR_MODEL


def _ocr_headers():
    headers = {"Content-Type": "application/json"}
    key = (os.environ.get(OCR_API_KEY_ENV) or "").strip()
    if key:
        headers["Authorization"] = "Bearer " + key
    return headers


def _sniff_mime(raw):
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if raw[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if raw[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    if raw[:2] == b"BM":
        return "image/bmp"
    if raw[:4] in (b"II*\x00", b"MM\x00*"):
        return "image/tiff"
    return "application/octet-stream"


def query_local_ocr(image_bytes, timeout=None, max_tokens=None):
    """HTTP 后端：`(text, info)`。失败时 text 为 None，info["reason"] 是阻断原因。"""
    url, why = ocr_endpoint()
    if not url:
        return None, {"reason": why, "truncated": False}
    limit = _OCR_TIMEOUT_S if timeout is None else max(0.5, min(_OCR_TIMEOUT_S, timeout))
    budget_tokens = int(max_tokens or _OCR_MAX_TOKENS)
    b64 = base64.b64encode(image_bytes).decode("ascii")
    payload = {
        "model": _ocr_model(),
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": _OCR_PROMPT},
                {"type": "image_url",
                 "image_url": {"url": "data:%s;base64,%s" % (_sniff_mime(image_bytes), b64)}},
            ],
        }],
        "temperature": 0.0,
        "max_tokens": budget_tokens,
    }
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), headers=_ocr_headers())
    try:
        with urllib.request.urlopen(req, timeout=limit) as resp:
            raw = resp.read(_OCR_MAX_RESPONSE)
    except urllib.error.HTTPError as e:
        return None, {"reason": BLOCK_UNAVAILABLE, "truncated": False, "detail": "http %d" % e.code}
    except Exception as e:
        timeout_types = (TimeoutError,)
        try:
            import socket as _socket
            timeout_types = (_socket.timeout, TimeoutError)
        except Exception:
            pass
        reason = BLOCK_TIMEOUT if isinstance(e, timeout_types) else BLOCK_UNAVAILABLE
        return None, {"reason": reason, "truncated": False, "detail": type(e).__name__}
    try:
        data = json.loads(raw.decode("utf-8", "replace"))
        choice = (data.get("choices") or [{}])[0]
        content = (choice.get("message") or {}).get("content")
        if not isinstance(content, str):
            return None, {"reason": BLOCK_BAD_RESPONSE, "truncated": False}
        finish = str(choice.get("finish_reason") or "")
        used = (data.get("usage") or {}).get("completion_tokens")
        truncated = finish == "length" or (isinstance(used, int) and used >= budget_tokens)
        return content, {"reason": "", "truncated": truncated, "finish": finish}
    except Exception:
        return None, {"reason": BLOCK_BAD_RESPONSE, "truncated": False}


def _plain_text(ocr_text):
    """去掉坐标标记（两种写法都抹），行边界用换行保住。"""
    s = _LOC_RX.sub("\n", ocr_text or "")
    s = _LOC_RX_NAMED.sub("\n", s)
    return _LOC_TAG_LEFTOVER_RX.sub("", s).strip()


def _loc_matches(text):
    out = [(m.start(), m.end(), tuple(int(x) for x in m.groups()))
           for m in _LOC_RX.finditer(text)]
    if out:
        return out
    return [(m.start(), m.end(), tuple(int(x) for x in m.groups()))
            for m in _LOC_RX_NAMED.finditer(text)]


def parse_located_lines(ocr_text):
    """HTTP 后端：把 `<loc_*>` 标记解析成 `([(box, text)], localized)`。

    box 是 (y1, x1, y2, x2) 归一化 0~1000（实测顺序，见常量注释）。
    """
    text = ocr_text or ""
    marks = _loc_matches(text)
    if not marks:
        return [], False
    boxes = [(n[0], n[1], n[2], n[3]) for _s, _e, n in marks]
    head = text[:marks[0][0]].strip()
    tail = text[marks[-1][1]:].strip()
    suffix_style = bool(head) and not tail
    lines = []
    if suffix_style:
        prev_end = 0
        for (start, end, _n), box in zip(marks, boxes):
            chunk = text[prev_end:start].strip()
            if chunk:
                lines.append((box, chunk))
            prev_end = end
        if tail:
            if not lines:
                return [], False
            lines[-1] = (lines[-1][0], (lines[-1][1] + " " + tail).strip())
    else:
        for i, (start, end, _n) in enumerate(marks):
            stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
            chunk = text[end:stop].strip()
            if chunk:
                lines.append((boxes[i], chunk))
        if head:
            if not lines:
                return [], False
            lines[0] = (lines[0][0], (head + " " + lines[0][1]).strip())
    return lines, bool(lines)


def tag_coverage_ok(lines, ocr_text):
    """标记是否覆盖了**所有**文本行（HTTP 后端的必备闸门，见模块 docstring）。"""
    text_lines = [ln for ln in _plain_text(ocr_text).splitlines() if ln.strip()]
    if not text_lines:
        return True
    return len(lines) >= len(text_lines)


def _http_lines_to_blocks(text, img_w, img_h):
    lines, localized = parse_located_lines(text)
    if not localized or not tag_coverage_ok(lines, text):
        return []
    blocks = []
    for (y1, x1, y2, x2), chunk in lines:
        boxes = _locator_box_to_pixels(y1, x1, y2, x2, img_w, img_h)
        if boxes:
            blocks.append((boxes, chunk))
    return blocks


def _locator_box_to_pixels(y1, x1, y2, x2, width, height):
    x1, x2 = sorted((x1, x2))
    y1, y2 = sorted((y1, y2))
    biggest = max(x1, x2, y1, y2)
    scale = 1.0 if biggest <= 1000 else 0.0  # 0.0 = 已是像素
    if scale:
        px1, px2 = x1 * width / 1000.0, x2 * width / 1000.0
        py1, py2 = y1 * height / 1000.0, y2 * height / 1000.0
    else:
        px1, px2, py1, py2 = float(x1), float(x2), float(y1), float(y2)
    px1 = max(0.0, min(float(width), px1))
    px2 = max(0.0, min(float(width), px2))
    py1 = max(0.0, min(float(height), py1))
    py2 = max(0.0, min(float(height), py2))
    if px2 - px1 < 1 or py2 - py1 < 1:
        return None
    return (px1, py1, px2, py2)


def _blocks_http(image_bytes, deadline, max_tokens=None):
    text, info = query_local_ocr(image_bytes, timeout=None, max_tokens=max_tokens)
    if text is None:
        raise _Blocked(info.get("reason") or BLOCK_UNAVAILABLE)
    if info.get("truncated"):
        raise _Blocked(BLOCK_TRUNCATED)
    image, _draw = _pil()
    img = image.open(io.BytesIO(image_bytes))
    lines = _http_lines_to_blocks(text, *img.size)
    if not lines:
        # 标记不全 → 再试一次（HTTP 后端实测会偶发整篇不带标记）
        text2, info2 = query_local_ocr(image_bytes, timeout=None, max_tokens=max_tokens)
        if text2 and not info2.get("truncated"):
            lines = _http_lines_to_blocks(text2, *img.size)
        if not lines:
            raise _Blocked(BLOCK_GEOMETRY)
    import ocr_engine
    return tuple(ocr_engine.Block(quad=tuple(box), text=chunk, score=1.0)
                 for box, chunk in lines), {"backend": "http", "orientation": 0,
                                            "ms": 0.0, "downscaled": False, "low_conf": 0}


class _Blocked(Exception):
    def __init__(self, reason, detail=""):
        self.reason = str(reason or BLOCK_UNAVAILABLE)
        self.detail = str(detail or "")
        super().__init__(self.reason)


def _call_detect_blocks(image_bytes, *, deadline=None, max_tokens=None,
                        max_pixels=None, max_bytes=None, max_tiles=None,
                        partial=False, tile_timeout_s=None):
    """兼容测试对 `detect_blocks` 的三参桩函数：仅当目标签名接收时才透传离线大图限额。"""
    kw = {"deadline": deadline, "max_tokens": max_tokens}
    extra = (("max_pixels", max_pixels), ("max_bytes", max_bytes), ("max_tiles", max_tiles),
             ("partial", partial), ("tile_timeout_s", tile_timeout_s))
    if any(v is not None for _k, v in extra):
        import inspect
        try:
            params = inspect.signature(detect_blocks).parameters
            accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            for k, v in extra:
                if v is not None and (accepts_kw or k in params):
                    kw[k] = v
        except (TypeError, ValueError):
            pass
    return detect_blocks(image_bytes, **kw)


def detect_blocks(image_bytes, *, deadline=None, max_tokens=None,
                  max_pixels=None, max_bytes=None, max_tiles=None,
                  partial=False, tile_timeout_s=None):
    """按后端偏好产出 `(blocks, info)`。任何失败都抛 `_Blocked`。

    `partial=True` 只对本地后端有意义：单片失败不再整体失败，而是把失败条带
    放进 `info["failed_tiles"]`（HTTP 后端没有切片概念，忽略该参数）。
    """
    if deadline is not None and deadline - time.monotonic() <= 0:
        raise _Blocked(BLOCK_TIMEOUT)
    pref = engine_pref()
    import ocr_engine
    if pref in ("auto", "local"):
        def _local_detect_with_avail():
            ok, why = ocr_engine.available()
            if not ok:
                return None, why
            return _blocks_local(
                image_bytes, deadline,
                max_pixels=max_pixels, max_bytes=max_bytes, max_tiles=max_tiles,
                partial=partial, tile_timeout_s=tile_timeout_s,
            ), ""

        try:
            fut = _VISION_POOL.submit(_local_detect_with_avail)
            rem = (deadline - time.monotonic()) if deadline is not None else None
            timeout = max(0.001, rem) if rem is not None else None
            try:
                result, avail_why = fut.result(timeout=timeout)
            except concurrent.futures.TimeoutError:
                fut.cancel()
                raise _Blocked(BLOCK_TIMEOUT)
            if not avail_why:
                return result
            if pref == "local":
                raise _Blocked(avail_why or BLOCK_RUNTIME_MISSING)
        except ocr_engine.OcrError as e:
            raise _Blocked(e.reason, e.detail)
        except _Blocked:
            raise
        except Exception as e:
            raise _Blocked(BLOCK_ENGINE_ERROR, type(e).__name__)
    url, why = ocr_endpoint()
    if not url:
        raise _Blocked(why or BLOCK_UNAVAILABLE)
    return _blocks_http(image_bytes, deadline, max_tokens=max_tokens)


# ---------------------------------------------------------------------------
# 解码 / 编码 / 涂色
# ---------------------------------------------------------------------------

def _load_image(image_bytes):
    """`(img, why)`：解码 + 像素闸 + EXIF 摆正。元数据/帧数见 `_load_image_ex`。"""
    img, why, _meta, _frames = _load_image_ex(image_bytes)
    return img, why


def _load_image_ex(image_bytes, *, max_pixels=None):
    """`(img, why, 元数据, 帧数)`。元数据是 `_ImageMeta`（解码失败时为 None）。"""
    image, _draw = _pil()
    if image is None:
        return None, BLOCK_PILLOW_MISSING, None, 1
    try:
        img = image.open(io.BytesIO(image_bytes))
        # 与 ocr_engine 同一道像素闸，且在 load() 之前：这里是第二次解码（用于涂色），
        # 不判的话 HTTP 后端路径会绕过 OCR 引擎的检查。
        import ocr_engine
        limit_px = ocr_engine.MAX_PIXELS if max_pixels is None else int(max_pixels)
        w, h = img.size
        if w * h > limit_px:
            return None, BLOCK_TOO_LARGE, None, 1
        img.load()
        # 元数据要在摆正之前取：exif_transpose 返回新对象，`.info` 会被改写或丢弃。
        meta = _ImageMeta.read(img)
        frames = int(getattr(img, "n_frames", 1) or 1)
        # 与 ocr_engine._decode 同口径按 EXIF 摆正：OCR 的框是「摆正后」的坐标，
        # 这里不摆正就是把框画在躺着的像素上（实测 Orientation=6 的手机照片
        # 复认全失败 → 503 geometry_unavailable，等于手机拍的图一律传不了）。
        # 输出里方向标签会写成 1（见 _ImageMeta.save_kwargs），所以摆正后的像素就是用户看到的方向。
        from PIL import ImageOps
        fmt = img.format
        img = ImageOps.exif_transpose(img) or img
        if fmt and not getattr(img, "format", None):
            try:
                img.format = fmt   # 保住输出格式判定（exif_transpose 返回新对象）
            except Exception:
                pass
        return img, "", meta, frames
    except image.DecompressionBombError:
        return None, BLOCK_TOO_LARGE, None, 1
    except Exception:
        return None, BLOCK_DECODE, None, 1


# ---------------------------------------------------------------------------
# 图片元数据：只替换命中的文字，其余原样保留
# ---------------------------------------------------------------------------
#
# 为什么不整份剥掉：元数据是用户文件的一部分（作者、标题、拍摄参数、色彩配置），
# 打码只该动敏感值。曾经「命中就整份不带」会连 ICC 色彩配置一起丢，图片偏色。
# 口径与文字链路一致：命中的值换成占位符（可被还原），没命中的字节不动。

# info 里的非文字键：不扫、原样传给编码器（它们不含用户文字）。
_INFO_BINARY_KEYS = frozenset({
    "icc_profile", "exif", "dpi", "transparency", "gamma", "duration", "loop",
    "background", "interlace", "progressive", "progression", "jfif", "jfif_version",
    "jfif_unit", "jfif_density", "aspect", "adobe", "adobe_transform", "srgb",
    "chromaticity", "compression", "version", "extension", "disposal", "optimize",
})
# EXIF 里的文字标签（主 IFD）：描述/制造商/型号/软件/作者/版权/文档名 + Windows XP* 系列。
_EXIF_ASCII_TAGS = (0x010D, 0x010E, 0x010F, 0x0110, 0x0131, 0x013B, 0x8298)
_EXIF_XP_TAGS = (0x9C9B, 0x9C9C, 0x9C9D, 0x9C9E, 0x9C9F)       # UTF-16LE
_EXIF_SUBIFD = 0x8769
_EXIF_USER_COMMENT = 0x9286                                    # 8 字节编码前缀
_EXIF_SUB_ASCII_TAGS = (0xA430, 0xA431, 0xA433, 0xA434, 0xA435)  # 机主名/序列号/镜头
_EXIF_ORIENTATION = 0x0112
_META_MAX_TEXT = 64 * 1024


class _ImageMeta(object):
    """一张图的元数据快照：可扫的文字字段 + 编码时要原样带上的二进制字段。"""

    def __init__(self):
        self.text_info = {}       # info 里的文字键（PNG tEXt/iTXt、comment、XMP 等）
        self.exif = None          # PIL Exif 对象（含全部标签）
        self.binary_info = {}     # icc_profile / dpi 等
        self.oriented = False     # 是否已按 EXIF 摆正（输出时方向标签要置 1）
        self.hits = 0

    @classmethod
    def read(cls, img):
        meta = cls()
        try:
            for key, val in (img.info or {}).items():
                if key in _INFO_BINARY_KEYS:
                    if key != "exif":
                        meta.binary_info[key] = val
                    continue
                if isinstance(val, (str, bytes)):
                    meta.text_info[key] = val
        except Exception:
            pass
        try:
            exif = img.getexif()
            if len(exif):
                meta.exif = exif
                meta.oriented = exif.get(_EXIF_ORIENTATION, 1) not in (1, None)
        except Exception:
            meta.exif = None
        return meta

    # ---- 文字替换 ----

    @staticmethod
    def _sub(text, mask_fn):
        """`(新文字, 是否命中)`。判定异常上抛（由调用方阻断，绝不当没命中）。"""
        if not text or not text.strip() or len(text) > _META_MAX_TEXT:
            # 超长文字不是「不扫」而是「扫不完」：交给调用方按失败处理
            if text and len(text) > _META_MAX_TEXT:
                raise ValueError("metadata_text_too_long")
            return text, False
        out = mask_fn(text)
        return out, out != text

    def mask(self, mask_fn):
        """就地替换全部文字字段，返回命中数。"""
        hits = 0
        for key, val in list(self.text_info.items()):
            if isinstance(val, bytes):
                text = val.decode("utf-8", "replace")
                new, hit = self._sub(text, mask_fn)
                if hit:
                    self.text_info[key] = new.encode("utf-8")
            else:
                new, hit = self._sub(val, mask_fn)
                if hit:
                    self.text_info[key] = new
            hits += hit
        if self.exif is not None:
            hits += self._mask_exif(mask_fn)
        self.hits = hits
        return hits

    def _mask_exif(self, mask_fn):
        hits = 0
        exif = self.exif
        for tag in _EXIF_ASCII_TAGS:
            val = exif.get(tag)
            if isinstance(val, bytes):
                val = val.decode("utf-8", "replace")
            if isinstance(val, str):
                new, hit = self._sub(val.rstrip("\x00"), mask_fn)
                if hit:
                    exif[tag] = new
                    hits += 1
        for tag in _EXIF_XP_TAGS:
            val = exif.get(tag)
            if isinstance(val, (bytes, tuple)):
                raw = bytes(val)
                new, hit = self._sub(raw.decode("utf-16-le", "replace").rstrip("\x00"), mask_fn)
                if hit:
                    exif[tag] = new.encode("utf-16-le") + b"\x00\x00"
                    hits += 1
        try:
            sub = exif.get_ifd(_EXIF_SUBIFD)
        except Exception:
            sub = {}
        if sub:
            val = sub.get(_EXIF_USER_COMMENT)
            if isinstance(val, bytes) and len(val) > 8:
                prefix, body = val[:8], val[8:]
                enc = "utf-16-le" if prefix.startswith(b"UNICODE") else "utf-8"
                new, hit = self._sub(body.decode(enc, "replace").rstrip("\x00"), mask_fn)
                if hit:
                    sub[_EXIF_USER_COMMENT] = prefix + new.encode(enc)
                    hits += 1
            elif isinstance(val, str):
                new, hit = self._sub(val, mask_fn)
                if hit:
                    sub[_EXIF_USER_COMMENT] = new
                    hits += 1
            for tag in _EXIF_SUB_ASCII_TAGS:
                val = sub.get(tag)
                if isinstance(val, str):
                    new, hit = self._sub(val.rstrip("\x00"), mask_fn)
                    if hit:
                        sub[tag] = new
                        hits += 1
        return hits

    # ---- 编码 ----

    def save_kwargs(self, fmt):
        """给 `Image.save` 的元数据参数：原样带回（已替换的字段用新值）。"""
        kw = {}
        for key in ("icc_profile", "dpi"):
            if key in self.binary_info and fmt in ("PNG", "JPEG", "WEBP", "TIFF"):
                kw[key] = self.binary_info[key]
        if self.exif is not None and fmt in ("PNG", "JPEG", "WEBP", "TIFF"):
            if self.oriented:
                # 像素已摆正：标签还写 6 的话看图软件会再转一次（得到横躺的图）。
                self.exif[_EXIF_ORIENTATION] = 1
            # 序列化失败（厂商私有标签等）上抛：退回原 EXIF 可能带着没替换的敏感值，
            # 悄悄不带又等于删掉用户的元数据，两条都不对，交给调用方阻断。
            kw["exif"] = self.exif.tobytes()
        if fmt == "PNG" and self.text_info:
            from PIL import PngImagePlugin
            info = PngImagePlugin.PngInfo()
            for key, val in self.text_info.items():
                if key == "xmp" or key == "XML:com.adobe.xmp":
                    info.add_itxt("XML:com.adobe.xmp", val.decode("utf-8", "replace")
                                  if isinstance(val, bytes) else val)
                elif isinstance(val, bytes):
                    info.add_text(str(key), val.decode("utf-8", "replace"))
                else:
                    # 非 Latin-1 内容 PIL 会自动转 iTXt
                    info.add_text(str(key), val)
            kw["pnginfo"] = info
        elif fmt in ("JPEG", "WEBP"):
            for key in ("comment", "xmp"):
                if key in self.text_info:
                    val = self.text_info[key]
                    kw[key] = val.encode("utf-8") if isinstance(val, str) else val
        elif fmt == "GIF" and "comment" in self.text_info:
            kw["comment"] = self.text_info["comment"]
        return kw


def _encode(img, fmt, meta=None):
    """重新编码。`meta` 给了就把元数据（替换后）原样带回。"""
    buf = io.BytesIO()
    kw = meta.save_kwargs(fmt) if meta is not None else {}
    if fmt == "JPEG":
        if img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        img.save(buf, format="JPEG", quality=95, subsampling=0, **kw)
    else:
        img.save(buf, format=fmt, **kw)
    return buf.getvalue()


def _output_format(img, hint_name):
    fmt = str(getattr(img, "format", "") or "").upper()
    if fmt == "MPO":
        fmt = "JPEG"
    if fmt in _SAVE_FORMATS:
        return fmt
    ext = os.path.splitext(hint_name or "")[1].lower().lstrip(".")
    return _EXT_TO_FORMAT.get(ext, "PNG")


def _paint(img, rects):
    _image, ImageDraw = _pil()
    if ImageDraw is None:
        return False
    draw = ImageDraw.Draw(img)
    for rect in rects:
        draw.rectangle([rect[0], rect[1], max(rect[0], rect[2] - 1), max(rect[1], rect[3] - 1)],
                       fill=_FILL)
    return True


# ---------------------------------------------------------------------------
# 占位说明图（L3）：整张图彻底放弃时，给模型的不是黑块，而是一张写着
# "这张图被省略了"的图。
# ---------------------------------------------------------------------------
#
# 为什么不是黑块（2026-12-15 定案）：黑块在模型眼里就是"一张黑色的图"，它会
# 顺着上下文猜内容；而写明"图片已省略/无法扫描"的图，模型会直接说看不到。
# 为什么仍是图片而不是换成 text part：请求体里 part 的形状由各家协议决定，
# 临时换类型可能被上游判为非法请求；换成一张合法的小图对所有 provider 都安全。

_PLACEHOLDER_ZH = "图片已省略"
_PLACEHOLDER_EN = "IMAGE OMITTED"
_PLACEHOLDER_HINT_ZH = "本机无法完成安全扫描，请把图中文字直接粘贴过来"
_PLACEHOLDER_HINT_EN = "local safety scan did not finish"
_REASON_LABELS = {
    BLOCK_TIMEOUT: ("扫描超时", "scan timed out"),
    BLOCK_BUSY: ("扫描排队超时", "scan queue timed out"),
    BLOCK_TOO_LARGE: ("图片过大", "image too large"),
    BLOCK_DECODE: ("图片无法解码", "image decode failed"),
    BLOCK_ANIMATED: ("动图不支持", "animated image"),
    BLOCK_UNSUPPORTED: ("格式不支持", "unsupported format"),
    BLOCK_RUNTIME_MISSING: ("OCR 组件不可用", "OCR runtime missing"),
    BLOCK_UNAVAILABLE: ("OCR 服务不可用", "OCR service unavailable"),
    BLOCK_ENGINE_ERROR: ("OCR 引擎异常", "OCR engine error"),
    BLOCK_BAD_RESPONSE: ("OCR 返回异常", "OCR bad response"),
    BLOCK_BUDGET: ("扫描预算耗尽", "scan budget exhausted"),
}
_CJK_FONT_NAMES = (
    "msyh.ttc", "msyhbd.ttc", "simhei.ttf", "simsun.ttc", "Deng.ttf", "等线.ttf",
    "PingFang.ttc", "Hiragino Sans GB.ttc", "STHeiti Light.ttc",
    "NotoSansCJK-Regular.ttc", "NotoSansSC-Regular.otf", "wqy-zenhei.ttc",
    "SourceHanSansSC-Regular.otf",
)
_FONT_CACHE = {}


def _find_font(size):
    """找一个能显示中文的字体；找不到就退回 PIL 内置位图字体（英文仍可读）。"""
    key = int(size)
    if key in _FONT_CACHE:
        return _FONT_CACHE[key]
    font = None
    try:
        from PIL import ImageFont
        dirs = [os.path.join(os.environ.get("WINDIR") or "C:\\Windows", "Fonts"),
                "/usr/share/fonts", "/usr/local/share/fonts",
                "/System/Library/Fonts", "/System/Library/Fonts/Supplemental",
                os.path.expanduser("~/.fonts")]
        for name in _CJK_FONT_NAMES:
            for d in dirs:
                path = os.path.join(d, name)
                if os.path.isfile(path):
                    try:
                        font = ImageFont.truetype(path, key)
                        break
                    except Exception:
                        continue
            if font is not None:
                break
        if font is None:
            import glob
            for d in dirs:
                if not os.path.isdir(d):
                    continue
                for pattern in ("**/*.ttc", "**/*.ttf", "**/*.otf"):
                    for path in glob.iglob(os.path.join(d, pattern), recursive=True):
                        try:
                            font = ImageFont.truetype(path, key)
                            break
                        except Exception:
                            continue
                    if font is not None:
                        break
                if font is not None:
                    break
        if font is None:
            try:
                font = ImageFont.load_default(size=key)   # Pillow >= 10.1
            except Exception:
                font = ImageFont.load_default()
    except Exception:
        font = None
    _FONT_CACHE[key] = font
    return font


def _placeholder_image(width, height, reason):
    """按原图比例画一张说明图；画不出来返回 None（调用方退回阻断）。"""
    image, ImageDraw = _pil()
    if image is None or ImageDraw is None:
        return None
    try:
        w = int(width or 800)
        h = int(height or 600)
        if w <= 0 or h <= 0:
            w, h = 800, 600
        # 长截图别照原尺寸画（7 张 1600px 高的说明图纯属浪费带宽）
        limit = 1280
        if max(w, h) > limit:
            scale = limit / float(max(w, h))
            w, h = max(1, int(w * scale)), max(1, int(h * scale))
        w, h = max(240, w), max(140, h)
        img = image.new("RGB", (w, h), (244, 245, 247))
        draw = ImageDraw.Draw(img)
        draw.rectangle([0, 0, w - 1, h - 1], outline=(198, 202, 209), width=3)
        size = max(12, min(44, w // 20))
        font = _find_font(size)
        reason_zh, reason_en = _REASON_LABELS.get(reason, ("扫描未完成", "scan incomplete"))
        lines = [
            (u"%s（%s）" % (_PLACEHOLDER_ZH, reason_zh), size),
            (u"%s (%s)" % (_PLACEHOLDER_EN, reason_en), max(11, int(size * 0.8))),
            (u"", int(size * 0.4)),
            (_PLACEHOLDER_HINT_ZH, max(11, int(size * 0.62))),
            (_PLACEHOLDER_HINT_EN, max(10, int(size * 0.52))),
        ]
        # 先量总高再垂直居中
        heights = []
        for text, fsize in lines:
            f = font if fsize == size else _find_font(fsize)
            try:
                box = draw.textbbox((0, 0), text or " ", font=f)
                heights.append(box[3] - box[1] + max(4, fsize // 2))
            except Exception:
                heights.append(fsize + 6)
        total = sum(heights)
        y = max(8, (h - total) // 2)
        for (text, fsize), lh in zip(lines, heights):
            if text:
                f = font if fsize == size else _find_font(fsize)
                color = (60, 66, 76) if fsize >= size * 0.7 else (110, 116, 126)
                try:
                    box = draw.textbbox((0, 0), text, font=f)
                    tw = box[2] - box[0]
                except Exception:
                    tw = len(text) * fsize // 2
                draw.text((max(6, (w - tw) // 2), y), text, fill=color, font=f)
            y += lh
        return img
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 核心：一张图 → 打码后的图
# ---------------------------------------------------------------------------

def _scan_fail_result(reason, cover, image_bytes, sid, tr, *, hint_name="", extra=None,
                      mode=None):
    """扫描本身失败时的返回。`cover=True` 时尽力整图遮盖，否则阻断。

    为什么需要这一级（用户第一准则的延伸，2026-11-03）：OCR 未就绪、超时、图片太大、
    解码失败这些情况下，一个 503 会让用户整条对话卡死——而且客户端只报「请求失败」，
    用户根本不知道是本地网关拦的。遮成灰块至少让请求能跑完。

    为什么默认仍是阻断：遮盖整图 = 用户所有图片都变成灰块，相当于图片功能整体不可用；
    而且这种“不知道图里有什么”的遮盖对排查毫无帮助（日志里只有 reason 码）。
    两者都是不可用，区别是「哪个环节卡住」——所以做成开关，由用户按自己的场景选。

    `mode`（2026-12-15）：tile / whole / placeholder / block。`tile` 走到这里说明
    **所有片都失败了**，按"彻底失败"处理（默认给说明图，见 `_placeholder_image`）。
    遮盖也失败（Pillow 缺失等）→ 退回阻断（没有第三个选择）。
    """
    stats = dict(extra or {})
    where = str(mode or "").strip().lower()
    if where not in _COVER_MODES:
        where = _COVER_MODE_WHOLE if cover else _COVER_MODE_BLOCK
    if where == _COVER_MODE_TILE:
        # 走到这里说明 tile 模式已经没有"好片"可留了（全片失败 / 解码失败）：
        # 按"彻底失败"处理，给一张说明图，别让用户对着一张灰块猜。
        where = _COVER_MODE_PLACEHOLDER
    if where == _COVER_MODE_BLOCK:
        return {"mode": MODE_BLOCKED, "reason": reason, "stats": stats,
                "hit_count": 0, "bytes": b""}
    if where == _COVER_MODE_PLACEHOLDER:
        img, _why, _meta, _frames = _load_image_ex(image_bytes)
        width, height = img.size if img is not None else (1024, 640)
        # 损坏图（img is None）也要遵循调用方 hint_name：否则 data:image/jpeg;base64,<PNG字节>
        # 会直接触发 Anthropic 400（声明 MIME 与文件头魔数不符）。
        fmt = _output_format(img, hint_name)
        placeholder = _placeholder_image(width, height, reason)
        if placeholder is not None:
            # 元数据一律不带：扫描都没跑完，没资格假设里面的文字是干净的。
            return _encoded_or_block(placeholder, fmt, None, {
                "mode": MODE_REDACTED, "format": fmt, "hit_count": 1,
                "stats": dict(stats, covered=True, placeholder=True, cover_reason=reason),
                "reason": ""})
        # 说明图画不出来（无字体/无 Pillow 绘图能力）→ 退回整图涂，而不是直接失败。
        where = _COVER_MODE_WHOLE
    try:
        img, _why, _meta, _frames = _load_image_ex(image_bytes)
        if img is None:
            return {"mode": MODE_BLOCKED, "reason": reason, "stats": stats,
                    "hit_count": 0, "bytes": b""}
        fmt = _output_format(img, hint_name)
        img = img.convert("RGB")
        if not _paint(img, [(0, 0, img.size[0], img.size[1])]):
            return {"mode": MODE_BLOCKED, "reason": reason, "stats": stats,
                    "hit_count": 0, "bytes": b""}
        # 同样不带元数据：整张都盖了，还留着 EXIF/XMP 里的原文就是自相矛盾。
        out = _encoded_or_block(img, fmt, None, {
            "mode": MODE_REDACTED, "format": fmt, "hit_count": 1,
            "stats": dict(stats, covered=True, cover_reason=reason), "reason": ""})
        # `_encoded_or_block` 自己也可能阻断（元数据写不回去），照它返回
        return out
    except Exception:
        return {"mode": MODE_BLOCKED, "reason": reason, "stats": stats,
                "hit_count": 0, "bytes": b""}


def redact_image_bytes(image_bytes, sid, tr, *, deadline=None, hint_name="",
                       max_tokens=None, allow_cover=False, cover_on_scan_fail=False,
                       use_cache=True, max_pixels=None, max_bytes=None, max_tiles=None):
    """核心入口。优先查验 LRU 脱敏缓存，未命中则执行完整脱敏管线。"""
    if not image_bytes:
        return {"mode": MODE_BLOCKED, "reason": BLOCK_DECODE, "stats": {},
                "hit_count": 0, "bytes": b""}
    _hint_fmt = _EXT_TO_FORMAT.get(
        os.path.splitext(hint_name or "")[1].lower().lstrip("."), "")
    cache_key = (hashlib.sha256(image_bytes).hexdigest(), bool(allow_cover),
                 effective_mode(cover_on_scan_fail), _hint_fmt)
    if use_cache:
        cached = _get_image_cache(cache_key)
        if cached is not None:
            return cached

    res = _redact_image_bytes_uncached(image_bytes, sid, tr, deadline=deadline,
                                       hint_name=hint_name, max_tokens=max_tokens,
                                       allow_cover=allow_cover,
                                       cover_on_scan_fail=cover_on_scan_fail,
                                       max_pixels=max_pixels, max_bytes=max_bytes,
                                       max_tiles=max_tiles)
    if use_cache:
        _put_image_cache(cache_key, res)
    return res


def _redact_image_bytes_uncached(image_bytes, sid, tr, *, deadline=None, hint_name="",
                                 max_tokens=None, allow_cover=False, cover_on_scan_fail=False,
                                 max_pixels=None, max_bytes=None, max_tiles=None):
    """底层图像脱敏实现。返回 dict：

    - `mode`: `MODE_REDACTED` / `MODE_CLEAN` / `MODE_BLOCKED`
    - `bytes`: 新图（CLEAN 时为原字节，零触碰）
    - `format`: 输出格式
    - `hit_count`: 打码的实体数
    - `stats`: `{entities, verified, line_fallback, failed, low_conf, backend, orientation, ms}`
    - `reason`: BLOCKED 时的原因码

    `allow_cover`：定位失败（`failed`>0）时按**失败块外扩框**遮盖（并保留其它已确认框）
    而不是阻断；PDF 页与图片链路都开。`cover_scope` 在 stats 里标 `"blocks"`。
    `cover_on_scan_fail`：**扫描本身失败**（OCR 未就绪/超时/解码失败/太大/动图）时
    也整图遮盖。默认为 False：那种情况我们不知道图里有什么，遮盖整图等于把所有
    图片变成灰块，比阻断更糟（用户会以为图坏了）。需要“宁可看不到图也不要有失败
    请求”的用户可显式开启。
    `vision_cover_mode`（全局配置）：tile 时开启按片容错，失败片只涂条带。
    """
    mode = effective_mode(cover_on_scan_fail)
    ok, why = available()
    if not ok:
        return _scan_fail_result(why, cover_on_scan_fail, image_bytes, sid, tr,
                                 hint_name=hint_name, mode=mode)
    load_kw = {"max_pixels": max_pixels} if max_pixels is not None else {}
    img, decode_why, meta, frames = _load_image_ex(image_bytes, **load_kw)
    if img is None:
        return _scan_fail_result(decode_why, cover_on_scan_fail, image_bytes, sid, tr,
                                 hint_name=hint_name, mode=mode)
    if frames > 1:
        # 动图（GIF/WebP/APNG）：OCR 只看得到第一帧。实测敏感值只在第 2 帧时被判「干净」
        # 原样上行。逐帧扫描的代价与帧数线性、且这类图很少是业务截图，所以直接阻断。
        return _scan_fail_result(BLOCK_ANIMATED, cover_on_scan_fail, image_bytes, sid, tr,
                                 hint_name=hint_name, extra={"frames": frames}, mode=mode)
    if deadline is None:
        deadline = time.monotonic() + _OCR_TOTAL_BUDGET_S
    # 输出格式要在 convert 之前取：PIL 的 convert() 返回新对象，`.format` 会丢，
    # 之后就只能靠扩展名猜——JPEG 被写成 PNG 会让 Word/WPS 显示损坏图片。
    fmt_out = _output_format(img, hint_name)
    img = img.convert("RGB")

    try:
        blocks, info = _call_detect_blocks(
            image_bytes, deadline=deadline, max_tokens=max_tokens,
            max_pixels=max_pixels, max_bytes=max_bytes, max_tiles=max_tiles,
            # 按片容错只在 tile 模式开：其它模式保持"要么整体成功、要么整体降级"，
            # 免得用户以为关掉了分级降级，实际还在按片涂。
            partial=(mode == _COVER_MODE_TILE),
            tile_timeout_s=_TILE_TIMEOUT_S,
        )
    except _Blocked as e:
        return _scan_fail_result(e.reason, cover_on_scan_fail, image_bytes, sid, tr,
                                 hint_name=hint_name, mode=mode)

    img = img.convert("RGB") if img.mode not in ("RGB", "L") else img
    rects, locator_stats = _locator.locate(blocks, lambda t: _mask_text(tr, t, sid),
                                          img=img, recognize=_recognize, deadline=deadline,
                                          recognize_slow=_recognize_full,
                                          # 快通道直传 ndarray：省掉每实体一次的 PNG 往返
                                          recognize_arr=_recognize_arr)
    # 先铺后端信息（backend/orientation/ms/…），再叠加定位统计：
    # 两者都有 low_conf 这类同名键，**定位统计必须赢**（它才是"本次没被采纳的块"）。
    stats = dict(info)
    stats.update(locator_stats)
    # 失败条带：这些像素没做过 OCR，必须整条涂掉。它优先于 locate 的结果——
    # 定位只能覆盖"识别出来的块"，覆盖不到"根本没扫的片"。
    failed_bands = []
    for band in (info.get("failed_tiles") or []):
        try:
            y0, y1 = float(band[0]), float(band[1])
        except (TypeError, IndexError, ValueError):
            continue
        if y1 > y0:
            failed_bands.append((0, y0, img.size[0], y1))
    if failed_bands:
        failed_bands = _expand_bands(failed_bands, img.size[1])

    # 元数据里的文字先替换（与像素是否命中无关）：只换命中的值，其余原样带回。
    # 判定异常 → 阻断（与像素判定同口径：不确定有没有就不放行）。
    meta_hits = 0
    if meta is not None:
        try:
            meta_hits = meta.mask(lambda t: _mask_text(tr, t, sid))
        except Exception:
            return {"mode": MODE_BLOCKED, "reason": BLOCK_METADATA, "stats": stats,
                    "hit_count": 0, "bytes": b""}
    if meta_hits:
        stats["metadata_masked"] = meta_hits

    if stats.get("failed"):
        if not allow_cover:
            return {"mode": MODE_BLOCKED, "reason": BLOCK_GEOMETRY, "stats": stats,
                    "hit_count": 0, "bytes": b""}
        # 定位失败兜底：**只涂失败块（locator 已按 FAILED_COVER_PAD_EM 外扩）+ 已确认的框**，
        # 不再整图涂灰。
        #
        # 为什么不整图（2026-12-22 真机事故）：一张 2000×1099 的指标树截图，只因左边缘一个
        # 被裁掉半个字的镇名块复认失败（OCR 读成 `E峰山镇`），整图被涂成 (128,128,128)
        # 纯灰——模型只看到“白板”，其余 3 处命中与所有正常内容一起归零。定位失败不等于
        # “整张图都不能用”：失败块本身仍要 100% 遮住（外扩框保证该块像素零保留），
        # 但其余区域照常可用。粒度原则与按片降级（U1）一致：能按块就不按图。
        #
        # `covered` 继续记（事件 `vision_covered` 能区分“兜底遮盖”与“精确打码”），
        # `cover_scope` 标出这次只遮了块。判定本身抛异常（MaskFailed）时 locator 也会
        # 返回该块的外扩框——所有块都失败时等价于整图文本区域全遮。
        if not rects:      # 防御：理论上 failed 必带兜底框；真没有就退回整图遮盖，绝不放行
            _paint(img, [(0, 0, img.size[0], img.size[1])])
            return _encoded_or_block(img, fmt_out, meta, {
                "mode": MODE_REDACTED, "format": fmt_out,
                "hit_count": stats.get("entities") or 1,
                "stats": dict(stats, covered=True, cover_scope="image"), "reason": ""})
        stats["covered"] = True
        stats["cover_scope"] = "blocks"

    if failed_bands:
        # 失败片只涂条带：其余片照常精确打码。这样 7 片长图坏 1 片，仍有 6 片可用，
        # 而不是整张作废（2026-12-15 定案，见 DESIGN-masking-upgrade §U1）。
        stats["degraded_tiles"] = int(info.get("degraded_tiles") or len(failed_bands))
        stats["covered"] = True

    if not rects and not failed_bands:
        if meta_hits:
            # 像素干净、元数据命中：像素不动，只换元数据里的那几个值。
            return _encoded_or_block(img, fmt_out, meta, {
                "mode": MODE_REDACTED, "format": fmt_out, "hit_count": meta_hits,
                "stats": stats, "reason": "", "items": ()})
        # 一个字都没命中：原字节返回（零触碰）
        return {"mode": MODE_CLEAN, "bytes": image_bytes, "format": "", "hit_count": 0,
                "stats": stats, "reason": "", "truncated": False}

    fmt = fmt_out
    paint_rects = [r.quad for r in rects] + list(failed_bands)
    if not _paint(img, paint_rects):
        return {"mode": MODE_BLOCKED, "reason": BLOCK_GEOMETRY, "stats": stats,
                "hit_count": 0, "bytes": b""}
    return _encoded_or_block(img, fmt, meta, {
        "mode": MODE_REDACTED, "format": fmt,
        "hit_count": len(rects) + meta_hits + len(failed_bands),
        "stats": stats, "reason": "",
        "items": tuple({"quad": r.quad, "span": r.charspan, "label": r.label,
                        "verified": r.verified, "fallback": r.fallback} for r in rects)})


def _expand_bands(bands, height):
    """把失败条带上下各外扩一个切片重叠量，再合并相交条带。

    为什么外扩：切片重叠（`TILE_OVERLAP`=120px）是"两片都扫同一段"的保证；某片失败时，
    这条保证就断了。外扩一个重叠量能盖住边界处的坐标抖动（框可能偏 1~8px），
    代价是多遮 120px —— 少遮一行的风险远大于多遮一行。
    """
    try:
        import ocr_engine as _oe
        pad = int(getattr(_oe, "TILE_OVERLAP", 120) or 0)
    except Exception:
        pad = 120
    spans = []
    for band in bands:
        try:
            x0, y0, x1, y1 = (float(band[0]), float(band[1]), float(band[2]), float(band[3]))
        except (TypeError, IndexError, ValueError):
            continue
        spans.append([x0, max(0.0, y0 - pad), x1, min(float(height), y1 + pad)])
    spans.sort(key=lambda b: b[1])
    merged = []
    for span in spans:
        if merged and span[1] <= merged[-1][3]:
            merged[-1][3] = max(merged[-1][3], span[3])
            merged[-1][0] = min(merged[-1][0], span[0])
            merged[-1][2] = max(merged[-1][2], span[2])
        else:
            merged.append(span)
    return [tuple(s) for s in merged]


def _encoded_or_block(img, fmt, meta, result):
    """带元数据编码；元数据写不回去时阻断（既不带原值、也不悄悄丢掉用户的元数据）。"""
    try:
        data = _encode(img, fmt, meta)
    except Exception:
        return {"mode": MODE_BLOCKED, "reason": BLOCK_METADATA,
                "stats": result.get("stats") or {}, "hit_count": 0, "bytes": b""}
    result["bytes"] = data
    return result


# 长数字串：OCR 常把空格吃掉（实测 `row00<号码>note-00` 粘连成一个串 →
# `row0013800138000note-00`），于是 `(?<!\d)` 这条边界失效、手机号规则不再命中——
# 那是**真漏遮**。所以对 OCR 文本补一道"数字串复判"：
#   ① 整段串先试一次（多数情况直接命中）；
#   ② 不命中就滑动窗口试 18/15/11 位（手机号/身份证就藏在前缀数字后面）；
#   ③ 窗口命中 → **把整段串替换成该窗口的占位符**（宁可多遮几个字符，也不留半截）。
# 引擎认不出的串（如 `20261031120000` 时间戳）保持原样，不制造误伤。
_DIGIT_RUN_RX = re.compile(r"\d{11,}")
_DIGIT_WINDOWS = (18, 15, 11)


def _mask_digit_run(run, mask_fn, sid):
    """返回该数字串的占位符（整段替换），或 None（引擎认为不敏感）。"""
    # 判定异常**上抛**（→ MaskFailed → 阻断）：静默保留原串就是放行未判定的号码。
    masked = mask_fn(run, sid)
    if masked != run:
        return masked
    for size in _DIGIT_WINDOWS:
        if size > len(run):
            continue
        for i in range(0, len(run) - size + 1):
            window = run[i:i + size]
            masked = mask_fn(window, sid)
            if masked != window:
                return masked
    return None


def _mask_text(tr, text, sid):
    """用项目已有的规则引擎判定（与文本链路同源）+ 数字串边界补偿。"""
    mask_fn = tr.mask if hasattr(tr, "mask") else tr.mask_body
    out = mask_fn(text, sid)
    if not _DIGIT_RUN_RX.search(out):
        return out

    def repl(m):
        replaced = _mask_digit_run(m.group(0), mask_fn, sid)
        return replaced if replaced else m.group(0)

    return _DIGIT_RUN_RX.sub(repl, out)


def _recognize(payload, deadline=None):
    """裁图复认的**快通道**：只跑识别头（跳过 det），读空才退回完整 det+rec。

    为什么优先 `recognize_line`：复认的输入本来就是一行（`locator._crop_png` 裁好并贴白底），
    再跑一遍 det 是纯浪费——而且 det 会把 772×29 的小图按"短边补到 736"放大到 6620×736，
    一次 0.3~1s（2026-12-15 实测 1027ms），一张截图 10 个实体就多 3~10s。
    只识别通道实测 11~37ms。

    ⚠️ 快通道会读错字（实测 11 位手机号会少读一位）。所以"读出来的文本里
    没有这个实体"**不能**直接判失败：`locator.verify_rect` 会拿 `_recognize_full`
    再问一次，只有慢通道也不含该实体才算框不住。
    """
    import ocr_engine
    ok, _why = ocr_engine.available()
    if ok and engine_pref() in ("auto", "local"):
        try:
            text = ocr_engine.recognize_line(payload, deadline=deadline)
        except Exception:
            text = ""
        if text:
            return text
        # rec 读空（裁图过矮/内容被切）：退回完整 det+rec，宁可慢也不要误判"框不住"
        return ocr_engine.recognize(payload, deadline=deadline)
    text, info = query_local_ocr(payload, timeout=None)
    if text is None:
        raise _Blocked(info.get("reason") or BLOCK_UNAVAILABLE)
    return _plain_text(text)


def _recognize_arr(arr, deadline=None):
    """裁图复认快通道的 **ndarray 版**（`locator._crop_arr` 直传，跳过 PNG 往返）。

    与 `_recognize` 的差别只有两处：
    1. 直接吃 RGB ndarray，省掉「PIL 裁图 → PNG 编码 → PNG 解码」一圈（实测
       0.6~1.0ms/次；一张 33 实体的图要跑几十次）。
    2. 读空时**不再内联退回完整 det+rec** —— `verify_rect` 的慢通道本来就会对
       同一个裁图再问一次，内联退回等于同一张图跑两遍完整识别（实测 30~60ms/次）。
    远端 OCR（`query_local_ocr`）只收图片字节，那条路径退回 `_recognize`。
    """
    import ocr_engine
    ok, _why = ocr_engine.available()
    if ok and engine_pref() in ("auto", "local"):
        try:
            return ocr_engine.recognize_line_arr(arr, deadline=deadline)
        except Exception:
            return ""
    from PIL import Image
    buf = io.BytesIO()
    Image.fromarray(arr).save(buf, "PNG")
    return _recognize(buf.getvalue(), deadline=deadline)


def _recognize_full(payload, deadline=None):
    """完整 det+rec 复认（慢通道，85ms/次）。

    只在快通道读出来的文本**不含**待校验实体时才被调用（见 `locator.verify_rect`）：
    快通道把 11 位号码读成 10 位是实测存在的，不能只用快通道判"框不住"。
    """
    import ocr_engine
    ok, _why = ocr_engine.available()
    if ok and engine_pref() in ("auto", "local"):
        # pad=0：慢通道的裁图已经是 det 行框的近邻，再补白边只会把 det 输入面积
        # 放大 4~6 倍；16 组合实测 verified 数量不降、深底图反而多 3 组过验（见
        # ocr_engine.recognize 的说明）。主检测通道（detect）仍用默认白边。
        return ocr_engine.recognize(payload, deadline=deadline, pad=0)
    text, info = query_local_ocr(payload, timeout=None)
    if text is None:
        raise _Blocked(info.get("reason") or BLOCK_UNAVAILABLE)
    return _plain_text(text)


# ---------------------------------------------------------------------------
# 对外三种载体：独立图片 / 内嵌图 / data URL
# ---------------------------------------------------------------------------

def process_image_multimodal(image_bytes, sid, tr, deadline=None, max_tokens=None,
                            allow_cover=True, cover_on_scan_fail=False):
    """独立图片（上传/截图/图片消息）。

    `allow_cover=True`（默认，2026-11-03 改）：**定位失败**（已判定敏感、但框不准）
    时只把失败块外扩遮盖（2026-12-22 起：不再整图涂灰，其余区域照常可用），
    不会让用户整条对话卡死。深色背景截图（终端/IDE 深色主题）的 OCR 复认不稳定，
    旧行为是每次遇到就 503，实测 6 分钟内 14 次。

    `cover_on_scan_fail`：**扫描本身失败**（OCR 缺失/超时/解码失败）时也遮盖。
    默认 False——那类情况不知道图里有什么，遮成灰块等于图片功能整体不可用，
    且对排查无帮助；由用户通过配置显式开启。
    """
    return redact_image_bytes(image_bytes, sid, tr, deadline=deadline,
                              max_tokens=max_tokens, allow_cover=allow_cover,
                              cover_on_scan_fail=cover_on_scan_fail)


def mask_embedded_image_bytes(image_bytes, sid, tr, deadline=None, hint_name=""):
    """Office 内嵌媒体：`(新字节, 命中数, 状态)`。

    与独立图片同一条链路；差别只有失败语义：载体本身不支持（矢量图/损坏图）
    仍然换**占位图**（像素零保留、文档结构不坏），而"有敏感内容但定位失败"一律阻断。
    """
    ext = os.path.splitext(hint_name or "")[1].lower()
    if ext and ext not in RASTER_IMAGE_EXTS:
        image, _draw = _pil()
        if image is None:
            return image_bytes, 0, BLOCK_PILLOW_MISSING
        placeholder = image.new("RGB", (480, 320), _FILL)
        buf = io.BytesIO()
        placeholder.save(buf, "PNG")
        return buf.getvalue(), 1, ST_COVER_UNSUPPORTED

    res = redact_image_bytes(image_bytes, sid, tr, deadline=deadline, hint_name=hint_name)
    mode = res.get("mode")
    if mode == MODE_BLOCKED:
        return image_bytes, 0, res.get("reason") or BLOCK_GEOMETRY
    if mode == MODE_CLEAN:
        return image_bytes, 0, ST_CLEAN
    stats = res.get("stats") or {}
    if stats.get("placeholder"):
        status = ST_PLACEHOLDER
    elif stats.get("covered"):
        status = ST_COVER_UNLOCALIZED
    else:
        status = ST_MASKED
    return res.get("bytes") or image_bytes, int(res.get("hit_count") or 1), status


def mask_data_url(value, sid, tr, deadline=None, max_bytes=None, stats_out=None,
                  allow_cover=True, cover_on_scan_fail=False):
    """`data:image/...;base64,` 里的像素脱敏（代理链路 / 扩展链路共用）。

    返回 `(新值, 命中数, 状态)`；状态见模块常量。非图片载体返回 `ST_NOT_APPLICABLE`，
    调用方保持原有豁免逻辑。

    `allow_cover` / `cover_on_scan_fail` 语义见 `redact_image_bytes`：前者默认开
    （定位失败→失败块外扩遮盖，不让对话卡死），后者默认关（扫描失败仍阻断）。
    """
    if not isinstance(value, str):
        return value, 0, ST_NOT_APPLICABLE
    m = _DATA_URL_RX.match(value)
    if not m:
        return value, 0, ST_NOT_APPLICABLE
    mime = m.group(1).lower()
    params = (m.group(2) or "").lower()
    payload = m.group(3) or ""
    if "base64" not in params:
        return value, 0, ST_NOT_APPLICABLE
    if not mime.startswith("image/"):
        return value, 0, ST_NOT_APPLICABLE
    if mime not in _RASTER_MIMES:
        return value, 0, BLOCK_UNSUPPORTED
    limit = MAX_DATA_URL_IMAGE_BYTES if max_bytes is None else max(1024, int(max_bytes))
    if len(payload) * 3 // 4 > limit:
        return value, 0, BLOCK_TOO_LARGE
    try:
        raw = base64.b64decode(payload, validate=False)
    except Exception:
        return value, 0, BLOCK_DECODE
    if len(raw) > limit:
        return value, 0, BLOCK_TOO_LARGE

    _hint = ("image." + _MIME_TO_EXT[mime]) if mime in _MIME_TO_EXT else ""
    res = redact_image_bytes(raw, sid, tr, deadline=deadline, hint_name=_hint,
                             allow_cover=allow_cover,
                             cover_on_scan_fail=cover_on_scan_fail)
    mode = res.get("mode")
    if mode == MODE_BLOCKED:
        return value, 0, res.get("reason") or BLOCK_GEOMETRY
    if mode == MODE_CLEAN:
        return value, 0, ST_CLEAN
    out = res.get("bytes") or b""
    if not out:
        return value, 0, BLOCK_DECODE
    if stats_out is not None:
        # 把定位统计（自校验/退整行）带给调用方：代理链路的 "已遮但退成整行" 必须在
        # 事件里看得见，否则用户只看到"日志里一个数字"。
        stats_out.update(res.get("stats") or {})
    # 兜底遮盖也走这个出口：命中数至少 1，状态标为 COVER，让日志/统计区分
    # “精确打码”与“图里确实有敏感内容但定位不全”（2026-12-22 起只遮失败块）。
    _stats = res.get("stats") or {}
    if _stats.get("placeholder"):
        _status = ST_PLACEHOLDER
    elif _stats.get("covered"):
        _status = ST_COVER_UNLOCALIZED
    else:
        _status = ST_MASKED
    out_mime = _FORMAT_TO_MIME.get(str(res.get("format") or "").upper(), mime)
    return "data:%s;base64,%s" % (out_mime, base64.b64encode(out).decode("ascii")), \
        int(res.get("hit_count") or 1), _status


def is_ok_status(status):
    return status in _OK_STATUSES


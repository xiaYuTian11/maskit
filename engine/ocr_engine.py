"""本地 OCR 引擎（det + rec，进程内，零出网）。

## 为什么是 det+rec，而不是"让视觉模型报坐标"

2026-10-31 受控实测（真值 y=50/200/350）：

| 来源 | 返回 | 判定 |
|---|---|---|
| 网关上的 `OCR` / `xiaomi-ocr-0`（聊天包装） | y=190/390/590（等步长）、或 100/200/300 | **按行号编造**，不是检测 |
| PaddleOCR `<\\|det\\|>` 原生 token | `\\| \\| \\| \\|` | 网关吞掉了 det token |
| **本模块（PP-OCR det+rec）** | y=56/205/357 | 真检测，误差 3~8px |

坐标不可信 → 打码只有两条死路：框错（漏遮）或整图变灰（废图）。所以坐标必须来自
检测头，文字来自识别头，判定交给项目已有的规则引擎（`transparent.mask()`）。

## 设计要点（每条都有实测依据）

1. **方向兜底**：实测 0/180/270 可读、**90° 严重降级**（cls 只纠 180°）。所以 0° 先跑，
   只在"结果为空/过短/全低分"时才试 90/180/270，取文本量最大者。正常图不付 4× 代价。
2. **降采样**：8.6MP（4K 截图）实测 4.9s，降到 1600px 宽约 1s。超过 4MP 才降，
   且**框必须映射回原图坐标**（否则打码会飘）。
3. **少量 worker + 有界等待**：后端 `intra_op=1`，每个 worker 只占 1 核。2026-11 压测
   （12 核，20 并发×20 张）：2 worker 墙钟 9.1s、4 worker 6.2s，无一失败；再多收益递减且
   抢面板/代理链路的 CPU。worker 数取 `min(4, cpu//2)`，至少 1。排队超过
   `QUEUE_WAIT_S` 就 `ocr_busy` 阻断（实测 ≤20 并发 0 失败，50 并发约半数 busy）。
4. **低分块不参与判定但计数**：`MIN_SCORE` 以下的块不拿来打码（避免把噪点当文字），
   但要计数上报——"可能有内容没扫清"必须可见，不能静默。
5. **异常一律映射成原因码**：损坏图片、依赖缺失、超时都不向调用方抛裸异常，
   由上层按 fail-closed 处理。

## 后端

`rapidocr-onnxruntime`（PP-OCR det+rec，Apache-2.0 系；模型 13.1MB，常驻 ~100MB）。
它**不随主包分发**（见 DESIGN-multimodal-ocr-2026-10-31.md §8 运行时包方案），
所以本模块必须能"没装也不炸"：`available()` 返回不可用原因，上层据此把开关降级。
"""

import concurrent.futures
import contextlib
import gc
import io
import os

# OpenBLAS 内存池收敛：onnxruntime 推理使用自带 MLAS，限制 OpenBLAS 为单线程避免 numpy
# 导入时预分配大量提交内存；支持 MASKIT_OPENBLAS_THREADS 覆盖。
if os.environ.get("MASKIT_OPENBLAS_THREADS"):
    os.environ["OPENBLAS_NUM_THREADS"] = os.environ["MASKIT_OPENBLAS_THREADS"]
else:
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import threading
import time
from dataclasses import dataclass

# ---- 常量（阈值都来自实测，改动请连带更新 DESIGN 文档与 tests）----
MIN_SCORE = 0.5                    # 低于此分的块不参与打码判定
MAX_SIDE_PX = 1600                 # 降采样目标（长边）
DOWNSAMPLE_ABOVE_PX = 4_000_000    # 超过 4MP 才降（小图降采样得不偿失）
MAX_PIXELS = 16_000_000            # 像素上限（16MP）。**字节数挡不住纯色大图**
                                   # （6000x3000 白底 PNG 只有几百 KB，解码后是 54MB 位图×2）。
                                   # 超过直接阻断，原因码 image_too_large。
MAX_IMAGE_BYTES = 8 * 1024 * 1024  # 与 visual_redactor 的 data URL 上限一致
ORIENTATIONS = (0, 90, 180, 270)
LOW_TEXT_CHARS = 4                 # 0° 结果少于这么多字符 → 认为不可信，试方向
# 长图必须切片：整图缩到 1600px 长边时，1080x8640 的聊天长截图里 24px 的字只剩 4.4px，
# 实测 80 行里漏 8 行的号码（漏检=泄露）。切 1600px 高、120px 重叠后 80/80 全中。
TILE_HEIGHT = 1600
TILE_OVERLAP = 120
MAX_TILES = 16
# 单片硬超时（partial 模式）：一片最多等这么久，超了就只把这一片记成失败。
# 实测单片上限 10.1s（密集图），15s 留足余量；不设这道闸，一片卡住会吃掉整图预算。
TILE_TIMEOUT_S = 15.0
# det 召回空洞（2026-11-01 实测）：rapidocr 默认对**宽高比 > 8** 的图跳过检测、把整图
# 当一行送识别——拿不到行框，后面的实体定位只能失败；而宽高比 7~10、文字贴近上下边
# 的单行截图（如 1100x120 里一行 30px 字），det 直接返回空 → 误判「干净」原图上行。
# 16 组合扫描里原样漏 5、只关比例闸漏 6、只加白边漏 3；两者同时做 77 组合 0 漏。
# 白边取 `clamp(短边, 32, 96)`：实测 44px 字在 57px 高的图上要 ≥48px 白边才稳。
# 加在送检前、框再减回偏移，所以对调用方透明。
DET_PAD_MIN = 32
DET_PAD_MAX = 96
QUEUE_WAIT_S = 10.0                # 等 worker 的上限；等不到 = 忙（提高到 10s，支持高并发排队）

# ---- 推理线程与尺寸策略（2026-12-15 实测，图片链路"很卡"的两个真因）----
# ① **ORT 线程数**：`rapidocr_onnxruntime` 的 `OrtInferSession` 虽然把
#    `intra_op_num_threads` 写进了 config，但建 `InferenceSession` 时**从不使用**
#    （见 `rapidocr_onnxruntime/utils.py` 的 `OrtInferSession.__init__`），
#    于是一律按物理核数开线程。本机（16 线程）实测：
#      rec 53.2 ms/行（16 线程） vs 8.7 ms/行（4 线程）
#      det 261 ms（16 线程）     vs 67 ms（4 线程）
#    小 batch 的卷积 + LSTM 被线程同步开销吃掉了 —— 这是"发一张图就要十几秒"的主因。
# ② **det 尺寸策略**：上游 config 是 `limit_type: min, limit_side_len: 736`，
#    意思是"短边不足 736 就放大到 736"。对**小图**（如 772×29 的复认裁图）会放大
#    7.9 倍到 6620×736（4.9MP），一次 det 就要 0.3~1s；而对 1080 宽的长图又完全不缩，
#    按 1.7MP 硬算。改成 `max + 1280`：1080×2400 实测 2250ms → 1215ms，
#    且 30px/24px/14px 三档字号的检出块数**与旧策略逐项相同**（49/59/99），
#    即"只省算力、不丢召回"。`max 736` 会把 14px 小字从 99 块打到 8 块（实测），
#    绝不能用作默认。
def _effective_cpu_count():
    """优先复用 `ner_engine.effective_cpu_count()`（亲和性掩码 ∩ cgroup 配额），不可用时退回 `os.cpu_count()`。"""
    try:
        from ner_engine import effective_cpu_count
        return max(1, int(effective_cpu_count()))
    except Exception:
        return max(1, int(os.cpu_count() or 4))


OCR_THREADS = max(2, min(4, _effective_cpu_count() // 4))
_OCR_THREADS_ENV = os.environ.get("MASKIT_OCR_THREADS", "").strip()
if _OCR_THREADS_ENV:
    try:
        OCR_THREADS = max(1, min(8, int(_OCR_THREADS_ENV)))
    except ValueError:
        pass
DET_LIMIT_SIDE = 1280
DET_LIMIT_TYPE = "max"
# rec 批大小：实测 batch=1 反而比 batch=6 快（12 行 381ms vs 586ms）——
# 批内按最长行的宽高比 padding，长行会把整批撑宽，得不偿失。
REC_BATCH_NUM = 1

# 失败原因（与 panel/visual_redactor 的 BLOCK_* 同名字符串）
REASON_RUNTIME_MISSING = "ocr_runtime_missing"
REASON_DECODE = "image_decode_failed"
REASON_TIMEOUT = "ocr_timeout"
REASON_BUSY = "ocr_busy"
REASON_TOO_LARGE = "image_too_large"
REASON_ENGINE_ERROR = "ocr_engine_error"  # 推理期崩溃（onnxruntime 内部异常、模型文件中途损坏）
REASON_EMPTY = ""                  # 不报错：图里就是没文字


class OcrError(Exception):
    """带原因码的 OCR 失败。reason 直接用 BLOCK_* 口径，便于事件与提示复用。"""

    def __init__(self, reason, detail=""):
        self.reason = str(reason or REASON_DECODE)
        self.detail = str(detail or "")
        super().__init__(self.reason + ((": " + self.detail) if self.detail else ""))


@dataclass(frozen=True)
class Block:
    """一个文本块。`quad` 是**原图像素**坐标 (x1, y1, x2, y2)，原点左上。"""

    quad: tuple
    text: str
    score: float


@dataclass(frozen=True)
class DetectResult:
    blocks: tuple
    orientation: int          # 实际采用的方向（0/90/180/270）
    ms: float
    downscaled: bool          # 是否走过降采样（便于定位"小字漏检"）
    # partial 模式下未能扫描的条带（原图 y 区间，含重叠区）。非空 = 这些条带的像素
    # **没有做过任何 OCR**，调用方必须整条涂掉，不能当成"干净"放行。
    failed: tuple = ()
    tiles: int = 1            # 本次实际切了几片（未切片的短图 = 1）

    @property
    def text(self):
        return "".join(b.text for b in self.blocks)

    @property
    def low_conf(self):
        return tuple(b for b in self.blocks if b.score < MIN_SCORE)

    @property
    def degraded_tiles(self):
        return len(self.failed or ())


# ---- 后端单例与串行化 ----
_ENGINE = None
_ENGINE_LOCK = threading.Lock()
# 并发度：按核数自适应、上限 2。
# 早前是 `min(4, cpu//2)`，前提是"每次推理只占 1 核"。2026-12-15 实测推翻了这个前提：
# 上游根本不应用 `intra_op_num_threads`，一次调用会开满 16 线程 —— 4 路并发 = 64 线程
# 在 16 个逻辑核上互相抢，单张图反而更慢，而且 `_MASK_POOL` 的 4 个 worker 会被
# 图片全占住，文字请求排队（用户体感就是"一发图就卡"）。
# 现在：每次推理 4 线程（见 `OCR_THREADS`）+ 全局最多 2 路并发 = 8 线程，
# 给代理/面板/NER 留出余量。吞吐靠"单次更快"拿，而不是靠更多并发互相踩。
WORKERS = max(1, min(2, _effective_cpu_count() // 8))
_CONCURRENCY_ENV = os.environ.get("MASKIT_OCR_CONCURRENCY", "").strip()
if _CONCURRENCY_ENV:
    try:
        WORKERS = max(1, min(4, int(_CONCURRENCY_ENV)))
    except ValueError:
        pass
_SEM = threading.Semaphore(WORKERS)

# rec 分块并行（见 `_rec_chunks`）：池宽 2 就够 —— 每块内部本身还有 4 个 ORT 线程，
# 2×4 = 8 线程，和"2 路图片并发"（WORKERS=2）是同一个预算上限，不会叠加爆掉。
# 行数少于 8 不拆：调度开销（~1ms）+ 线程唤醒比省的还多。
_REC_POOL_WORKERS = 2 if _effective_cpu_count() >= 8 else 1
_REC_PARALLEL_MIN_LINES = 8
_REC_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=max(1, _REC_POOL_WORKERS), thread_name_prefix="maskit-ocr-rec")

# 长图**片间**并行（见 `detect` 的多片分支）。2026-12-15 实测**默认关**：
# 16 线程机上 9600px 长图 7 片，串行 + rec 分块 6.6s，片间并行（2 片同时）反而 8.3s、
# 4800px 3.7s → 5.0s。原因是片间并行把请求拆到同一批 ORT session 的多个 Run 上，
# 每个 Run 都占 4 个 intra 线程并争同一份线程池；而且片内 rec 分块被迫关掉
# （嵌套并行挤 2 个 worker 更慢），等于用"已验证的 2× rec 并行"换"未验证的 det 并行"。
# 保留代码 + 环境变量是为了换机器（更多核/更少核）时能一键复测，不是默认路径。
_TILE_POOL_WORKERS = 1
_TILE_ENV = os.environ.get("MASKIT_OCR_TILE_WORKERS", "").strip()
if _TILE_ENV:
    try:
        _TILE_POOL_WORKERS = max(1, min(4, int(_TILE_ENV)))
    except ValueError:
        pass
_TILE_PARALLEL_MIN = 3
_TILE_POOL = concurrent.futures.ThreadPoolExecutor(
    max_workers=max(1, _TILE_POOL_WORKERS), thread_name_prefix="maskit-ocr-tile")
_NESTED = threading.local()
_WARMED = [False]
# 最近一次后端加载失败的真实异常（诊断用）：此前 `except Exception: return
# REASON_RUNTIME_MISSING` 把它吞掉，冻结引擎上组件 import 失败只能看到
# 「ocr_runtime_missing」，分不清是路径没挂上、缺标准库模块还是 DLL 加载失败
# （2026-11-01 实测：官方引擎自检失败，真实异常无任何整条链路可见）。
# 只取类型名与消息前 200 字，不携带路径之外的敏感信息。
_LOAD_ERROR = ""

# ---- 空闲模型自动释放（默认闲置 10 分钟卸载，再次调用自动懒重载激活）----
# 设计要点：
# 1) 绝不释放「正在被推理使用」的模型：所有模型使用入口都包在 `_borrow_active()`
#    借用计数（`_INFLIGHT`）里，只有 `_INFLIGHT == 0` 且闲置超时才允许释放；
# 2) 释放只是把模块级单例 `_ENGINE` 解引用并 `gc.collect()`，**不破坏任何对象内部属性**。
#    即便外部代码直接持有旧的 engine 引用，CPython 引用计数也保证它能正常跑完；
# 3) 释放后下一次任何 `available()/detect()/recognize()/recognize_line()` 调用都会经
#    `_load_backend()` 自动重新加载并激活，功能零缺失。
_DEFAULT_IDLE_RELEASE_S = 600.0
_IDLE_TTL_ENV = "MASKIT_OCR_IDLE_RELEASE_S"
# 低内存容器（cgroup 限额 ≤2.25G）的空闲卸载上限：OCR 模型约 200MB，默认 600s
# 驻留在 1G 容器里与 NER 叠加就逼近 OOMKilled。只收紧「多久卸载」，不改任何
# 计算结果：卸载后下一次请求自动重载；显式配置的 0（常驻不释放）不被改写。
try:
    import resource_profile as _resource_profile
    _IDLE_TTL_CAP_S = _resource_profile.idle_release_ttl_cap_s()
except Exception:
    _resource_profile = None
    _IDLE_TTL_CAP_S = None
_CFG_IDLE_TTL_S = _DEFAULT_IDLE_RELEASE_S
_INFLIGHT = 0
_LAST_USED_AT = 0.0
_REAPER_STARTED = False
_RELEASE_COUNT = 0


def _apply_idle_cap(v):
    """低内存画像的卸载上限（只收紧正数；0 = 显式常驻不释放，不改写）。"""
    if v <= 0 or not _IDLE_TTL_CAP_S:
        return v
    return min(v, float(_IDLE_TTL_CAP_S))


def _effective_idle_ttl_s():
    """当前生效的空闲释放阈值（秒）。0 = 永不自动释放。环境变量优先于配置。"""
    raw = os.environ.get(_IDLE_TTL_ENV, "").strip()
    if raw:
        try:
            v = float(raw)
            if v <= 0:
                return 0.0
            return _apply_idle_cap(max(5.0, min(86400.0, v)))
        except ValueError:
            pass
    return _apply_idle_cap(_CFG_IDLE_TTL_S)


def set_idle_release_ttl(value):
    """配置热重载下发空闲释放秒数（默认 600s，0 表示禁用自动释放）。

    只改一个浮点数配置，不加载模型、不阻塞；非法值忽略并保持原配置。
    正数最小钳到 5s（供调试/测试），配置常规使用 ≥60s。
    """
    global _CFG_IDLE_TTL_S
    if value is None or isinstance(value, bool):
        return
    try:
        v = float(value)
    except (TypeError, ValueError):
        return
    if v != v or v in (float("inf"), float("-inf")):  # NaN / inf 拒绝
        return
    if v <= 0:
        _CFG_IDLE_TTL_S = 0.0
    else:
        _CFG_IDLE_TTL_S = max(5.0, min(86400.0, v))


@contextlib.contextmanager
def _borrow_active():
    """借用保护：计数期间 `_INFLIGHT > 0`，空闲回收线程绝不会卸载模型。"""
    global _INFLIGHT, _LAST_USED_AT
    _ensure_reaper()
    with _ENGINE_LOCK:
        _INFLIGHT += 1
        _LAST_USED_AT = time.monotonic()
    try:
        yield
    finally:
        with _ENGINE_LOCK:
            _INFLIGHT = max(0, _INFLIGHT - 1)
            _LAST_USED_AT = time.monotonic()


def _release_idle_if_expired(now=None, *, force=False):
    """满足空闲条件时卸载模型并归还内存。返回本次是否执行了卸载。

    不变量：`_INFLIGHT > 0`（有线程正在推理/预热/加载）时**永不释放**（即使 force=True）。
    """
    global _ENGINE, _LAST_USED_AT, _RELEASE_COUNT
    released = False
    with _ENGINE_LOCK:
        if _ENGINE is None or _INFLIGHT > 0:
            return False
        ttl = _effective_idle_ttl_s()
        cur = time.monotonic() if now is None else float(now)
        idle_for = max(0.0, cur - _LAST_USED_AT)
        if not force and (ttl <= 0 or idle_for < ttl):
            return False
        _ENGINE = None
        _WARMED[0] = False
        _LAST_USED_AT = cur
        _RELEASE_COUNT += 1
        released = True
    if released:
        # 在锁外做 GC：避免回收期阻塞其他线程进入 `_borrow_active` 抢锁。
        # 若恰好有外部裸引用还在使用旧模型，GC 只会等其引用归零后再回收，绝对安全。
        gc.collect()
    return released


def _idle_reaper_loop():
    while True:
        ttl = _effective_idle_ttl_s()
        interval = 20.0 if ttl <= 0 else max(1.0, min(30.0, ttl / 4.0))
        time.sleep(interval)
        try:
            _release_idle_if_expired()
        except Exception:
            # 内存回收器任何异常都不允许影响 OCR 功能本身
            pass


def _ensure_reaper():
    global _REAPER_STARTED
    with _ENGINE_LOCK:
        if _REAPER_STARTED:
            return
        _REAPER_STARTED = True
    t = threading.Thread(target=_idle_reaper_loop, name="maskit-ocr-idle-reaper", daemon=True)
    t.start()


def idle_release_status():
    """只读快照：供诊断与测试断言（不加载模型、不改变状态）。"""
    with _ENGINE_LOCK:
        ttl = _effective_idle_ttl_s()
        idle_for = (time.monotonic() - _LAST_USED_AT) if _LAST_USED_AT else None
        return {
            "loaded": _ENGINE is not None,
            "inflight": _INFLIGHT,
            "idle_s": round(idle_for, 2) if idle_for is not None else None,
            "ttl_s": ttl,
            "released_count": _RELEASE_COUNT,
        }


_PATCH_LOCK = threading.Lock()


def _apply_ort_threads(intra):
    """让 rapidocr 的 `OrtInferSession` **真正**用上指定线程数（上游 bug 的补丁）。

    上游 `OrtInferSession.__init__` 自己建 `SessionOptions`，只设了
    log/arena/graph 优化，**从不读** config 里的 `intra_op_num_threads` —— 传参等于没传，
    ORT 一律按物理核数开线程（本机 16）。小 batch 推理时线程同步开销远大于计算收益，
    实测 rec 慢 6 倍（53.2 vs 8.7 ms/行）。

    做法：拦截 `orig_init` 期间的 `ort.InferenceSession` 构造，一次性注入我们的
    `SessionOptions`（避免先建 3 个全核 session 再重建 3 个的冷重载双倍开销）；
    若上游未走该构造入口则安全回退到重建一次 session。
    """
    try:
        import onnxruntime as ort
        from rapidocr_onnxruntime import utils as ru
    except Exception:
        return False
    cls = getattr(ru, "OrtInferSession", None)
    if cls is None or getattr(cls, "_maskit_thread_patch", False):
        return True
    orig_init = cls.__init__

    def _build_opts():
        so = ort.SessionOptions()
        so.log_severity_level = 4
        so.enable_cpu_mem_arena = False
        so.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        so.intra_op_num_threads = int(intra)
        so.inter_op_num_threads = 1
        so.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
        return so

    def __init__(self, config, *args, **kwargs):
        injected = {"done": False}
        orig_sess_cls = getattr(ort, "InferenceSession", None)
        orig_ru_sess = getattr(ru, "InferenceSession", None)

        def _wrapped_sess(path, sess_options=None, providers=None, **kw):
            injected["done"] = True
            return orig_sess_cls(
                path,
                sess_options=_build_opts(),
                providers=[("CPUExecutionProvider",
                            {"arena_extend_strategy": "kSameAsRequested"})],
                **kw,
            )

        with _PATCH_LOCK:
            if orig_sess_cls is not None:
                ort.InferenceSession = _wrapped_sess
                if orig_ru_sess is not None:
                    ru.InferenceSession = _wrapped_sess
            try:
                orig_init(self, config, *args, **kwargs)
            finally:
                if orig_sess_cls is not None:
                    ort.InferenceSession = orig_sess_cls
                    if orig_ru_sess is not None:
                        ru.InferenceSession = orig_ru_sess

        if not injected["done"]:
            try:
                self.session = ort.InferenceSession(
                    config["model_path"], sess_options=_build_opts(),
                    providers=[("CPUExecutionProvider",
                                {"arena_extend_strategy": "kSameAsRequested"})])
            except Exception:
                pass   # 保留原 session：宁可慢，不要因为补丁把 OCR 整个弄坏

    cls.__init__ = __init__
    cls._maskit_thread_patch = True
    return True


def _apply_det_policy(engine):
    """把 det 的尺寸策略改成 `max + 1280`（理由见 DET_LIMIT_SIDE 注释）。

    改的是 `TextDetector.preprocess_op` 里的 `DetResizeForTest` 实例，不动上游文件。
    """
    try:
        ops = getattr(getattr(engine, "text_detector", None), "preprocess_op", None)
        for op in (ops or []):
            if hasattr(op, "limit_side_len") and hasattr(op, "limit_type"):
                op.limit_side_len = DET_LIMIT_SIDE
                op.limit_type = DET_LIMIT_TYPE
        if getattr(engine, "text_recognizer", None) is not None:
            engine.text_recognizer.rec_batch_num = REC_BATCH_NUM
        return True
    except Exception:
        return False


def _load_backend():
    """惰性加载后端。返回 (engine, "") 或 (None, reason)。"""
    global _ENGINE, _LOAD_ERROR
    if _ENGINE is not None:
        return _ENGINE, ""
    with _ENGINE_LOCK:
        if _ENGINE is not None:
            return _ENGINE, ""
        # 首次懒加载时同步 visual_redactor 已缓存的空闲释放秒数（面板/代理进程无需提前 import ocr_engine）。
        try:
            import sys as _sys
            _vr = _sys.modules.get("visual_redactor")
            if _vr is not None and hasattr(_vr, "configured_ocr_idle_release_s"):
                set_idle_release_ttl(_vr.configured_ocr_idle_release_s())
        except Exception:
            pass
        # 组件可能装在数据目录（可选运行时包，见 ocr_runtime.py）：先把它的
        # site-packages 挂进 sys.path，再尝试导入。系统里预装（服务器/Docker）时
        # 这一步是 no-op。
        try:
            import ocr_runtime
            ocr_runtime._ensure_on_syspath()
        except Exception:
            pass
        try:
            from rapidocr_onnxruntime import RapidOCR   # noqa: F401
        except Exception as e:
            _LOAD_ERROR = "%s: %s" % (type(e).__name__, str(e)[:200])
            return None, REASON_RUNTIME_MISSING
        try:
            # 线程数必须在**建 session 之前**写进 SessionOptions：上游传参无效，
            # 所以这里先打补丁，再构造（见 `_apply_ort_threads`）。
            # width_height_ratio=-1：关掉「宽图跳过检测」，理由见 DET_PAD_MIN。
            _apply_ort_threads(OCR_THREADS)
            _ENGINE = RapidOCR(intra_op_num_threads=OCR_THREADS, width_height_ratio=-1)
            _apply_det_policy(_ENGINE)
        except Exception as e:
            _LOAD_ERROR = "init: %s: %s" % (type(e).__name__, str(e)[:200])
            return None, REASON_RUNTIME_MISSING
    return _ENGINE, ""


def available():
    """(是否可用, 不可用原因码)。开关降级与自检都读这里。

    原因码保持**纯净**（降级逻辑按字面比较，不能追加详情）；真实异常
    （如冻结引擎上组件 import 失败的 ModuleNotFoundError）在 `_LOAD_ERROR`，
    由 `ocr_runtime.status` 与 OcrError.detail 透出。
    """
    with _borrow_active():
        engine, why = _load_backend()
    return (engine is not None), why


def warmup():
    """预热：把 0.6s 的模型加载与首帧开销挪出第一个用户请求。幂等、可重复调用。"""
    with _borrow_active():
        engine, _why = _load_backend()
        if engine is None:
            return False
        if _WARMED[0]:
            return True
        try:
            from PIL import Image
            img = Image.new("RGB", (16, 16), (255, 255, 255))
            buf = io.BytesIO()
            img.save(buf, "PNG")
            engine(buf.getvalue())
            _WARMED[0] = True
        except Exception:
            return False
        return True


def reset_for_tests():
    """测试用：清后端与预热标记（子进程里也会重新加载模型）。"""
    global _ENGINE, _LAST_USED_AT
    with _ENGINE_LOCK:
        _ENGINE = None
        _LAST_USED_AT = time.monotonic()
    _WARMED[0] = False


# ---- 图像处理 ----

def _decode(image_bytes, *, max_pixels=None):
    from PIL import Image, ImageOps
    limit_px = MAX_PIXELS if max_pixels is None else int(max_pixels)
    try:
        img = Image.open(io.BytesIO(image_bytes))
        # 像素上限必须在 load() 之前判：open() 只读文件头就有尺寸，load() 才真正解码。
        # 先 load 再判，一张 8MB 的 PNG 解压炸弹（如 30000x30000 纯色）会先吃掉 2.7GB 内存。
        w, h = img.size
        if w * h > limit_px:
            raise OcrError(REASON_TOO_LARGE, f"{w}x{h}")
        img.load()
        # 按 EXIF 摆正：手机照片普遍带 Orientation 标签，PIL 默认**不**应用它。
        # 不摆正的后果有两层：① 我们按原始像素算框，用户看到的是转过的图，框会错位；
        # ② 重新编码时不保留 EXIF，落盘图会"躺倒"，客户端看到的方向与上传前不一致。
        img = ImageOps.exif_transpose(img) or img
    except OcrError:
        raise
    except Image.DecompressionBombError as e:
        # PIL 自带的炸弹闸（>178MP）在 open() 里就抛，比我们的 16MP 闸更早；归到同一个原因码。
        raise OcrError(REASON_TOO_LARGE, type(e).__name__)
    except Exception as e:
        raise OcrError(REASON_DECODE, type(e).__name__)
    return img


def _to_rgb_array(img):
    """PIL → RGB ndarray（**必须 RGB**：rapidocr 的 `LoadImage` 对 ndarray 不做通道转换）。

    为什么不再编码成 PNG：每片都要 `PIL → PNG 编码 → cv2 解码 → ndarray` 走一圈，
    1080×1600 的片约 40~80ms，7 片长图白扔半秒；而且多一份 PNG 字节常驻内存。
    直接给 ndarray 把这圈全省了（`np.ascontiguousarray` 是因为切片视图非连续，
    cv2.cvtColor 对非连续入参不保证行为）。

    ⚠️ 通道顺序踩过一次：`LoadImage` 收 `bytes` 时走 `np.array(Image.open(...))` 得到
    **RGB**，收 `ndarray` 时原样返回（不 swap）。所以这里必须是 RGB；若按 BGR 传，
    黑底白字的截图看不出差别，彩色文字/背景（红字、蓝色链接）会被当成换色后的图去检测。
    """
    import numpy as np
    return np.ascontiguousarray(np.asarray(img.convert("RGB")))


def _det_pad(img):
    return max(DET_PAD_MIN, min(DET_PAD_MAX, min(img.size)))


def _run_padded(engine, img, deadline, pad=None):
    """补白边后送检，框减回偏移并夹回原图范围（见 DET_PAD_MIN 的实测）。

    `pad=None` 沿用 `_det_pad(img)`（按短边取 32~96，**主检测路径的口径不变**）；
    `pad=0` 明确不补白边 —— 只给「复认慢通道」用（见 `recognize`）。
    """
    from PIL import ImageOps
    if pad is None:
        pad = _det_pad(img)
    pad = max(0, int(pad))
    # 白边用白色：OCR 模型对白底训练最充分；深色背景图实测同样不受影响
    # （深色图的文字区域与白边之间多一条强边缘，但 det 只检文字形状）。
    padded = (ImageOps.expand(img.convert("RGB"), pad, (255, 255, 255))
              if pad else img.convert("RGB"))
    w, h = img.size
    out = []
    for (x1, y1, x2, y2), text, score in _run_engine(engine, _to_rgb_array(padded), deadline):
        box = (min(max(0.0, x1 - pad), w), min(max(0.0, y1 - pad), h),
               min(max(0.0, x2 - pad), w), min(max(0.0, y2 - pad), h))
        if box[2] <= box[0] or box[3] <= box[1]:
            continue   # 整个落在白边里的框（噪点）
        out.append((box, text, score))
    return out


def _map_back(boxes, angle, width, height):
    """把"旋转后图像"里的框映射回原图坐标。

    PIL 的 `rotate(θ)` 是逆时针。θ=90 时旋转图尺寸为 (h, w)，坐标关系：
        x' = y,  y' = w - 1 - x      →  反解：x = w - 1 - y',  y = x'
    θ=270（等价顺时针 90）：
        x' = h - 1 - y,  y' = x      →  反解：x = y',  y = h - 1 - x'
    θ=180：x = w - 1 - x',  y = h - 1 - y'
    半像素误差无关紧要（后面还要 pad 再自校验）。
    """
    if angle == 0:
        return boxes
    out = []
    for x1, y1, x2, y2 in boxes:
        pts = [(x1, y1), (x2, y1), (x2, y2), (x1, y2)]
        mapped = []
        for x, y in pts:
            if angle == 90:
                mx, my = width - 1 - y, x
            elif angle == 180:
                mx, my = width - 1 - x, height - 1 - y
            else:  # 270
                mx, my = y, height - 1 - x
            mapped.append((mx, my))
        xs = [p[0] for p in mapped]
        ys = [p[1] for p in mapped]
        out.append((max(0.0, min(xs)), max(0.0, min(ys)),
                    min(float(width), max(xs)), min(float(height), max(ys))))
    return out


def _rec_chunks(engine, crops, deadline=None):
    """把行裁图分块并行识别，按原顺序返回 `[(text, score)]`。

    为什么要并行：rec 是整条链路剩下的大头（1080×2400 的聊天截图 51 行，串行
    1963ms）。单次 `text_recognizer` 只有 4 个 ORT 线程，吃不满 16 核；拆成 2 块
    并行实测 936ms（2.1×）。块内顺序不变，结果按块序拼回，**不改变任何判定**。

    只在行数 ≥ `_REC_PARALLEL_MIN_LINES` 时拆：行少时线程池调度开销抵不过收益，
    而且短图本来就快，没必要为它抢核。
    """
    if not crops:
        return []
    workers = _REC_POOL_WORKERS
    if getattr(_NESTED, "no_rec_parallel", False):
        workers = 1      # 片已经并行了，片内不再拆块（见 `_run_tile_jobs`）
    if workers <= 1 or len(crops) < _REC_PARALLEL_MIN_LINES:
        try:
            res, _el = engine.text_recognizer(crops)
            return list(res or [])
        except Exception as e:
            raise OcrError(REASON_ENGINE_ERROR, type(e).__name__)
    bounds = []
    step = (len(crops) + workers - 1) // workers
    for i in range(0, len(crops), step):
        bounds.append((i, min(len(crops), i + step)))
    futures = []
    for a, b in bounds:
        futures.append((a, b, _REC_POOL.submit(engine.text_recognizer, crops[a:b])))
    out = [None] * len(crops)
    for a, _b, fut in futures:
        timeout = None
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                for _fa, _fb, f in futures:
                    f.cancel()
                raise OcrError(REASON_TIMEOUT)
            timeout = rem
        try:
            res, _el = fut.result(timeout=timeout)
        except OcrError:
            for _fa, _fb, f in futures:
                f.cancel()
            raise
        except (TimeoutError, concurrent.futures.TimeoutError):
            # 超时必须立即向上抛 `REASON_TIMEOUT`：绝不能落进下方的异常兜底
            # 再无超时地串行重跑整批，否则单片硬超时闸（`TILE_TIMEOUT_S`）会完全失效。
            for _fa, _fb, f in futures:
                f.cancel()
            raise OcrError(REASON_TIMEOUT)
        except Exception as e:
            for _fa, _fb, f in futures:
                f.cancel()
            if deadline is not None and deadline - time.monotonic() <= 0:
                raise OcrError(REASON_TIMEOUT)
            # 分块失败退回串行整批：并行只是提速手段，不能因为线程池异常丢掉识别结果
            try:
                res, _el = engine.text_recognizer(crops)
            except Exception as e2:
                raise OcrError(REASON_ENGINE_ERROR, type(e2).__name__)
            return list(res or [])
        for k, item in enumerate(res or []):
            if a + k < len(out):
                out[a + k] = item
    return [x if x is not None else ("", 0.0) for x in out]


def _pipeline(engine, image, deadline=None):
    """det → cls → rec 全流程（与 `RapidOCR.__call__` 同序），rec 分块并行。

    为什么不直接 `engine(image)`：它内部的 rec 是**串行**的，且没有出参可以并行化。
    这里按上游同一条流水线重排，行为等价（同样的 det 框、同样的 cls、同样的
    `text_score` 过滤），只是把 rec 拆块并发。任何属性对不上就返回 None，
    由调用方回退到 `engine(image)`（保功能，不硬依赖上游内部结构）。
    """
    try:
        h, w = image.shape[:2]
        use_limit_ratio = False
        if getattr(engine, "width_height_ratio", -1) != -1:
            use_limit_ratio = (w / float(h)) > engine.width_height_ratio
        if (not getattr(engine, "use_text_det", True)
                or h <= getattr(engine, "min_height", 30) or use_limit_ratio):
            dt_boxes, crops = engine.get_boxes_img_without_det(image, h, w)
        else:
            dt_boxes, _el = engine.text_detector(image)
            if dt_boxes is None or len(dt_boxes) < 1:
                return []
            dt_boxes = engine.sorted_boxes(dt_boxes)
            crops = engine.get_crop_img_list(image, dt_boxes)
        if getattr(engine, "use_angle_cls", False):
            crops, _, _ = engine.text_cls(crops)
        rec_res = _rec_chunks(engine, list(crops), deadline=deadline)
        keep_boxes, keep_res = engine.filter_boxes_rec_by_score(dt_boxes, rec_res)
        return [[dt.tolist(), rec[0], str(rec[1])]
                for dt, rec in zip(keep_boxes, keep_res)]
    except OcrError:
        raise
    except Exception:
        return None


def _run_engine(engine, image, deadline):
    """一次后端调用，返回 [(quad, text, score)]（原图坐标未处理）。

    `image` 是 RGB ndarray（见 `_to_rgb_array`）：不再走"PNG 编码 → cv2 解码"的往返。
    """
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OcrError(REASON_TIMEOUT)
        # 上层给了明确 deadline（如 _VISION_BUDGET_S 60s 预算）时，等待时间以 remaining 为准，
        # 绝不用固定的 QUEUE_WAIT_S 盲目掐断上层预算；无 deadline 时仍保留 QUEUE_WAIT_S 防死挂。
        wait_timeout = max(0.01, remaining)
        if not _SEM.acquire(timeout=wait_timeout):
            raise OcrError(REASON_BUSY)
    else:
        if not _SEM.acquire(timeout=QUEUE_WAIT_S):
            raise OcrError(REASON_BUSY)
    try:
        res = _pipeline(engine, image, deadline=deadline)
        if res is None:
            res, _elapse = engine(image)
    except OcrError:
        raise
    except Exception as e:
        # 推理期异常不能以裸异常漏给上层：上层只认 OcrError，漏出去会丢原因码。
        raise OcrError(REASON_ENGINE_ERROR, type(e).__name__)
    finally:
        _SEM.release()
    out = []
    for item in (res or []):
        try:
            box, text, score = item[0], item[1], float(item[2])
        except Exception:
            continue
        xs = [p[0] for p in box]
        ys = [p[1] for p in box]
        text = str(text or "").strip()
        if not text:
            continue
        out.append(((min(xs), min(ys), max(xs), max(ys)), text, score))
    return out


def _run_tile_jobs(fn, jobs, *, partial):
    """跑多片 OCR：能并行就并行，**结果顺序与 jobs 一致**。

    `fn(y0, y1)` 自己把 `OcrError` 收进返回值，所以这里不会因为单片的异常丢掉别的片。
    非 partial（PDF 页/老调用）保持串行：那条路径要求"任一片失败就整体上抛"，
    并行只会让错误时序变得难复现。
    """
    if not jobs:
        return []
    workers = _TILE_POOL_WORKERS if (partial and len(jobs) >= _TILE_PARALLEL_MIN) else 1
    if workers <= 1:
        return [fn(y0, y1) for _idx, y0, y1 in jobs]

    def _job(y0, y1):
        # 片内不再拆 rec 块：4 个任务挤 2 个 worker 只会互相等
        _NESTED.no_rec_parallel = True
        try:
            return fn(y0, y1)
        finally:
            _NESTED.no_rec_parallel = False

    futures = [_TILE_POOL.submit(_job, y0, y1) for _idx, y0, y1 in jobs]
    out = []
    for fut in futures:
        try:
            out.append(fut.result())
        except OcrError as e:
            out.append((None, e, 1.0))
        except Exception as e:                      # 线程池/上游抛裸异常：按引擎错误收口
            out.append((None, OcrError(REASON_ENGINE_ERROR, type(e).__name__), 1.0))
    return out


def _tile_ranges(height, *, max_tiles=None):
    """长图切片的 y 区间（带重叠）。短图返回单区间。"""
    if height <= TILE_HEIGHT:
        return [(0, height)]
    limit_tiles = MAX_TILES if max_tiles is None else max(1, int(max_tiles))
    step = TILE_HEIGHT - TILE_OVERLAP
    out, y = [], 0
    while y < height and len(out) < limit_tiles:
        out.append((y, min(height, y + TILE_HEIGHT)))
        if y + TILE_HEIGHT >= height:
            break
        y += step
    return out


def _dedupe(boxes):
    """重叠区两片都会扫到同一行：同文本、y 中心接近、x 重叠 → 留高分那条。"""
    kept = []
    for box, text, score in boxes:
        dup = False
        for i, (kb, kt, ks) in enumerate(kept):
            if kt != text:
                continue
            cy1 = (box[1] + box[3]) / 2.0
            cy2 = (kb[1] + kb[3]) / 2.0
            ox = min(box[2], kb[2]) - max(box[0], kb[0])
            if abs(cy1 - cy2) <= 24 and ox > 0.5 * min(box[2] - box[0], kb[2] - kb[0]):
                if score > ks:
                    kept[i] = (box, text, score)
                dup = True
                break
        if not dup:
            kept.append((box, text, score))
    return kept


def _detect_impl(image_bytes, *, deadline=None, allow_rotation=True,
                 max_pixels=None, max_bytes=None, max_tiles=None,
                 partial=False, tile_timeout_s=None, pad=None):
    """核心入口：`DetectResult`。

    - `deadline`：`time.monotonic()` 的绝对时刻；超了立刻 `ocr_timeout`；
    - `allow_rotation`：是否允许方向兜底（PDF 页等已知正立的图可关掉省时间）。
    - `max_pixels`/`max_bytes`/`max_tiles`：可选离线宽口径覆盖，缺省沿用实时阈值。
    - `partial`：**按片容错**。开启后单片失败只记进 `DetectResult.failed`（条带 y 区间）
      并继续跑其余片，不再整体抛错；只有**全部片都失败**才上抛。默认 False 时
      行为与旧实现逐字节一致（任一片失败即抛）。
    - `tile_timeout_s`：partial 模式下单片硬超时（默认 `TILE_TIMEOUT_S`）。
    """
    if not image_bytes:
        raise OcrError(REASON_DECODE, "empty")
    limit_bytes = MAX_IMAGE_BYTES if max_bytes is None else int(max_bytes)
    limit_px = MAX_PIXELS if max_pixels is None else int(max_pixels)
    if len(image_bytes) > limit_bytes:
        raise OcrError(REASON_TOO_LARGE, str(len(image_bytes)))
    engine, why = _load_backend()
    if engine is None:
        raise OcrError(why or REASON_RUNTIME_MISSING, _LOAD_ERROR)

    def _rp(img_, dl):
        # pad=None（主检测路径）保持旧的 3 参调用：既有测试与外部替身都按 3 参 patch
        return _run_padded(engine, img_, dl) if pad is None else _run_padded(engine, img_, dl, pad)

    t0 = time.perf_counter()
    img = _decode(image_bytes, max_pixels=limit_px)
    width, height = img.size
    if width <= 0 or height <= 0:
        raise OcrError(REASON_DECODE, "zero-size")
    if width * height > limit_px:
        raise OcrError(REASON_TOO_LARGE, "%dx%d" % (width, height))
    # （_decode 里 load 前已判过一次；这里保留是纵深防御——防未来有人改 _decode 的调用方绕过解码入口）

    # 长图优先切片（见 TILE_HEIGHT 注释）；切片时不再整体降采样，
    # 否则等于把"切了但看不清"的问题原样搬回来。
    ranges = _tile_ranges(height, max_tiles=max_tiles) if (height > TILE_HEIGHT and height >= width) else [(0, height)]

    downscaled = False
    scale = 1.0
    work = img
    if len(ranges) == 1 and width * height > DOWNSAMPLE_ABOVE_PX:
        from PIL import Image as _Image
        longest = max(width, height)
        scale = MAX_SIDE_PX / float(longest)
        if scale < 1.0:
            work = img.resize((max(1, int(width * scale)), max(1, int(height * scale))),
                              _Image.LANCZOS)
            downscaled = True
    failed = []
    tiles = len(ranges)
    if len(ranges) > 1:
        merged = []
        first_err = None
        jobs = []
        for idx, (y0, y1) in enumerate(ranges):
            now = time.monotonic()
            if partial and deadline is not None and deadline - now <= 0:
                failed.extend(ranges[idx:])
                break
            jobs.append((idx, y0, y1))

        def _one_tile(y0, y1):
            """跑一片。返回 (boxes, None) 或 (None, OcrError)。"""
            now = time.monotonic()
            tile_deadline = deadline
            if partial:
                cap = TILE_TIMEOUT_S if tile_timeout_s is None else float(tile_timeout_s)
                lim = now + max(0.05, cap)
                tile_deadline = lim if deadline is None else min(deadline, lim)
            tile = img.crop((0, y0, width, y1))
            tw, th = tile.size
            tscale = min(1.0, MAX_SIDE_PX / float(max(tw, th)))
            twork = tile if tscale >= 1.0 else tile.resize(
                (max(1, int(tw * tscale)), max(1, int(th * tscale))))
            try:
                return _rp(twork, tile_deadline), None, tscale
            except OcrError as e:
                return None, e, tscale

        # 片间并行：长图 7 片串行时每片 det+rec 相加就是总耗时（实测 9600px 6.6s）。
        # 片之间**完全独立**（各自 crop、各自坐标偏移），并行不改变任何判定；
        # 真正的并发上限由 `_SEM`（2）把着，这里只是把"等待"变成"同时算"。
        if partial:
            parts = _run_tile_jobs(_one_tile, jobs, partial=True)
        else:
            # 非 partial 必须"第一片失败就抛"：先把 7 片全跑完再抛，等于把
            # PDF 页/老调用路径的失败延迟了整张图的耗时（`test_partial_off_keeps_legacy_fail_fast` 锁住）。
            parts = []
            for _idx, y0, y1 in jobs:
                part, err, tscale = _one_tile(y0, y1)
                if err is not None:
                    raise err
                parts.append((part, None, tscale))

        for (idx, y0, y1), (part, err, tscale) in zip(jobs, parts):
            if err is not None:
                if not partial:
                    raise err
                # 这一片没扫成：记下条带，继续跑后面的片。像素不会被放行——
                # 调用方拿到 failed 后会把整条涂掉。
                first_err = first_err or err
                failed.append((y0, y1))
                continue
            for box, text, score in part:
                if tscale < 1.0:
                    box = tuple(v / tscale for v in box)
                merged.append(((box[0], box[1] + y0, box[2], box[3] + y0), text, score))
        # `_tile_ranges` 受 MAX_TILES 限制，超长图的尾部不会进 ranges：那一段像素
        # 从来没被扫过，必须算作失败条带（旧实现是静默丢弃，等于放过未扫描内容）。
        if partial and ranges and ranges[-1][1] < height:
            failed.append((ranges[-1][1], height))
        # 全片皆失败 = 扫描本身失败（不是"部分未扫"）：上抛让调用方按策略降级，
        # 而不是返回一个"看起来成功、实际什么都没扫"的结果。
        if partial and failed and len(failed) >= len(ranges) and not merged:
            raise first_err or OcrError(REASON_TIMEOUT)
        raw = _dedupe(merged)
        # 切片都没读到字（超长图且整页无文字/侧向长图）→ 退回单次整体识别（带方向兜底）。
        # 有失败片时不回退：整图重跑大概率同样超时，而失败条带已经注定要涂掉。
        if not failed and sum(len(t) for _b, t, _s in raw) < LOW_TEXT_CHARS:
            work = img if width * height <= DOWNSAMPLE_ABOVE_PX else img.resize(
                (max(1, int(width * (MAX_SIDE_PX / float(max(width, height))))),
                 max(1, int(height * (MAX_SIDE_PX / float(max(width, height)))))))
            scale = 1.0 if work is img else work.size[0] / float(width)
            raw = _rp(work, deadline)
            ranges = [(0, height)]
    else:
        raw = _rp(work, deadline)

    def _score(boxes):
        return (sum(len(t) for _b, t, _s in boxes), sum(s for _b, _t, s in boxes))

    orientation = 0
    best = raw
    # 方向兜底：只在 0° 明显不可信时才付 4× 代价。判据用"文本量"，不用"有无框"——
    # 90° 的图常常还能检出几个碎片，但内容全错，那比空结果更危险。
    # 小于 48px 的图（图标/logo）不试方向：4× 代价换来的是噪声，且真实场景里
    # 这类图不会有可打码的正文。
    small = min(width, height) < 48
    if allow_rotation and not small and not failed and _score(raw)[0] < LOW_TEXT_CHARS:
        base = work
        for angle in ORIENTATIONS[1:]:
            rotated = base.rotate(angle, expand=True)
            cand = _rp(rotated, deadline)
            if _score(cand) > _score(best):
                best, orientation = cand, angle
            if _score(best)[0] >= LOW_TEXT_CHARS and orientation != 0:
                break

    # 坐标：先按降采样比例放大回原图，再按方向反算
    boxes = [b for b, _t, _s in best]
    if scale < 1.0:
        boxes = [(x1 / scale, y1 / scale, x2 / scale, y2 / scale) for x1, y1, x2, y2 in boxes]
    boxes = _map_back(boxes, orientation, width, height)

    blocks = tuple(
        Block(quad=tuple(float(v) for v in box), text=text, score=score)
        for box, (_b, text, score) in zip(boxes, best)
    )
    return DetectResult(blocks=blocks, orientation=orientation,
                        ms=(time.perf_counter() - t0) * 1000.0, downscaled=downscaled,
                        failed=tuple(failed), tiles=tiles)


def detect(image_bytes, *, deadline=None, allow_rotation=True,
           max_pixels=None, max_bytes=None, max_tiles=None,
           partial=False, tile_timeout_s=None, pad=None):
    """核心入口：`DetectResult`（带借用计数保护，参数与 `_detect_impl` 完全一致）。"""
    with _borrow_active():
        return _detect_impl(
            image_bytes, deadline=deadline, allow_rotation=allow_rotation,
            max_pixels=max_pixels, max_bytes=max_bytes, max_tiles=max_tiles,
            partial=partial, tile_timeout_s=tile_timeout_s, pad=pad)


def recognize(image_bytes, *, deadline=None, pad=None):
    """只做"重新识别一遍"，供实体定位的自校验用（裁出来的一小块图）。

    实现上仍走完整 det+rec：小图的 det 只要 30~60ms，比另开一个"只 rec"通道简单可靠
    （1.2.3 的 `use_det=False` 实际不生效，实测仍会跑检测）。

    ⚠️ 2026-12-15：这条路径**不再用于热路径的复认**（见 `recognize_line`）。它现在的
    真实耗时是 325~1000ms/次——det 会把 772×29 的裁图按"短边补到 736"放大到 6620×736，
    一张聊天截图里有 10 个实体就要多花 3~10s。保留本函数是为了兼容旧调用与
    "rec 读不出东西"时的兜底。
    `pad=0`（2027-01-01）：复认慢通道的裁图本身就是从 det 行框上裁下来的，再补
    32~96px 白边只会把 det 输入面积放大 4~6 倍（主检测通道的白边不能去，见
    DET_PAD_MIN 的扫描）；实测 16 组合（深浅底 × 14~26 号字 × 是否贴边）中
    `pad=0` 的 verified 数量**均不低于**默认，3 组合反而更多（深底白字图上白边
    会造出一条强边缘），整条管线总耗时 -15%。默认仍为 `None`（走 `_det_pad`）。
    """
    res = detect(image_bytes, deadline=deadline, allow_rotation=False, pad=pad)
    return res.text


def _recognize_line_impl(image_bytes, *, deadline=None):
    """单行裁图的**只识别**通道（跳过 det），用于实体定位的自校验。

    为什么能跳过 det：复认的输入是我们**已经按 det 行框裁好的一行**（`locator._crop_png`
    还会把不足 64px 高的裁图贴到白底画布上），不需要再检一次"文字在哪"。跳过 det 后
    实测 36.6ms/次（旧路径 detect 1027ms，28×）。

    返回识别出的文本（已去空白由调用方处理）；识别不出返回空串，由调用方决定是否
    退回完整 `recognize`。
    """
    if not image_bytes:
        return ""
    engine, why = _load_backend()
    if engine is None:
        raise OcrError(why or REASON_RUNTIME_MISSING, _LOAD_ERROR)
    return _recognize_line_arr_impl(_to_rgb_array(_decode(image_bytes)), deadline=deadline)


def _recognize_line_arr_impl(arr, *, deadline=None):
    """只识别通道的 ndarray 版（`locator` 直接传裁好的 RGB 数组）。

    判定与 `_recognize_line_impl` 完全一致，差别只在不再走「PIL 裁图 → PNG 编码 →
    PNG 解码 → ndarray」这一圈。实体复认一张图要跑几十次（每实体 1~2 次
    `verify_rect`），PNG 往返实测约 0.6~1.0ms/次，33 个实体的截图就是几十毫秒。
    """
    if arr is None or getattr(arr, "size", 0) == 0:
        return ""
    engine, why = _load_backend()
    if engine is None:
        raise OcrError(why or REASON_RUNTIME_MISSING, _LOAD_ERROR)
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OcrError(REASON_TIMEOUT)
        wait_timeout = max(0.01, remaining)
    else:
        wait_timeout = QUEUE_WAIT_S
    if not _SEM.acquire(timeout=wait_timeout):
        raise OcrError(REASON_BUSY)
    try:
        res, _elapse = engine.text_recognizer([arr])
    except Exception as e:
        raise OcrError(REASON_ENGINE_ERROR, type(e).__name__)
    finally:
        _SEM.release()
    parts = []
    for item in (res or []):
        try:
            text, score = item[0], float(item[1])
        except (TypeError, IndexError, ValueError):
            continue
        text = str(text or "").strip()
        # 这里**不过 `MIN_SCORE` 闸**：复认的判据是"框里读出来的字里有没有这个实体"，
        # 不是"这一行识别得漂不漂亮"。实测紧贴文字的裁图也可能只有 0.47 分（裁得松、
        # 上下留白多），按 0.5 一刀切会把有效结果丢掉，让调用方退回 1s 的 det 老路径。
        # 低分文本只有在**恰好包含**实体串时才会让校验通过 —— 那恰恰说明字在那儿。
        if text:
            parts.append(text)
    return "".join(parts)


def recognize_line_arr(arr, *, deadline=None):
    """单行裁图只识别入口（ndarray 版，参数与 `recognize_line` 一致）。"""
    with _borrow_active():
        return _recognize_line_arr_impl(arr, deadline=deadline)


def recognize_line(image_bytes, *, deadline=None):
    """单行裁图只识别入口（带借用计数保护，参数与 `_recognize_line_impl` 一致）。"""
    with _borrow_active():
        return _recognize_line_impl(image_bytes, deadline=deadline)


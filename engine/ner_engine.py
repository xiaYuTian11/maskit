"""
Data Maskit - 本地高精度 ONNX 实体识别（NER）引擎
基于经典中文 BERT-Base 量化模型（~98MB，基于 OntoNotes 5.0 中研院权威预训练模型），本地 CPU 毫秒级推理。
负责从非结构化中文文本中高召回率提取人名 (NAME)、企事业单位/机构/医院 (ORG)、详细地址与建筑 (ADDR)。

成本模型（实测，2026-09-19）：耗时随字数近似线性，约 0.25ms/字
（30 字 8ms / 120 字 19ms / 500 字 81ms / 2000 字 500ms）。
本模块跑在脱敏主链路上、且 mask() 会对请求体每个字符串叶子各调一次，
所以这里必须自己带硬边界（长度上限 + 时间预算 + 结果缓存），
且**任何失败都必须可见**——静默降级等于「用户以为开了、实际没脱」。
"""

from __future__ import annotations
import contextlib
import errno
import hashlib
import hmac
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl

# OpenBLAS 默认按核数预分配线程内存池（实测 import numpy 后单进程 Private Bytes 增加约 480MB），
# 本模块推理由 onnxruntime 自带 MLAS 完成、numpy 仅做数组容器，限制为 1 可大幅省内存且不慢。
# numpy 在本文件函数内懒加载，这里模块顶部设置必定早于它；支持 MASKIT_OPENBLAS_THREADS 覆盖。
if os.environ.get("MASKIT_OPENBLAS_THREADS"):
    os.environ["OPENBLAS_NUM_THREADS"] = os.environ["MASKIT_OPENBLAS_THREADS"]
else:
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
import gc
import shutil
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections import OrderedDict, deque
from contextlib import contextmanager
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# 日志名与引擎其余部分一致（transparent 的 _log 用 llm_shield）。曾写成 "maskit"，
# 而全仓没有任何 basicConfig，那条唯一的初始化失败告警实际上无处可见。
_logger = logging.getLogger("llm_shield")


def _env_int(name, default):
    """读整数环境变量；非法值回落默认（不抛异常）。

    必须定义在模块级常量之前：MASKIT_NER_CONCURRENCY / MASKIT_NER_BUDGET /
    MASKIT_NER_CACHE_MAX / MASKIT_NER_CACHE_CHARS 都是在**导入时**求值的
    （进程级治理器与缓存容量），放后面会直接 NameError（实测踩过）。
    """
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return int(default)
    try:
        return int(raw)
    except ValueError:
        return int(default)


# 后端注册表：新增可选 NER 模型时只在这里登记，配置/状态/下载共用同一份口径。
# 模型下载到 DATA_ROOT/ner-models/；内置后端仍优先读打包目录，保证老安装开箱可用。
BACKEND_BUILTIN = "builtin"
BACKEND_ASTR = "astrlink"
_DATA_ROOT = Path(os.environ.get("LLM_SHIELD_DATA_DIR") or str(Path(__file__).parent))
_INSTALL_ROOT = _DATA_ROOT / "ner-models"
NER_BACKENDS = {
    BACKEND_BUILTIN: {
        "name": "内置中文 NER（默认推荐）",
        "dir": "ner_mini_zh",
        "files": ("model_quantized.onnx", "tokenizer.json", "config.json"),
        "cjk_gate": True,
        "min_score": 0.0,
        # 展示元数据：语义识别页按注册表渲染卡片，新增后端只加一条即可。
        # `*_en` 是可选的英文展示字段（引擎日志/错误文案仍用中文 `name`）：
        # 缺省时前端自动回退到中文字段，不会出现空行。
        "desc": "中文人名、机构与具体地址识别；首次使用前下载（约 77 MiB）。",
        "desc_en": "Detects Chinese names, organisations, and street addresses. Download once on first use (~77 MiB).",
        "languages": "中文",
        "languages_en": "Chinese",
        "name_en": "Built-in Chinese NER (recommended)",
        "size": "≈98 MiB",
        "recommended": True,
        "source": {
            "type": "zip",
            "url": "https://github.com/xiaYuTian11/maskit/releases/download/v0.3.0/ner_mini_zh.zip",
            # 安装包不再内置模型（0.25 起按需下载），校验必须覆盖大小与 SHA256：
            # 下载下来的是会直接加载进 onnxruntime 的权重，被篡改/换包必须拒绝。
            "size": 77076064,
            "sha256": "f125beef98bc9a49bb92237d100818bad18579775e6242744a9a421440e8056d",
        },
    },
    BACKEND_ASTR: {
        "name": "AstrLink Guard（可选，中英混排/英文地址）",
        "dir": "astrlink_guard",
        "files": ("model_int8.onnx", "model_int8.onnx_data", "config.json",
                  "tokenizer.json", "labels.json"),
        "cjk_gate": False,
        "min_score": 0.8,
        "desc": "中英混排文本、代码片段与英文地址识别，按需下载。",
        "desc_en": "Handles mixed EN/ZH text, code snippets, and English addresses. Download on demand.",
        "languages": "中 / 英",
        "languages_en": "Chinese / English",
        "name_en": "AstrLink Guard (optional, mixed EN/ZH)",
        "size": "≈36 MiB",
        "recommended": False,
        "source": {
            "type": "hf",
            # 钉死官方 commit（2026-12-30 从官方 HuggingFace 下载真实字节逐一重算 SHA-256 实测核验一致），
            # 不用可变的 main 分支，也不下载/信任远端 CHECKSUMS.json 同源自证。
            "base": "https://huggingface.co/QuantumNous/astrlink-guard/resolve/7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4/int8/",
            "revision": "7216b6a3b897ef903d4b1ba367ae6fb95b0fa5e4",
        },
        # 运行必需 5 文件（与 info["files"] 一一对应，保持存量已安装目录识别兼容）。
        # 信任根硬编码在本地代码：即便回退到 hf-mirror 镜像下载，字节哈希不符也会直接拒绝。
        "pinned_files": {
            "model_int8.onnx": {
                "size": 330781,
                "sha256": "0a070d3113615e33ba3b84d6bd486f663a377c04c4b056e7381732179f51832a",
            },
            "model_int8.onnx_data": {
                "size": 37124608,
                "sha256": "0ba34216ceead01e0ae2dfd8e46d52b67e7aee80b04f722d9b758613a91c0067",
            },
            "config.json": {
                "size": 1804,
                "sha256": "2c20003590d642e273c03c4c7c82d9849fa75f64bf29a71ec0a0c9a20ba4a150",
            },
            "tokenizer.json": {
                "size": 1502881,
                "sha256": "0cf3b235ef125658015a6c8026a5fe6f28088bf825101a990ec18a10200feef4",
            },
            "labels.json": {
                "size": 768,
                "sha256": "1a81b6cdcedbc8481b956109df303a84fbbef84cc2229bf3a26c80237dc1f120",
            },
        },
    },
}


# ── 跨进程迁移 / 替换互斥与原子换名工具 ─────────────────────────────────────────
# 为什么必须跨进程：冻结桌面态下 panel 主进程与 mitmdump 子进程都会 import ner_engine
# 并执行模块级模型迁移。若不加跨进程锁，两个进程会同时搬 98MB 目录、互相 rmtree/rename。
@contextlib.contextmanager
def _model_dir_file_lock(lock_path: Path, exclusive: bool = True, timeout_s: float = 20.0):
    """对指定 lock 文件加跨进程锁（Windows msvcrt / POSIX fcntl），进程内另由线程锁串行化。

    timeout_s < 0 表示非阻塞试一次：抢不到立即抛 TimeoutError。
    锁文件保留不删除（避免 unlink 已加锁文件的 inode 竞争）。
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
    acquired = False
    deadline = time.monotonic() + (0.0 if timeout_s < 0 else timeout_s)
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    flag = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
                    fcntl.flock(fd, flag | fcntl.LOCK_NB)
                acquired = True
                break
            except OSError:
                if timeout_s < 0 or time.monotonic() >= deadline:
                    raise TimeoutError("model_dir_lock_busy")
                time.sleep(0.1)
        yield
    finally:
        if acquired:
            try:
                if os.name == "nt":
                    import msvcrt
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(fd, fcntl.LOCK_UN)
            except Exception:
                pass
        try:
            os.close(fd)
        except Exception:
            pass


_SWAP_THREAD_LOCK = threading.RLock()


def _unique_backup_path(target: Path) -> Path:
    """毫秒时间戳 + 随机后缀的备份名，绝不与现存目录重名。"""
    for _ in range(50):
        cand = target.with_name("%s.bak-%d-%s" % (target.name, int(time.time() * 1000), os.urandom(3).hex()))
        if not cand.exists():
            return cand
    return target.with_name("%s.bak-%s" % (target.name, os.urandom(8).hex()))


def _rename_with_retry(src: Path, dst: Path, attempts: int = 8):
    """目录换名短退避重试（Windows 杀软/索引器瞬时占用 WinError 5/32 自愈）。"""
    last = None
    for i in range(attempts):
        try:
            src.rename(dst)
            return
        except OSError as e:
            last = e
            time.sleep(0.05 * (i + 1))
    if last is not None:
        raise last


def _cleanup_stale_backups(target: Path) -> int:
    """清理同模型前缀的陈旧 `.bak-*` 备份目录（仅在目标已完整就位后调用）。"""
    removed = 0
    try:
        candidates = list(target.parent.glob(target.name + ".bak-*"))
    except Exception:
        return 0
    for b in candidates:
        try:
            if b.is_dir():
                shutil.rmtree(b)
            else:
                b.unlink(missing_ok=True)
            removed += 1
        except Exception:
            pass
    return removed


def _swap_directory_in_place(stage: Path, target: Path):
    """把已校验的 stage 目录换名替换 target。

    - 只有本次确实执行了 target -> backup 且回滚前 target 不存在时才回滚该 backup，
      绝不把历史遗留 .bak 误当本次备份还原；
    - 换名成功并确认 target 完整后，再清理本次 backup 与历史陈旧 .bak-*。
    """
    backup = None
    swapped_old = False
    if target.exists():
        backup = _unique_backup_path(target)
        _rename_with_retry(target, backup)
        swapped_old = True
    try:
        _rename_with_retry(stage, target)
    except Exception:
        if swapped_old and backup is not None and backup.is_dir() and not target.exists():
            try:
                _rename_with_retry(backup, target)
            except Exception:
                pass
        raise
    # 新目录已就位：清理本次备份和历史陈旧备份（失败不影响主流程）
    _cleanup_stale_backups(target)



def _backend_dir(backend):
    info = NER_BACKENDS.get(backend) or NER_BACKENDS[BACKEND_BUILTIN]
    installed = _INSTALL_ROOT / info["dir"]
    if backend == BACKEND_BUILTIN and not all((installed / f).exists() for f in info["files"]):
        bundled = Path(__file__).parent / "models" / info["dir"]
        if all((bundled / f).exists() for f in info["files"]):
            return bundled
    return installed


_MIGRATE_LOCK_FILE = ".migrate-models.lock"
_INSTALL_LOCK_FILE = ".install-models.lock"
_MIGRATING_LOCAL = {"active": False}


def _migrate_legacy_bundled_models(legacy_root, install_root):
    """把旧版安装包里自带的模型搬到用户数据目录（一次性，跨进程互斥 + 安装互斥）。

    0.25 起桌面安装包不再携带 NER 模型（改按需下载到数据目录）。NSIS 覆盖升级
    是 /UPDATE 模式、不先卸载旧版，旧模型仍留在 `_internal/models/<dir>`；
    首次启动时搬进 `%APPDATA%/Maskit/ner-models/<dir>` 再删旧目录，老用户
    无需重新下载、语义识别继续可用。任何一步失败都保留旧目录，由 `_backend_dir`
    的兜底路径继续读取，不会把用户搞成「模型没了」。
    """
    moved = []
    legacy_root = Path(legacy_root)
    install_root = Path(install_root)
    with _INSTALL_STATE_LOCK:
        if _INSTALL_STATE["active"]:
            # 面板正在下载模型：迁移不与其争用目标目录，下次启动再迁（旧目录仍在可兜底）。
            return []
    try:
        # 非阻塞跨进程迁移锁：另一进程正在迁移时本进程直接返回，靠 _backend_dir 的
        # legacy bundled 兜底路径读取旧模型，绝不并发搬同一批文件。
        with _model_dir_file_lock(install_root / _MIGRATE_LOCK_FILE, exclusive=True, timeout_s=-1):
            _MIGRATING_LOCAL["active"] = True
            try:
                with _model_dir_file_lock(install_root / _INSTALL_LOCK_FILE, exclusive=True, timeout_s=30):
                    with _SWAP_THREAD_LOCK:
                        for backend, info in NER_BACKENDS.items():
                            legacy = legacy_root / info["dir"]
                            target = install_root / info["dir"]
                            if not all((legacy / f).is_file() for f in info["files"]):
                                continue
                            if all((target / f).is_file() for f in info["files"]):
                                # 目标目录已完整（用户之前下载过）：只清理旧版残留，回收安装目录空间。
                                try:
                                    shutil.rmtree(legacy)
                                except Exception:
                                    pass
                                continue
                            tmp = None
                            try:
                                install_root.mkdir(parents=True, exist_ok=True)
                                tmp = Path(tempfile.mkdtemp(prefix=".migrate-%s-" % info["dir"], dir=str(install_root)))
                                stage = tmp / "stage"
                                stage.mkdir()
                                for fname in info["files"]:
                                    shutil.copy2(legacy / fname, stage / fname)
                                _swap_directory_in_place(stage, target)
                                moved.append(backend)
                                try:
                                    shutil.rmtree(legacy)
                                except Exception:
                                    pass
                            except Exception as e:  # noqa: BLE001 —— 迁移失败不能阻断导入
                                _logger.warning("NER 旧内置模型迁移失败（保留旧目录继续兜底）：%s", e)
                            finally:
                                if tmp is not None and tmp.exists():
                                    shutil.rmtree(tmp, ignore_errors=True)
            finally:
                _MIGRATING_LOCAL["active"] = False
    except TimeoutError:
        # 另一进程正在执行迁移：本进程安静退出，由 _backend_dir 兜底读取旧目录
        return []
    return moved


# 仅打包态执行迁移；源码态 `engine/models/ner_mini_zh` 是开发者本机模型，不能挪走。
if getattr(sys, "frozen", False):
    try:
        _migrate_legacy_bundled_models(Path(__file__).parent / "models", _INSTALL_ROOT)
    except Exception:
        pass


_ACTIVE_BACKEND = BACKEND_BUILTIN
# 用户配置的后端。与 `_ACTIVE_BACKEND` 分开：配置了但没装时**不能**直接切到一个
# 空目录，否则 `is_ner_available()` 变 False，而 `ner_require_complete` 开着时
# 每个请求都会被 503 阻断（一次误点开关就打挂整条链路）。这里回退到上一代可用
# 后端，并把差异透出到状态（`backend_fallback`），不静默。
_REQUESTED_BACKEND = BACKEND_BUILTIN
_BACKEND_FALLBACK = ""
_MODEL_DIR = _backend_dir(_ACTIVE_BACKEND)
# 公开别名：engine_entry 的启动预检（C-3）要把它写进告警文案，
# 让用户知道"该往哪儿放模型"。下划线名保留给模块内既有引用。
MODEL_DIR = _MODEL_DIR
_SESSION = None
_TOKENIZER = None
_ID2LABEL = {}
_INITIALIZED = False
_INIT_FAILED = False
_LAST_ERROR = ""
# 启动预热是否已跑过（批次 8）：只决定「还要不要再预热一次」，不影响懒加载路径。
_WARMED = False
# 实际使用的 ONNX 推理线程数（初始化时确定；C-1 的指标要能看到它）
_INTRA_THREADS = 0

# ── 成本护栏 ──────────────────────────────────────────────────────────────────
# 名字保留 MAX_TEXT_CHARS 是因为它同时是**单次调用**的规模上限（分段粒度），
# 以及 `tests/measure_ner_coverage.py` 的标定基准。
#
# ⚠️ 曾有 2000 字上限，超过就**整条不做 NER**（且只在全局日志里留一行）。实测用户
# 真实流量里出现过 6208 字的单条正文（会话被拼成一个大字符串），那条里的中文人名
# 全部明文上行 —— 比总预算更容易咬人，因为它是「整条不认」而不是「后面的不认」。
# 20000 字是一次止血、2026-09-28 起超长改为**分段识别**（「整条跳过」这条路径彻底
# 消失）；2026-09-30 把段长从 20000 收到 4000，实测（tests/measure_segment_granularity.py）：
#
#   1. **总耗时不变**：窗口总数 = 文本长度 / STRIDE，分段前后一样。20000 字整段冷推，
#      两种段长都是 3.7~4.3s（顺序敏感，差异在噪声内）。段长只改「粒度」，不改「总量」，
#      别指望靠调它提速。
#   2. 收益在**粒度**上：段级缓存变细 —— 客户端每轮重发历史时正文只要有一行变化，
#      旧粒度整叶重推、新粒度只重推变化的那一段。实测 12000 字正文改 1 个字后的
#      第二轮：段长 4000 = 778ms，段长 20000 = 2308ms（3.0 倍）。
#   3. 单段成本从 ≈5.6s 降到 ≈0.5~1.1s（4000 字实测 484ms @4 线程 / 1696ms @1 线程），
#      deadline 收手也不再整段白扔。
MAX_TEXT_CHARS = 4000
# 单窗口 token 硬上限（含 <s>/</s> 两个特殊 token）。BERT 类模型的
# position embedding 只有 512 个位置，超了 ONNX 直接报错（实测 AstrLink 513 token
# 就炸 `Add_1`），而 XLM-R 逐 byte 回退最坏 4 token/字。留 2 个位置给特殊 token。
_MAX_WINDOW_TOKENS = 510
# 分块滑窗参数（2026-12-14：400/350 → 480/420）。
#
# 为什么能加：中文常用字 ≈1 token/字，480 字 + 2 个特殊 token 仍在 `_MAX_WINDOW_TOKENS`
# (510) 之内；罕见字逐 byte 回退时会触发 `_decode_chunks` 里的缩窗保护，不会把整段
# 搞成 infer_failed。
# 为什么要加：真机 `ner_windows` p50 26 / p90 152 / p99 702，`ner_infer_ms` p50 582ms ——
# 每次 ONNX run ≈20ms 固定开销，窗口数就是耗时。480/420 让同样长度的文本少跑 ~15%
# 的窗口，而重叠从 50 字增到 60 字（跨窗实体更不容易被切断）。
# 放在模块级是为了让 `tests/test_noise_governance.py` 能钉住这两条边界。
CHUNK_SIZE = 480
STRIDE = 420
# 批推理窗口数（2026-12-15）。**默认 1 = 逐窗，不启用批处理。**
#
# 为什么默认关（实测，不是保守）：内置模型是 `model_quantized.onnx`（动态量化），
# batch 形状一变，激活的量化区间就变，输出会**实质改变**而不是数值抖动 —
# 同一段 1200 字文本，batch=1 出 179 个实体、batch=4 出 160 个（重叠/边界都变），
# 而耗时几乎不变（403ms → 458ms；1.2 万字时 4833ms → 4747ms，差 1.8%）。
# 也就是说：这一步既没提速、又会改变判定，属于"性能假设被数据推翻"的那类改动。
# 保留实现（`_run_window_logits` 的 padding 路径 + 自动逐窗回退）是因为换到
# 支持 batch 的非量化后端时它可以复用；上线口径必须是 1。
# 环境变量 `MASKIT_NER_BATCH` 可覆盖（1~8），仅供评测使用。
NER_BATCH = max(1, min(8, _env_int("MASKIT_NER_BATCH", 1)))
# 分段时的相邻重叠字数：实体正好落在切点上时，靠重叠区在**别的段**里被完整识别。
# 64 字足以覆盖中文人名/机构/地址的最长形态（实测最长实体 <30 字）。
_LONG_SEG_OVERLAP = 64
# 长文本切段的边界策略（批次 8）：**固定网格 + 吸附**。
# 吸附：每个网格切点向后找最近的换行/句末，切在它之后 —— 固定偏移会把实体劈成
# 两半（窗口边界落在实体中间时，两侧窗口各看到半个，两侧都识别不出）。
# 为什么不用滚动哈希 CDC：CDC 的卖点是「中间插入内容后，后面每段的**内容**不变
# （缓存照常命中）」，但撑住长会话缓存命中的是**叶子级**结果缓存（历史消息每轮
# 逐字节重发，键完全一致），切段只影响单条超长叶子内部；而锚定窗口的 CDC 实现
# 实测在「前置插入」下并不能重同步（窗口锚点会跟着漂），收益未证实。
# 网格间距 = MAX - 回看量 - 吸附量：三段相加正好等于 MAX_TEXT_CHARS，
# 保证每一段都 ≤ MAX（否则 extract_entities 会把这一段再递归切一次）。
_SEG_SNAP = 64
_SEG_GRID = max(1, MAX_TEXT_CHARS - _LONG_SEG_OVERLAP - _SEG_SNAP)
_SEG_BOUNDARY_RX = re.compile("[\n。！？；]")
# 单次调用时间预算（秒）：长度在上限内但推理异常变慢时按时收手，只返回已收集实体。
# 单次调用的推理时间上限（秒）。
#
# ⚠️ 它必须 ≥「一条长度达到 MAX_TEXT_CHARS 的文本能跑完」的耗时**并留出余量**，否则会
# 形成一个很贵的稳态：超时 → `complete=False` → 负缓存**不写**（见 extract_entities
# 里的注释）→ 下一轮同一段文本又从头冷推。
# 实测（`tests/measure_ner_coverage.py`）：20000 字/60KB 需 5588ms；旧的 2.0s 上限下
# 是每轮 2123/2013/2049ms 且缓存条数恒为 0。取 10.0s = 约 1.8 倍余量，因为余量不足时
# 闸门之间就是不自洽的：6.0s 虽然在本机能跑完（5588ms），但机器稍慢或 CPU 受争就退回
# 那个陷阱（实测单位成本 93µs/字节，与机器负载直接相关）。
# 总量仍由请求级预算 `transparent._ner_req_budget` 兜住，单次上限放大更需它兜底。
CALL_BUDGET_S = 10.0
# 结果缓存：同一条文本在长会话里反复出现（系统提示词、重复的历史消息），
# 不缓存就是每次重新推理。键是文本本身，容量固定（OrderedDict LRU），命中即零成本。
#
# ⚠️ 容量值得够**装下一条长会话的全部可识别叶子**（2026-09-24 事故）。
# `mask()` 对每个字符串叶子各调一次，而客户端每轮都把整段历史重发；一条 300+ 条
# 消息的会话叶子数会超过 256，LRU 于是每轮把上一轮的结果整批挤出 → 命中率≈0 →
# 每轮都按冷启动全量重推（实测同一条 6.6MB 会话：冷启 24.7 秒，缓存装得下时第二轮
# 只要 0.7 秒）。代价是一条长会话单个请求 20+ 秒，且脱敏是同步跑在 mitmproxy
# 事件循环上的，整机连接一起冻结。
# 条数与字数是**双重**上限，两者都可配（批次 8：MASKIT_NER_CACHE_MAX /
# MASKIT_NER_CACHE_CHARS）：
# - 条数默认 32768（旧值 4096）：一条 300+ 消息的长会话，每个字符串叶子各占一条，
#   再加上 tool_result 里长正文分段后的段数，4096 条在真实长会话里会被打满，
#   然后 LRU 把上一轮的结果整批挤出 → 命中率≈0 → 每轮按冷启动全量重推。
# - 字数默认 2000 万（旧值 400 万）：值是位置三元组、**不保留原文**（§G1），
#   所以「字数」只是记账口径（缓存覆盖了多少原文长度的识别结果），内存成本远低于
#   字数本身。含中文的长会话总量超过旧上限时，每轮顺序扫描会把上一轮结果全部挤掉。
#
# **低内存画像封顶（2027-01-01）**：条数才是内存的真实驱动（几何级三元组 + int 对象的
# 固定开销），1G 容器默认 32768 条/2000 万字依旧偏大。只缩容量、不动判定：
# `resource_profile.suggest_cache_limits` 给出上限，这里取 min（未给出则沿用默认）。
try:
    import resource_profile as _resource_profile
    _CACHE_CAPS = _resource_profile.suggest_cache_limits() or {}
except Exception:                                   # 纯 stdlib 模块，失败也不影响推理
    _resource_profile = None
    _CACHE_CAPS = {}


def _cache_cap(name, default, floor=0):
    """低内存画像给出的容量上限；没有就用默认值（再兜一个下限）。"""
    try:
        cap = int((_CACHE_CAPS or {}).get(name) or 0)
    except Exception:
        cap = 0
    if cap <= 0:
        return max(floor, int(default))
    return max(floor, min(int(default), cap))


_CACHE_MAX = max(256, _cache_cap("ner_cache_entries_cap",
                                 _env_int("MASKIT_NER_CACHE_MAX", 32768)))
_CACHE_MAX_CHARS = _cache_cap("ner_cache_chars_cap",
                              _env_int("MASKIT_NER_CACHE_CHARS", 20_000_000),
                              floor=1_000_000)
_CACHE = OrderedDict()
_CACHE_CHARS = 0
# 缓存会被多个线程同时碰：代理链路的 `_MASK_POOL` 专职线程 + panel 扩展桥接的
# Flask 线程（两者都会走到 `mask()` → `extract_entities`）。`_CACHE_CHARS` 的
# 读-改-写、以及命中后的 `move_to_end`（查完再动）都不是原子的：前者会漂到与实际
# 内容不符（计数偏高会让缓存被自己挤空，反而废掉这个修复），后者可能撞上并发的
# `popitem` 抛 KeyError。锁只护这两处缓存操作，推理本身不持锁。
_CACHE_LOCK = threading.Lock()
# 缓存命中/未命中计数（与 `_CACHE` 共用 `_CACHE_LOCK`）。
# 为什么要外发：实测同一条内容「冷缓存 58548.9ms / 热缓存 422.7ms」差 138 倍，
# 而在此之前没有任何一处能看见冷热比例 —— 只能人肉翻事件库对比两条 mask_ms。
# 只统计**真的查了缓存**的调用：长度守卫、无汉字早返回、模型不可用都不计入，
# 否则命中率的分母会被这些早返回灌水，读起来像「缓存没用」。
_CACHE_STATS = {"hit": 0, "miss": 0}
# 缓存键改成**进程密钥摘要**（§G1）：以前键是原文本身，等于把原文在内存里的
# 保留窗口延长到整个缓存生命周期（一条长会话动辄几 MB）。现在键是
# HMAC(进程密钥, 检测版本|模型身份|文本)，值只存 (start, end, type) 三元组，
# 命中时用当前文本即时切出 `text` —— 既不保留原文，又保证命中即字节一致。
# 密钥每次进程启动重新生成、不落盘：摘要在本进程外不可逆推，也不给跨进程关联留口子。
_CACHE_KEY = os.urandom(32)
# 检测版本：任何会改变实体的改动（模型/分词/分段/规则口径）都必须 +1，
# 否则进程内会错误复用旧口径的坐标（§G1：“模型更换不得错误复用”）。
# 键里同时含模型目录名，所以换一个 `_MODEL_DIR` 的部署也天然不复用。
_CACHE_DETECT_VERSION = "ner-v3"


def _cache_fingerprint(text: str) -> str:
    """缓存键（也用于负缓存）：进程密钥摘要，不包含原文。"""
    try:
        model_id = str(_MODEL_DIR)
    except Exception:
        model_id = ""
    payload = "%s\x00%s\x00" % (_CACHE_DETECT_VERSION, model_id) + text
    return hmac.new(_CACHE_KEY, payload.encode("utf-8"), hashlib.sha256).hexdigest()
# 超长文本被分段识别的次数与总字数（进程级）。
# 它**不是降级**，所以刻意不进 `_SKIP_STATS`（进那里会被设置页读成「跳过原因」，
# 而分段识别的覆盖范围比旧的整条跳过更全）。只为可观测性留一个出口。
_LONG_SPLIT = {"n": 0, "chars": 0}
# 初始化锁：`_init_ner()` 的双检**不是**原子的，两个线程可以同时通过检查、
# 各建一个 InferenceSession（模型内存与 ONNX 线程双双翻倍，实测过）。
_INIT_LOCK = threading.Lock()


def _required_files(backend):
    return tuple(NER_BACKENDS.get(backend, NER_BACKENDS[BACKEND_BUILTIN])["files"])


def _active_files():
    """当前模型目录对应的必需文件（由**目录名**反推后端）。

    不能用全局 `_ACTIVE_BACKEND` 反查：测试与自建镜像会把 `_MODEL_DIR` 指到任意
    目录（`test_ner_governor` 用临时目录验证初始化原子性），按全局后端查会把
    「目录里文件齐备」误判成「缺模型」，于是 `_init_ner` 直接失败。
    """
    try:
        name = Path(_MODEL_DIR).name
    except Exception:
        return _required_files(BACKEND_BUILTIN)
    for info in NER_BACKENDS.values():
        if info["dir"] == name:
            return tuple(info["files"])
    return _required_files(BACKEND_BUILTIN)


def _is_astr_dir(path) -> bool:
    """该模型目录是不是 AstrLink 形态（用文件存在性判定，不看全局后端）。"""
    try:
        return (Path(path) / "model_int8.onnx").is_file()
    except Exception:
        return False


def _backend_installed(backend):
    """模型文件是否齐备。内置后端允许使用打包目录作为只读兜底。"""
    info = NER_BACKENDS.get(backend) or NER_BACKENDS[BACKEND_BUILTIN]
    for base in (_INSTALL_ROOT / info["dir"], Path(__file__).parent / "models" / info["dir"]):
        if all((base / f).is_file() for f in info["files"]):
            return True
    return False


def _download_file_entries(backend, info):
    """手动安装指引用：列出该后端需要下载的文件（名称/官方地址/大小/SHA256）。

    只做展示，不参与任何校验或下载决策；信任根仍是本地硬编码的 pin，
    手工放置后的文件在重新校验/安装时同样按它核对。
    """
    src = info.get("source") or {}

    def _int_or_zero(value):
        try:
            return int(value or 0)
        except (TypeError, ValueError):
            return 0

    if src.get("type") == "zip":
        url = str(src.get("url") or "")
        name = url.rstrip("/").rsplit("/", 1)[-1] or (str(info.get("dir") or backend) + ".zip")
        return [{
            "name": name,
            "url": url,
            "size": _int_or_zero(src.get("size")),
            "sha256": str(src.get("sha256") or "").strip().lower(),
        }]
    base = str(src.get("base") or "")
    pinned = info.get("pinned_files") or {}
    out = []
    for filename in info.get("files") or ():
        meta = pinned.get(filename) or {}
        out.append({
            "name": filename,
            "url": base + filename,
            "size": _int_or_zero(meta.get("size")),
            "sha256": str(meta.get("sha256") or "").strip().lower(),
        })
    return out


def list_backends():
    """面板/API 用：列出后端、安装状态与来源，不加载模型。"""
    out = []
    for backend, info in NER_BACKENDS.items():
        src = info.get("source") or {}
        out.append({
            "id": backend,
            "name": info["name"],
            "installed": _backend_installed(backend),
            "dir": str(_backend_dir(backend)),
            "files": list(info["files"]),
            "download": "HF int8 ≈36 MiB" if backend == BACKEND_ASTR else "首次下载 ≈77 MiB",
            # 手动安装指引（自动下载失败时的兜底）：kind=zip 解压到 dir；kind=files 逐文件放入 dir。
            "download_kind": "zip" if src.get("type") == "zip" else "files",
            "download_files": _download_file_entries(backend, info),
            # 展示元数据（语义识别页卡片）：未登记的后端回退为空串/False，前端有兜底。
            "desc": info.get("desc", ""),
            "desc_en": info.get("desc_en", ""),
            "languages": info.get("languages", ""),
            "languages_en": info.get("languages_en", ""),
            "name_en": info.get("name_en", ""),
            "size": info.get("size", ""),
            "recommended": bool(info.get("recommended", False)),
        })
    return out


def set_backend(name):
    """切换 NER 后端；未安装时保留上一个可用后端并把原因透出到状态。

    切换必须清缓存与 session：缓存指纹虽含模型目录，旧 session 却会继续用旧权重。

    快路径必须在**拿锁之前**：面板每 2.5s 轮询一次 `/api/status`，而 `_INIT_LOCK`
    还被模型加载（数秒）持有 —— 放在锁内的判断会让状态轮询卡住整个加载期。
    """
    global _ACTIVE_BACKEND, _REQUESTED_BACKEND, _BACKEND_FALLBACK
    global _MODEL_DIR, MODEL_DIR, _SESSION, _TOKENIZER
    global _ID2LABEL, _INITIALIZED, _INIT_FAILED, _LAST_ERROR, _CACHE, _CACHE_CHARS, _WARMED
    name = str(name or BACKEND_BUILTIN).strip().lower()
    if name not in NER_BACKENDS:
        _warn_once("unknown_backend", "未知 NER 后端 %s，回退 builtin" % name)
        name = BACKEND_BUILTIN
    # 回退规则：只有当**当前后端确实可用**时才保留它；一个都没装时就用请求的那个
    # （否则 `_MODEL_DIR` 会指向一个不存在的目录，状态页报“文件缺失”却指向错地方）。
    if _backend_installed(name):
        target = name
    elif _backend_installed(_ACTIVE_BACKEND):
        target = _ACTIVE_BACKEND
    else:
        target = name
    if target == _ACTIVE_BACKEND and _backend_dir(target) == _MODEL_DIR:
        # 模型刚被下载到同一个目录时，上一次的「文件缺失」必须能自行解除：
        # 否则用户点完下载、不重启就永远看不到效果（`_INIT_FAILED` 是粘住的）。
        if _INIT_FAILED and not _INITIALIZED and is_ner_available():
            with _INIT_LOCK:
                _INIT_FAILED = False
                _LAST_ERROR = ""
        _REQUESTED_BACKEND = name
        _BACKEND_FALLBACK = "" if target == name else "所选后端未安装，已在用 %s" % target
        return _ACTIVE_BACKEND
    with _INIT_LOCK:
        new_dir = _backend_dir(target)
        _ACTIVE_BACKEND = target
        _REQUESTED_BACKEND = name
        _BACKEND_FALLBACK = "" if target == name else "所选后端未安装，已在用 %s" % target
        _MODEL_DIR = new_dir
        MODEL_DIR = new_dir
        _SESSION = None
        _TOKENIZER = None
        _ID2LABEL = {}
        _INITIALIZED = False
        _INIT_FAILED = False
        _LAST_ERROR = ""
        _WARMED = False        # 新后端的首次推理钱还没付过，下次 warmup 照跑
        with _CACHE_LOCK:
            _CACHE.clear()
            _CACHE_CHARS = 0
    return _ACTIVE_BACKEND


# ── 按需下载状态（面板轮询进度用）──────────────────────────────────────
_INSTALL_STATE_LOCK = threading.Lock()
_INSTALL_STATE = {
    "active": False, "backend": "", "phase": "", "bytes": 0, "total": 0,
    "started_at": 0.0, "finished_at": 0.0, "ok": None, "error": "",
}


def _install_update(**kw):
    with _INSTALL_STATE_LOCK:
        _INSTALL_STATE.update(kw)


def install_status():
    """当前/最近一次模型下载状态快照（纯数据）。"""
    with _INSTALL_STATE_LOCK:
        st = dict(_INSTALL_STATE)
    st["migrating"] = bool(_MIGRATING_LOCAL.get("active"))
    return st


class ModelInstallError(ValueError):
    """模型安装失败：message 面向用户（中文原因 + 可行动建议），detail 保留技术细节。

    继承 ValueError 以兼容既有按 `ValueError` 捕获校验失败（SHA256/大小不符）的调用方与测试。
    """

    def __init__(self, message, detail=""):
        self.message = str(message or "模型安装失败")
        self.detail = str(detail or "").strip()[:180]
        text = self.message if not self.detail else "%s（%s）" % (self.message, self.detail)
        super().__init__(text[:400])


# 上次中断/崩溃遗留的临时目录前缀（下载期 `.download-*`、迁移期 `.migrate-*`）。
_TEMP_DIR_PREFIXES = (".download-", ".migrate-")


def _cleanup_stale_temp_dirs(max_age_s=3600):
    """清理超过 `max_age_s` 的下载/迁移临时目录。

    进程被杀或断电时 `finally` 不会执行，`.download-*` 会留下整包大小的半成品
    （最大约 77MB）且永不回收。只清陈旧的目录，避免误删另一进程正在用的临时区。
    """
    try:
        entries = list(_INSTALL_ROOT.iterdir())
    except OSError:
        return 0
    now = time.time()
    removed = 0
    for entry in entries:
        if not entry.name.startswith(_TEMP_DIR_PREFIXES):
            continue
        try:
            if now - entry.stat().st_mtime < max_age_s:
                continue
            if entry.is_dir():
                shutil.rmtree(entry)
            else:
                entry.unlink()
            removed += 1
        except Exception:  # noqa: BLE001 —— 清理失败不影响安装主流程
            pass
    return removed


def _install_begin(name, info):
    with _INSTALL_STATE_LOCK:
        if _INSTALL_STATE["active"]:
            raise RuntimeError("已有 NER 模型下载任务在进行中")
        if _MIGRATING_LOCAL.get("active"):
            raise RuntimeError("正在迁移旧版内置模型，请稍后重试")
        _cleanup_stale_temp_dirs()
        pinned = (info or {}).get("pinned_files") or {}
        total_size = 0
        if pinned:
            for meta in pinned.values():
                try:
                    total_size += int((meta or {}).get("size") or 0)
                except (TypeError, ValueError):
                    pass
        try:
            size = total_size or int((info.get("source") or {}).get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        _INSTALL_STATE.update({
            "active": True, "backend": name, "phase": "download",
            "bytes": 0, "total": size, "started_at": time.time(),
            "finished_at": 0.0, "ok": None, "error": "",
        })


def _install_finish(ok, error=""):
    with _INSTALL_STATE_LOCK:
        _INSTALL_STATE.update({
            "active": False, "ok": bool(ok),
            "error": str(error or "")[:400],
            "phase": "done" if ok else "error",
            "finished_at": time.time(),
        })


def _download_candidates(url):
    """候选下载地址：显式覆盖 > 原始官方地址 > GitHub 镜像 > HF 镜像（hf-mirror.com）。

    说明（口径与代码一致）：
    - GitHub 第三方镜像仅在用户显式设置 `MASKIT_NER_GH_MIRROR` 时启用；
    - HuggingFace 默认附带 `https://hf-mirror.com` 作为中国大陆网络回退源，企业/严格出站
      场景可设 `MASKIT_NER_DISABLE_MIRROR=1` 关闭它（出站清单已在 SECURITY.md 登记）；
    - 镜像只提供公开模型字节，信任根是本地硬编码 SHA256/size（pinned_files / source.sha256），
      镜像字节若被篡改会在落地前被哈希校验直接拒绝。
    """
    urls = [url]
    builtin_url = NER_BACKENDS[BACKEND_BUILTIN]["source"]["url"]
    override = (os.environ.get("MASKIT_NER_MODEL_URL") or "").strip()
    if override and url == builtin_url:
        urls.insert(0, override)
    mirror = (os.environ.get("MASKIT_NER_GH_MIRROR") or "").strip()
    if mirror and "github.com/" in url:
        urls.append(mirror.rstrip("/") + "/" + url)
    disable_hf_mirror = str(os.environ.get("MASKIT_NER_DISABLE_MIRROR") or "").strip().lower() in ("1", "true", "yes", "on")
    if "huggingface.co" in url and not disable_hf_mirror:
        urls.append(url.replace("https://huggingface.co", "https://hf-mirror.com", 1))
    return urls


# 下载连接与单次读取的空闲超时（秒）。旧值 180s × 每地址 2 次：连不上 GitHub 时要
# 干等约 6 分钟才报错；socket 超时按单次阻塞计，慢速但持续有数据的下载不会因此中断。
_DOWNLOAD_TIMEOUT_S = 30


def _is_local_write_error(exc):
    """本地写盘失败（磁盘满/只读/无权限）：换镜像重试也没用，应立即给出原因。"""
    if isinstance(exc, urllib.error.URLError):
        return False
    return isinstance(exc, OSError) and getattr(exc, "errno", None) in (
        errno.ENOSPC, errno.EDQUOT, errno.EACCES, errno.EROFS,
    )


def _should_retry_download(exc):
    """4xx（除 408/429）重试同址无意义；其余网络错误/服务端 5xx 允许重试。"""
    if isinstance(exc, urllib.error.HTTPError):
        code = int(getattr(exc, "code", 0) or 0)
        return not (400 <= code < 500 and code not in (408, 429))
    return True


def _friendly_download_error(exc):
    """把底层网络/IO 异常归类成（面向用户的原因与建议, 技术细节）。"""
    detail = ("%s: %s" % (type(exc).__name__, exc)).strip()[:180]
    if isinstance(exc, urllib.error.HTTPError):
        code = int(getattr(exc, "code", 0) or 0)
        if code in (401, 403):
            return ("下载服务器拒绝访问（HTTP %d），可能触发限流或有地区/代理限制，请稍后重试或手动安装" % code, detail)
        if code in (404, 410):
            return ("下载地址无效（HTTP %d），模型文件可能已迁移，请更新客户端或手动安装" % code, detail)
        if code == 429:
            return ("下载请求过于频繁（HTTP 429），请稍后重试", detail)
        if 500 <= code < 600:
            return ("下载服务器暂时不可用（HTTP %d），请稍后重试" % code, detail)
        return ("下载失败（HTTP %d），请稍后重试或手动安装" % code, detail)
    inner = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(inner, (TimeoutError, socket.timeout)) or "timed out" in str(inner).lower():
        return ("连接下载服务器超时，请检查网络或代理设置后重试", detail)
    if isinstance(inner, ssl.SSLCertVerificationError):
        return ("下载服务器证书校验失败，请检查系统时间或代理/证书设置后重试", detail)
    if isinstance(inner, ssl.SSLError):
        return ("与下载服务器建立安全连接失败，请检查网络或代理设置后重试", detail)
    if isinstance(inner, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, http.client.HTTPException)):
        return ("下载过程中连接中断，请检查网络后重试", detail)
    if isinstance(inner, OSError) and getattr(inner, "errno", None) in (errno.ENOSPC, errno.EDQUOT):
        return ("磁盘空间不足，无法保存模型文件，请清理磁盘后重试", detail)
    if isinstance(inner, OSError) and getattr(inner, "errno", None) in (errno.EACCES, errno.EROFS):
        return ("没有权限写入模型目录，请检查目录权限后重试", detail)
    if isinstance(inner, OSError):
        return ("无法连接下载服务器，请检查网络或代理设置后重试", detail)
    return ("模型下载失败，请检查网络后重试", detail)


def _download_file(url, dest, timeout=_DOWNLOAD_TIMEOUT_S, progress=None):
    """下载模型文件并回报字节进度；失败按候选地址依次重试（每地址 2 次）。

    - 进度只增不减：换地址重试从 0 开始时沿用已上报的峰值，界面进度条不回跳；
    - 4xx（除 408/429）立即放弃当前地址；本地写盘错误立即终止重试；
    - 最终失败统一抛 `ModelInstallError`（可读原因 + 技术细节），不再把裸异常
      （`<urlopen error timed out>` 这类）直接展示给用户。
    """
    last_exc = None
    best = 0
    for candidate in _download_candidates(url):
        for _attempt in range(2):
            try:
                req = urllib.request.Request(candidate, headers={"User-Agent": "Maskit-NER-Downloader/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as r, open(dest, "wb") as f:
                    try:
                        total = int(r.headers.get("Content-Length") or 0)
                    except (TypeError, ValueError):
                        total = 0
                    read = 0
                    while True:
                        chunk = r.read(1024 * 1024)
                        if not chunk:
                            break
                        f.write(chunk)
                        read += len(chunk)
                        if read > best:
                            best = read
                        if progress:
                            progress(best, total)
                return
            except Exception as e:  # noqa: BLE001 —— 分类后统一转成 ModelInstallError
                last_exc = e
                if _is_local_write_error(e):
                    msg, detail = _friendly_download_error(e)
                    raise ModelInstallError(msg, detail) from e
                if not _should_retry_download(e):
                    break
    msg, detail = _friendly_download_error(last_exc)
    raise ModelInstallError(msg, detail) from last_exc


def _safe_extract_zip(zip_path, target):
    with zipfile.ZipFile(zip_path) as z:
        for member in z.infolist():
            path = Path(member.filename)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("模型包包含不安全路径")
        z.extractall(target)


def _file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_pinned_files(stage: Path, info: dict) -> None:
    """按本地钉死清单校验模型文件大小与 SHA256（fail-closed：缺清单或缺哈希一律拒绝）。"""
    pinned = info.get("pinned_files") or {}
    for filename in info["files"]:
        meta = pinned.get(filename)
        if not isinstance(meta, dict):
            raise ValueError("模型文件缺少本地钉死校验信息：%s" % filename)
        dest = stage / filename
        if not dest.is_file():
            raise ValueError("模型包缺少文件：%s" % filename)
        expected_size = int(meta.get("size") or 0)
        expected_sha = str(meta.get("sha256") or "").strip().lower()
        if not expected_sha or expected_size <= 0:
            raise ValueError("模型文件钉死校验值不完整：%s" % filename)
        if expected_size and dest.stat().st_size != expected_size:
            raise ValueError("模型文件校验失败：%s 大小不符" % filename)
        digest = _file_sha256(dest).lower()
        if digest != expected_sha:
            raise ValueError("模型文件校验失败：%s SHA256 不符" % filename)


def _install_backend_inner(name, info):
    """下载/校验/解压到 DATA_ROOT/ner-models，成功后再原子替换（不含状态机）。"""
    global _INIT_FAILED, _LAST_ERROR
    _INSTALL_ROOT.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=".download-%s-" % name, dir=str(_INSTALL_ROOT)))
    stage = tmp / "stage"
    stage.mkdir()
    target = _INSTALL_ROOT / info["dir"]
    try:
        src = info["source"]
        if src["type"] == "zip":
            archive = tmp / "model.zip"
            expected_size = int(src.get("size") or 0)
            expected_sha = str(src.get("sha256") or "").strip().lower()

            def _on_bytes(read, total):
                _install_update(phase="download", bytes=read,
                                total=int(total or expected_size or 0))

            _download_file(src["url"], archive, progress=_on_bytes)
            _install_update(phase="verify")
            if expected_size and archive.stat().st_size != expected_size:
                raise ModelInstallError(
                    "模型包校验失败：大小不符（下载内容可能被代理或网络拦截），请重试或手动安装",
                    "期望 %d 字节，实际 %d 字节" % (expected_size, archive.stat().st_size),
                )
            if expected_sha:
                digest = _file_sha256(archive).lower()
                if digest != expected_sha:
                    raise ModelInstallError(
                        "模型包校验失败：SHA256 不符（下载内容可能被代理或网络拦截），请重试或手动安装",
                        "期望 %s…，实际 %s…" % (expected_sha[:12], digest[:12]),
                    )
            _install_update(phase="extract")
            try:
                _safe_extract_zip(archive, stage)
            except zipfile.BadZipFile as e:
                raise ModelInstallError("模型包解压失败：压缩包损坏或不是有效的模型包，请重试或手动安装", str(e)) from e
            except OSError as e:
                msg, detail = _friendly_download_error(e)
                raise ModelInstallError("模型包解压失败：%s" % msg, detail) from e
        elif info.get("pinned_files"):
            # 信任根在本地代码：不下载、不信任远端 CHECKSUMS.json（避免同源自证与 TOCTOU），
            # 直接按钉死 commit 拉取 5 个必需文件并按本地 pin 逐一校验。
            pinned = info["pinned_files"]
            try:
                total_bytes = sum(int((pinned.get(f) or {}).get("size") or 0) for f in info["files"])
            except (TypeError, ValueError):
                total_bytes = 0
            done_bytes = 0
            for filename in info["files"]:
                dest = stage / filename
                base_done = done_bytes

                def _on_file_progress(read, _total, _base=base_done):
                    _install_update(phase="download", bytes=min(total_bytes or _base + read, _base + read),
                                    total=total_bytes)

                try:
                    _download_file(src["base"] + filename, dest, progress=_on_file_progress)
                except ModelInstallError as e:
                    raise ModelInstallError("模型文件 %s 下载失败：%s" % (filename, e.message), e.detail) from e
                _install_update(phase="verify", bytes=base_done, total=total_bytes)
                meta = pinned.get(filename) or {}
                expected_size = int(meta.get("size") or 0)
                expected_sha = str(meta.get("sha256") or "").strip().lower()
                if expected_size and dest.stat().st_size != expected_size:
                    raise ValueError("模型文件校验失败：%s 大小不符" % filename)
                if not expected_sha or _file_sha256(dest).lower() != expected_sha:
                    raise ValueError("模型文件校验失败：%s SHA256 不符" % filename)
                done_bytes += (dest.stat().st_size or expected_size)
            _install_update(phase="verify", bytes=done_bytes, total=total_bytes)
        else:
            # 兼容未来自定义非 pin source：也必须 fail-closed 要求每个文件都有明确 sha256。
            _install_update(phase="download")
            checksums_path = stage / "CHECKSUMS.json"
            _download_file(src["base"] + str(src.get("checksums") or "CHECKSUMS.json"), checksums_path)
            checksums = json.loads(checksums_path.read_text(encoding="utf-8"))
            for filename in info["files"]:
                dest = stage / filename
                _download_file(
                    src["base"] + filename, dest,
                    progress=lambda read, total: _install_update(
                        phase="download", bytes=read, total=int(total or 0)))
                meta = checksums.get(filename) or {}
                if not meta.get("sha256"):
                    raise ValueError("模型文件缺少远端 SHA256 声明（fail-closed）：%s" % filename)
                if meta.get("size") and dest.stat().st_size != int(meta["size"]):
                    raise ValueError("模型文件校验失败：%s 大小不符" % filename)
                digest = _file_sha256(dest).lower()
                if digest != str(meta["sha256"]).lower():
                    raise ValueError("模型文件校验失败：%s SHA256 不符" % filename)
        missing = [f for f in info["files"] if not (stage / f).is_file()]
        if missing:
            raise ValueError("模型包缺少文件：%s" % "、".join(missing))
        _install_update(phase="replace")
        # 跨进程安装互斥锁：与旧版模型迁移共用同一把排他锁，避免迁移/安装并发改名目标目录。
        try:
            with _model_dir_file_lock(_INSTALL_ROOT / _INSTALL_LOCK_FILE, exclusive=True, timeout_s=30):
                with _SWAP_THREAD_LOCK:
                    _swap_directory_in_place(stage, target)
        except TimeoutError as e:
            raise ModelInstallError("另一个模型安装或迁移任务正在进行，请稍后重试", str(e)) from e
        except OSError as e:
            raise ModelInstallError(
                "模型文件替换失败（文件可能被其他程序占用），请关闭占用后重试", str(e)
            ) from e
        # 装完立即解除「模型文件缺失」的失败态（否则用户装完不重启永远看不到效果）。
        if name == _REQUESTED_BACKEND:
            _INIT_FAILED = False
            _LAST_ERROR = ""
        return {"ok": True, "backend": name, "dir": str(target)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def install_backend(name):
    """下载/更新指定后端模型到 DATA_ROOT/ner-models，成功后再原子替换。

    全程不碰当前在用的模型目录：先下载+校验到临时区，再 rename 交接。
    任何一步失败都把旧的换回去（Windows 上偶发 rename 失败时不能把用户搞成无模型）。
    状态写入与后台线程安装（`start_install_backend`）完全一致。
    """
    info = NER_BACKENDS.get(name)
    if not info:
        raise ValueError("未知 NER 后端：%s" % name)
    _install_begin(name, info)
    try:
        result = _install_backend_inner(name, info)
    except Exception as e:
        _install_finish(False, e)
        raise
    _install_finish(True)
    return result


def start_install_backend(name):
    """后台线程下载（面板 202 + 进度轮询用）。

    返回 (started, status)：已有任务在跑时 started=False（不抛错，UI 直接继续轮询）。
    """
    info = NER_BACKENDS.get(name)
    if not info:
        raise ValueError("未知 NER 后端：%s" % name)
    try:
        _install_begin(name, info)
    except RuntimeError:
        return False, install_status()

    def _worker():
        try:
            _install_backend_inner(name, info)
        except Exception as e:  # noqa: BLE001
            _install_finish(False, e)
        else:
            _install_finish(True)

    threading.Thread(target=_worker, daemon=True, name="ner-model-install").start()
    return True, install_status()


# 含汉字判定（编译一次）：整叶早返回与窗口级跳过共用，别在热路径上重复写字符比较。
_CJK_RX = re.compile("[\u4e00-\u9fff]")

# 占位符形态（与 transparent._PLACEHOLDER_RX 同口径）。
#
# 为什么要在这里再写一份（2026-11-02）：`ner_engine` **不能 import transparent**
# （transparent 在导入闭包里 import 本模块，反向引用就是循环导入），所以这两份
# 正则必须手工保持同口径。下方 `test_placeholder_rx_parity` 用例锁住它 ——
# 两边漂移会让早退判据失效（轻则白白多推理，重则把含明文的叶子当成"已遮完"跳过）。
#
# 后缀与 transparent 一致：6 位 hex（旧）或 6 位纯辅音（新）。
# 标签字符类含 CJK（自定义词库的中文分类名会原样进 token，如 `{{人名_bcdfgh}}`）——
# 这一份必须跟得上：漏改会让早退判据失效（把已遮的叶子当待扫文本，白跑推理），
# 更坑的是 `_ner_entity_spans` 也靠它切分区，不认中文标签就可能把标签文字
# 当成人名再遮一次。
_PLACEHOLDER_ANY_RX = re.compile(
    r"\{\{[A-Z0-9\u4e00-\u9fff]{1,12}_(?:[0-9a-f]{6}|[bcdfghjkmnpqrstvwxz]{6})\}")


def _is_fully_placeholderized(text: str) -> bool:
    """文本是否**已全部**由占位符 + 标点/空白组成（没有可能待识别的中文实体）。

    这是**零风险早退**（2026-11-02 性能优化），不是近似：
      · 判据是「把所有占位符删掉后，剩下的字符里**没有任何汉字**」。
      · 一个汉字都不剩 → 内置引擎（中文 BERT，只认 NAME/ORG/ADDR）不可能产出实体；
        推理必然返回空，跳过与不跳过**结果逐字节相同**。
      · 只要还剩**一个**汉字就返回 False，走正常推理 —— 宁可多算，不可漏扫。

    命中场景（真机里大量存在）：客户端把上一轮已脱敏的历史原样发回时，
    消息内容里敏感实体已经是 `{{NAME_xxx}}`，剩下的只有标签/标点/英文。
    这些叶子每轮都跑一次 50~250ms 的推理，纯属浪费。

    ⚠️ **只适用于内置后端**：AstrLink 要识 ASCII 邮箱/IP/凭据，英文叶子必须照扫。
    它对应的早退判据是 `_is_only_placeholders`（连字母数字都不剩）。
    """
    if not text:
        return True
    try:
        rest = _PLACEHOLDER_ANY_RX.sub("", text)
    except Exception:
        return False        # 正则异常时保守：照常推理
    return _CJK_RX.search(rest) is None


# 字母/数字（含全角与各类字母表）：`_is_only_placeholders` 的判据。
_ALNUM_RX = re.compile(r"[^\W_]", re.UNICODE)


def _is_only_placeholders(text: str) -> bool:
    """删掉占位符后**连一个字母/数字都不剩** → 任何后端都不可能产出实体。

    与 `_is_fully_placeholderized` 的区别：那个看「没汉字就跳」（内置中文 BERT 专用），
    这个看「连字母数字都没了」，两个后端都安全。AstrLink 的实体（邮箱/IP/日期/
    凭据）至少要包含字母或数字，纯标点/空白不可能被标出来。
    """
    if not text:
        return True
    try:
        rest = _PLACEHOLDER_ANY_RX.sub("", text)
    except Exception:
        return False
    return _ALNUM_RX.search(rest) is None

# ── 代码标识符过滤（2026-10-16 真机事件库实测后加） ───────────────────────
#
# 现象：`JSON.parse`（label=NAME, length=10）、`FSPAGE_9105`、`TRyJbxxDshVO\``
# 这类代码片段里的标识符被中文 BERT 判成人名/机构名。当日 NAME 命中 3162 次，
# 其中 **1882 次原文以 ASCII 字母开头**（`u*` 长度 2、`n******r` 长度 8…），
# 几乎全是变量名/方法名。后果比「多掩码一个词」严重得多：请求里的代码被改成了
# 占位符，模型据此分析/改代码必然出错，而用户只看到「AI 答得不对」，
# 根本归因不到脱敏层。
#
# 为什么已有的「纯英文/代码窗口直接跳过」挡不住：那道闸的判据是**整段无汉字**
# （`_CJK_RX.search(text) is None`），而带中文注释或中文字符串的代码块照常进
# 推理，subword 就把其中的 ASCII 标识符切成了「人名」。
#
# 代价取向：**宁可漏掩码，不可误掩码**。过滤掉的全是 ASCII 标识符形态，而本引擎
# 本来就只负责**中文**人名/机构/地址；英文人名（`John Smith`）含空格不受影响，
# 首字母大写的单个英文词（`John`）也仍交给模型判断。
_IDENT_RX = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
# 人名形态的单个词：首字母大写、其余字母任意（`John` / `McDonald` / `Jean`）。
# 只用于「含空白」分支判定：`John Smith` 保留，`Paseo daemon`（进程名）过滤。
# 放宽到 `[A-Za-z]*` 而不是 `[a-z]*`，是为了不误伤 `McDonald` / `DeVries` 这类真人名。
_PERSON_WORD_RX = re.compile(r"^[A-Z][A-Za-z]*$")
# 以非字母数字起头的残片（`-function` / `.env` / `/usr`）：人名与机构名不会长这样。
# 专门接住 `-` 打头的 span —— `-` **不能**进 `_CODE_PUNCT`（会误伤 `Jean-Luc`），
# 但以它**开头**的实体可以确定不是人名（2026-11-03 真机：`-function` 被 BERT
# 判成 ORG，登记后跨叶子部分未遮，383 次 `egress_verify` flagged）。
_LEADING_PUNCT_RX = re.compile(r"^[^A-Za-z0-9]")
# 全小写的 ASCII 复合词（`hugging-face` / `home-assistant` / `next.js`）：域名、包名、
# 项目名形态。`-` 故意**不**进 `_CODE_PUNCT`（否则 `Jean-Luc` / `O'Brien` 这类首字母
# 大写的英文人名会被一起误伤），代价是 `hugging-face` 这种全小写串会漏到模型里被判
# 成人名（2026-10-28 真机：长度 12、全小写、单 `-` 的英文复合词被判 NAME，
# 连续 35 轮打码 + 出口复检 flagged）。本判据只收**全小写**形态，与步骤 3 互补。
_LOWER_COMPOUND_RX = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)+$")
# 双段首字母大写英文人名（`Jean-Luc` / `Anne-Marie`）：与技术连字符词（`UTF-8` / `X-Shield-Token`）区分。
_CAPITALIZED_HYPHEN_NAME_RX = re.compile(r"^[A-Z][a-z]+-[A-Z][a-z]+$")
# 代码标点：含 `-` 以外的技术符号，不收 `- , ; ' "`（避免误伤 `Jean-Luc` / `O'Brien`）。
_CODE_PUNCT = "._$`()[]{}<>/\\:=+*&|!#%@^~"


def _looks_like_code_identifier(text) -> bool:
    """ASCII 代码标识符与非实体编号形态（`JSON.parse` / `5803` / `UTF-8`）→ True。

    判据顺序（先宽后窄，含汉字的直接放过）：
      1. 含汉字 → False（中文实体正是本引擎的职责，绝不插手）；
      2. 含空白 → 仅当**每个词都是人名形态**（首字母大写）→ False；
         否则 True（`Paseo daemon` 这类进程名/产品名）；
      3. 不含任何英文字母（纯数字/日期/版本号/端口等）→ True；
      4. 含 ASCII 数字的单个非汉字 token（`UTF-8` / `SHA-256` / `WebView2` / `GLM-5`）→ True；
      5. 含 `-` 的连字符复合词：仅放行两段首字母大写人名（`Jean-Luc`），其余过滤；
      6. 含代码标点 → True（`JSON.parse`、`obj.field`、`arr[i]`）；
      7. 全小写复合词 / 首字符非字母数字 → True（`hugging-face`、`-function`）；
      8. 纯 ASCII 标识符：全大写（常量）或首字母小写（变量）→ True；
      9. 其余（首字母大写的纯字母词，如 `John`）→ False，交回模型判断。
    """
    t = str(text or "")
    if not t or _CJK_RX.search(t):
        return False
    if any(ch in t for ch in " \t\r\n"):
        # 含空白：只有每个词都像人名（首字母大写）才放行。
        # 这一条必须比旧实现严格 —— 否则 `Paseo daemon`（第 2 词全小写）永远漏网。
        words = [w for w in t.split() if w]
        if not words:
            return True
        return not all(_PERSON_WORD_RX.match(w) for w in words)
    if not any(("A" <= ch <= "Z" or "a" <= ch <= "z") for ch in t):
        return True
    if any("0" <= ch <= "9" for ch in t):
        return True
    if "-" in t and not _CAPITALIZED_HYPHEN_NAME_RX.match(t):
        return True
    if _LOWER_COMPOUND_RX.match(t):
        return True
    if any(ch in _CODE_PUNCT for ch in t):
        return True
    if _LEADING_PUNCT_RX.match(t):
        return True
    if not _IDENT_RX.match(t):
        return False
    return bool(t.isupper() or t[:1].islower())


def _cgroup_cpu_quota():
    """容器 CPU 配额（核数，可为小数）；无配额或读不到返回 None。只读 /sys，不抛异常。"""
    try:
        with open("/sys/fs/cgroup/cpu.max", "r", encoding="ascii") as f:      # cgroup v2
            parts = f.read().split()
        if parts and parts[0] != "max":
            quota = float(parts[0])
            period = float(parts[1]) if len(parts) > 1 else 100000.0
            return quota / period if quota > 0 and period > 0 else None
        return None
    except (OSError, ValueError, IndexError):
        pass
    try:                                                                      # cgroup v1
        with open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", "r", encoding="ascii") as f:
            quota = float(f.read().strip())
        with open("/sys/fs/cgroup/cpu/cpu.cfs_period_us", "r", encoding="ascii") as f:
            period = float(f.read().strip())
        return quota / period if quota > 0 and period > 0 else None
    except (OSError, ValueError):
        return None


def effective_cpu_count():
    """本进程**实际可用**的核数：亲和性掩码与 cgroup 配额取小，至少 1。

    为什么不用 `os.cpu_count()`：它报的是宿主机核数。`docker run --cpus=2` 跑在 16 核
    宿主上时它返回 16，于是 ONNX 开 4 线程、脱敏池开 4 个 worker、预算按 4 核给 ——
    容器被 CFS 限流成"2 核持续 100%"（2c4g VPS 用户报障的形态之一）。
    `os.process_cpu_count()`（3.13）只认亲和性、不认配额，所以两者都要看。
    配额向上取整（1.5 核按 2 算）：向下取整会让 1.5 核的容器只开 1 线程，白丢半核。
    """
    getter = getattr(os, "process_cpu_count", None) or os.cpu_count
    cores = getter() or os.cpu_count() or 2
    quota = _cgroup_cpu_quota()
    if quota:
        cores = min(cores, max(1, int(-(-quota // 1))))
    return max(1, int(cores))


def _intra_threads():
    """每次推理的 ONNX 线程数（A-4）。

    硬编码 4 在弱机 / 小容器上是灾难：4 个线程抢 1~2 个核，比单线程还慢，
    而"看起来开了 NER"的用户完全无从归因。默认按核数自适应，可覆盖。

    **上档（2027-01-01）**：16 核机器上旧默认恒为 4，一半 CPU 白放着。同一份
    `model_quantized.onnx` 单窗口墙钟实测（本机 16 线程、ONNX intra-op）：
        线程数   180 字   480 字
          1     85.0ms  267.9ms
          2     49.4ms  148.0ms
          4     32.4ms   85.0ms
          6     26.6ms   66.5ms
          8     26.5ms   64.0ms
         16     27.6ms   61.0ms
    → 6 线程已拿到 8 线程的 78% 收益，8→16 只再多 4%。所以取
    「每路并发可分的核数」= 核数 / 在途许可（`_SEM_PERMITS`），再钳到 6：
    16 核（许可 2）→ 6 线程 × 2 路 = 12 线程，给脱敏池 / OCR / 面板留 4 核。

    弱机口径**逐项不变**（1 核→1、2 核→2、4 核→4、6 核→4）：那里每路并发本来就
    分不到 4 个核，多开线程只会互相抢核 —— 这正是本函数当初按核数自适应的理由。
    """
    # 用 effective_cpu_count()：容器里 `--cpus=1.5` 时按宿主核数开线程
    # 只会互相抢核（比单线程还慢），还会把 CFS 配额吃满。
    cores = max(1, int(effective_cpu_count()))
    # `_SEM_PERMITS` 定义在本函数之后（首个调用点在 `_NER_BUDGET_MS_PER_S`，那时已就绪），
    # 用 globals 取是为了让「测试提前 patch 并调用」不会 NameError；取不到就按同一
    # 公式现算一份（与本文件 `_NER_CONCURRENCY`/`_SEM_PERMITS` 同口径）。
    permits = globals().get("_SEM_PERMITS")
    if not permits:
        conc = max(1, min(4, (cores + 3) // 4))
        permits = min(2, conc)
    default = min(6, max(min(4, cores), cores // max(1, int(permits))))
    return max(1, min(16, _env_int("MASKIT_NER_THREADS", default)))


# ── B-2：进程级治理器 ────────────────────────────────────────────────────────
# 为什么需要：每个 InferenceSession 自带 `intra_op_num_threads` 个 ONNX 线程，
# 多请求并发推理 = 线程数乘性叠加。请求级预算（transparent._ner_req_budget）
# 只管"单个请求能用多久"，管不住"同时有几个请求在推理"，于是长会话 + 重试风暴
# 下会把 CPU 吃满（本次故障的 CPU 归因之一）。
#
# 并发上限：CPU 少的机器上并发推理只是互相抢核（弱机 / 小容器恒为 1）。
# 判据是 effective_cpu_count()（亲和性掩码 ∩ cgroup 配额），不是 os.cpu_count()：
# 16 核宿主上 `docker run --cpus=2` 时后者返回 16，于是并发被开成 2、ONNX 线程被
# 开成 4，容器被 CFS 限流成「2 核持续 100%」—— 正是 2c4g VPS 用户报障的形态。
#
_NER_CONCURRENCY = max(1, _env_int(
    "MASKIT_NER_CONCURRENCY", max(1, min(4, (effective_cpu_count() + 3) // 4))))
# 瞬时并发闸与每秒预算解耦（2026-12-31 CPU 尖峰治理）：
# 预算额度（_NER_CONCURRENCY × 线程数 × 750）随线程数同步伸缩（16 核：4×6×750 = 18000
# CPU-ms/s），绝不因压峰值而砍长上下文/严格模式通过率；但 _SEM 实际发放的在途许可默认最多
# 2 路，使同时在跑的 ONNX 线程是 2×6=12（16 核上留 4 核给脱敏池/OCR/面板），多请求并发时
# 的 CPU 瞬时尖峰减半，洪峰由令牌桶平滑限流。预算/实际在跑线程的比值恒为 1.5（4/2×0.75），
# 抬线程数不会改变限流口径，只是让同样的额度对应更快的墙钟。
# 显式设置 MASKIT_NER_CONCURRENCY 或 MASKIT_NER_SLOTS 时以用户指定为准。
_SEM_PERMITS = max(1, min(_NER_CONCURRENCY, _env_int(
    "MASKIT_NER_SLOTS",
    _NER_CONCURRENCY if (os.environ.get("MASKIT_NER_CONCURRENCY") or "").strip()
    else min(2, _NER_CONCURRENCY))))
_SEM = threading.Semaphore(_SEM_PERMITS)
_SEM_STATS = {"inflight": 0, "peak_inflight": 0, "waits": 0,
              "wait_ms_total": 0.0, "wait_ms_max": 0.0, "timeouts": 0}
# `_SEM` 只限"同时在推理的数量"，不保护这几个计数器的读改写：`inflight += 1` 是
# 三步，并发下会丢更新，于是 `inflight` 会漂（明明没人在推理却显示 >0，或峰值偏低），
# 而它正是 `/api/engine/metrics` 与自检拿来判断"语义识别吃不吃满"的依据。
# 这组计数器是**诊断口径**，漂了不会影响脱敏正确性，所以只加一把轻量锁，不上原子库。
_SEM_STATS_LOCK = threading.Lock()

# 预算容量 = 「NER 线程池最多能吃多少 CPU」的 75%，即
# `并发 × ONNX 线程数 × 1000 × 0.75`。
# ⚠️ 不是「物理核数 × 750」：旧口径是把**墙钟**记成容量（并发 × 750），等价的实际
# CPU 就是 `并发 × 线程数 × 750`；改成 CPU 毫秒后容量必须同步换算，否则 16 核机器
# 上的允许量会平白翻倍。弱机 / 容器上的效果与旧口径**完全一致**（2 核：1×2×750=1500）。
_NER_BUDGET_MS_PER_S = max(50, _env_int(
    "MASKIT_NER_BUDGET",
    int(_NER_CONCURRENCY * _intra_threads() * 1000 * 0.75)))
# 桶的**容量**（一次性可透支的突发额度）与**回血速率**分离（2026-12-15）。
#
# 旧实现两者是同一个数（容量 = 每秒速率 = 12000 CPU-ms），于是容量只有「全速跑
# 1 秒」那么多；而单条请求的额度是 `ner_req_budget_s`（默认 10s 墙钟 × 4 线程 =
# 40000 CPU-ms），**单向就比整个桶大 3.3 倍**。结构上的结果：一条长会话（客户端
# 每轮重发整段历史）自己就能把桶打到欠账下限，后面所有请求只能等 2 秒再降级——
# 这就是事件库里 `budget_exhausted` 忽高忽低（1.4% / 15% / 31%）的来源。
#
# 分离后：速率仍是 12000 CPU-ms/s（长期上限不变，CPU 峰值由 `_SEM` 4 路把着，
# 与桶无关），容量放大到 4 秒的量，足以吃下一条长请求的突发，又不至于让
# 后续请求饿死（最坏等 4 秒回满，仍受 `_NER_BUDGET_WAIT_MS` 的 2 秒等待窗约束）。
_NER_BUCKET_CAP_MS = max(_NER_BUDGET_MS_PER_S, _env_int(
    "MASKIT_NER_BURST_MS", int(_NER_BUDGET_MS_PER_S * 4)))
_BUCKET_LOCK = threading.Lock()
_BUCKET = {"tokens": float(_NER_BUCKET_CAP_MS), "ts": time.monotonic()}
# 额度不足时的**有界等待**上限（毫秒，0 = 退回“直接跳过”的旧行为）。
#
# 为什么从“绝不等待”改成“有界等待”：桶的语义是**长期速率**，持续过载时无界
# 等待会让请求永不返回；而等待会占住脱敏 worker（正是 0.6.0 要消的队头阻塞）。
# 所以只在短窗口内等（默认 2s，且不超过本轮剩余 deadline）：等到就照常推理，
# 等不到仍按原策略降级（记 global_throttled、不阻断、不断链）。
_NER_BUDGET_WAIT_MS = max(0, min(10000, _env_int("MASKIT_NER_WAIT_MS", 2000)))
# 单位成本（**CPU** 毫秒/字符）：实测 1204 字一次推理墙钟 168ms × 4 线程 = 672 CPU-ms
# → 0.56 CPU-ms/字（本机 16 核、ONNX intra-op 4）。
# 2026-12-15 复测发现这个估值**偏低一倍多**（旧值按单句密排文本量的最优情况取的，
# 真实会话里实体密、标点多、窗口重叠也多）：
#   1200 字 389ms × 4 = 1556 → 1.30；8000 字 3245ms × 4 = 12980 → 1.62；
#   32000 字 10294ms × 4 = 41176 → 1.29。
# 取 1.3（贴近实测下限）。低估的代价不是"变慢"而是**准入判断失真**：以为还够、
# 跑完再追缴，桶比预期更早见底，于是 `budget_exhausted` 集中爆发（事件库里
# 1.4% / 15% / 31% 的波动就是这么来的）。
# 用途只有一个 —— **动手前估个价**，好决定桶里的余额够不够；估错不影响正确性，
# 结算时按实际 CPU 开销追平（见 `_bucket_settle`）。
_EST_CPU_MS_PER_CHAR = 1.3
# AstrLink int8 实测（2026-12-09 本机，400 字，4 线程）：墙钟 29.3ms × 4 ≈ 117 CPU-ms
# → 0.29 CPU-ms/字，约为内置模型的 1/3。按每后端估值：用内置的数给 AstrLink 估价
# 会把额度预支一倍多，短叶子明明能跑也会被拉去等待。
_EST_CPU_MS_PER_CHAR_BY_BACKEND = {
    BACKEND_BUILTIN: _EST_CPU_MS_PER_CHAR,
    BACKEND_ASTR: 0.3,
}
_SEM_WAIT_MAX_S = 2.0


def _est_cpu_ms_per_char(backend: Optional[str] = None) -> float:
    return float(_EST_CPU_MS_PER_CHAR_BY_BACKEND.get(
        backend or _ACTIVE_BACKEND, _EST_CPU_MS_PER_CHAR))


def _bucket_take(est_ms, now=None):
    """尝试预支 est_ms 的推理额度；余额不足返回 False（本函数**不等待**）。

    等多久由调用方决定（见 `_bucket_wait`）：等待会把压力转成用户可见的延迟，
    而语义识别是“尽力而为”的增强项，确定性规则（正则 + 词表）才是脱敏的底线。
    所以只能按“本轮还剩多少时间”给一个小的等待窗口，不能在这里盲等。
    """
    now = time.monotonic() if now is None else now
    with _BUCKET_LOCK:
        elapsed = now - _BUCKET["ts"]
        if elapsed > 0:
            _BUCKET["tokens"] = min(float(_NER_BUCKET_CAP_MS),
                                    _BUCKET["tokens"] + elapsed * _NER_BUDGET_MS_PER_S)
            _BUCKET["ts"] = now
        if _BUCKET["tokens"] < est_ms:
            return False
        _BUCKET["tokens"] -= est_ms
        return True


def _bucket_wait(est_ms, timeout_s):
    """在有界时间内等够 est_ms 额度：等到就取走并返回 True，超时返回 False。

    有界是硬约束：桶的语义是长期速率，持续过载时“等到有额度”可能永远不成立，
    而无界等待会占住脱敏 worker（正是 0.6.0 要消除的队头阻塞）。所以只在调用方
    给的小窗口（默认 2s，且不超过本轮剩余 deadline）内小步轮询。
    """
    end = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        left = end - time.monotonic()
        if left <= 0 or _cancelled() or _current_deadline() is None:
            return False
        if _bucket_take(est_ms):
            return True
        time.sleep(min(0.05, left))


def _bucket_refund(ms):
    """全额退还一次预支（拿到额度后没跑成：取消、等不到槽位、初始化失败）。"""
    if ms <= 0:
        return
    with _BUCKET_LOCK:
        _BUCKET["tokens"] = min(float(_NER_BUCKET_CAP_MS), _BUCKET["tokens"] + float(ms))


# 结算时允许余额为负（欠账），但下限钳在 -容量：一次推理的真实 CPU 开销可能远超
# 预估价，不欠账的话「超用」永远不体现在后续准入上，预算就又变回纸面上的数字。
# 钳一个下限是为了避免一次极端超时（CALL_BUDGET_S × 多线程）把桶压到很深的负数，
# 让后续请求长时间完全拿不到语义识别。
_BUCKET_DEBT_FLOOR = -float(_NER_BUCKET_CAP_MS)


def _cpu_threads():
    """本次推理实际会占用的 CPU 线程数（未初始化时按配置推算，不加载模型）。"""
    return max(1, int(_INTRA_THREADS or _intra_threads()))
def _bucket_settle(est_ms, actual_ms):
    """按实际 CPU 开销结算：估高了退还，估低了**追缴**（允许余额为负）。

    与「只退不追」的旧口径的区别就在这里：旧实现写的是 `max(0, est - actual)`，
    于是「预估价被夹到桶容量」之后的那部分超支永远不记账 —— 长文本连续准入、
    桶看起来一直是满的，而机器早就跑满了（批次 8 的 CPU 归因）。
    """
    delta = float(est_ms) - float(actual_ms)
    with _BUCKET_LOCK:
        if delta >= 0:
            _BUCKET["tokens"] = min(float(_NER_BUCKET_CAP_MS),
                                    _BUCKET["tokens"] + delta)
        else:
            _BUCKET["tokens"] = max(_BUCKET_DEBT_FLOOR, _BUCKET["tokens"] + delta)


def _empty_metrics():
    return {"init_ms": 0.0, "infer_ms": 0.0, "budget_wait_ms": 0.0,
            "sem_wait_ms": 0.0, "global_throttled": 0, "sem_timeout": 0,
            "calls": 0, "windows": 0, "cache_hit": 0, "cache_miss": 0,
            "batch_fallback": 0}


# ── 后台补全：被预算截断的叶子在空闲时补算（2027-01-01）────────────────────
# 现象（本机事件库 4000 条 MASK 实测）：`ner_windows` ≥50 的请求占 11%，其中
# 41%~98% 的叶子被 `budget_exhausted` / `deadline` 截断；而**残缺结果不进缓存**
# （审计 M6），于是下一轮客户端重发整段历史时，同一批叶子又从零开始吃预算 ——
# 「对话越多越慢、越用越漏」的自我维持机制。前台预算不能抬（单条请求至多 10s，
# 否则撞客户端解包超时），所以把它挪到**空闲时间**：截断时把文本排进有界队列，
# 后台只在「没有前台请求在跑、令牌桶余额过半、并发槽位空闲」时用**同一条推理路径**
# （`_extract_uncached`）补算并写 L1 缓存。下一轮到达时直接命中，预算自然够往后推。
#
# 低配机隔离（用户要求 2027-01-01）：**只有第二路并发许可时才开**（`_SEM_PERMITS>=2`）。
# 1~4 核机器上后台一旦占住唯一槽位，前台就要等 2s 后按 `sem_timeout` 降级 ——
# 后台补全反而制造漏码，所以那里恒关。`MASKIT_NER_BACKFILL=0/1` 可强制关闭/开启。
_BACKFILL_MODE = (os.environ.get("MASKIT_NER_BACKFILL") or "auto").strip().lower()
_BACKFILL_ITEM_BUDGET_S = 8.0
_BACKFILL_MIN_BUCKET = 0.5          # 桶里至少剩一半额度才动手（另一半留给前台突发）
_BACKFILL_MAX_ITEMS = max(8, _env_int("MASKIT_NER_BACKFILL_ITEMS", 128))
_BACKFILL_MAX_CHARS = max(200_000, _env_int(
    "MASKIT_NER_BACKFILL_CHARS",
    1_000_000 if (_CACHE_CAPS or {}).get("low_memory") else 4_000_000))
_BACKFILL_MIN_CHARS = 8             # 更短的叶子调度成本抵不上收益
_BACKFILL_LOCK = threading.Lock()
_BACKFILL_COND = threading.Condition(_BACKFILL_LOCK)
_BACKFILL_Q = deque()               # [(缓存键, 文本)]；键只在本进程内用于去重
_BACKFILL_SEEN = set()
_BACKFILL_CHARS = 0
_BACKFILL_STATS = {"queued": 0, "done": 0, "filled": 0, "dropped": 0,
                   "deduped": 0, "preempted": 0, "throttled": 0}
_BACKFILL_STARTED = [False]
# 前台一开工就置位，后台在**下一个窗口边界**收手。只对后台线程生效（thread-local 判据），
# 前台自己的 deadline 语义不变（见 `_stopped`）。
_BG_PREEMPT = threading.Event()


def _backfill_allowed():
    """后台补全是否可用（低配机恒关，理由见本节头注释）。"""
    if _BACKFILL_MODE in ("0", "off", "false", "no", "disable", "disabled"):
        return False
    if _BACKFILL_MODE in ("1", "on", "true", "yes", "enable", "enabled"):
        return True
    return _SEM_PERMITS >= 2


def _backfill_bump(key):
    with _BACKFILL_LOCK:
        _BACKFILL_STATS[key] = _BACKFILL_STATS.get(key, 0) + 1


def _backfill_stats():
    """后台补全快照（`status()` 可见：它不是降级，但必须能观测）。"""
    with _BACKFILL_LOCK:
        out = dict(_BACKFILL_STATS)
        out.update({"enabled": bool(_backfill_allowed()),
                    "queued_now": len(_BACKFILL_Q),
                    "queued_chars": int(_BACKFILL_CHARS),
                    "max_items": int(_BACKFILL_MAX_ITEMS),
                    "max_chars": int(_BACKFILL_MAX_CHARS)})
        return out


def _enqueue_backfill(text, fp=None):
    """把一段「没跑完语义识别」的文本排进后台补全队列（幂等、有界、不抛异常）。

    队列满时**丢新的**而不是挤掉旧的：老的那批正是每轮都被截断、每轮都排在最前面的
    历史叶子，丢了它们等于原地踏步。老的那批一算完，下一轮就能往后推一格。
    """
    global _BACKFILL_CHARS
    try:
        if not text or getattr(_local, "is_bg", False):
            return False
        if len(text) < _BACKFILL_MIN_CHARS or not _backfill_allowed():
            return False
        key = fp or _cache_fingerprint(text)
        with _BACKFILL_COND:
            if key in _BACKFILL_SEEN:
                _BACKFILL_STATS["deduped"] += 1
                return False
            if (len(_BACKFILL_Q) >= _BACKFILL_MAX_ITEMS
                    or _BACKFILL_CHARS + len(text) > _BACKFILL_MAX_CHARS):
                _BACKFILL_STATS["dropped"] += 1
                return False
            _BACKFILL_Q.append((key, text))
            _BACKFILL_SEEN.add(key)
            _BACKFILL_CHARS += len(text)
            _BACKFILL_STATS["queued"] += 1
            _BACKFILL_COND.notify()
    except Exception:
        return False
    _ensure_backfill_worker()
    return True


def _run_backfill_item(text, fp):
    """后台线程里跑一次完整补算（与前台同一条路径，只是 `is_bg` + 自己的预算）。

    不写请求级降级账：`_note_skip` 对 `is_bg` 线程只计数到后台统计，不进
    `_SKIP_STATS`（否则后台的预算不足会把设置页的「降级原因」泼脏，用户会以为
    前台漏码变多了）。
    """
    with _borrow_ner_model():
        prev = getattr(_local, "is_bg", False)
        _local.is_bg = True
        try:
            begin_budget(_BACKFILL_ITEM_BUDGET_S,
                         deadline=time.monotonic() + _BACKFILL_ITEM_BUDGET_S)
            try:
                _extract_uncached(text, _ACTIVE_BACKEND, fp)
            finally:
                end_budget()
        finally:
            _local.is_bg = prev


def _backfill_drain_once(timeout=1.0):
    """尝试处理一条队列项，返回状态字符串（worker 与单测共用这一个入口）。

    只要前台可能在用 CPU（`_BG_PREEMPT` 置位 / 有在途推理 / 桶余额不足一半），
    就**不 pop**，留给下一个周期 —— 不抢、不排队、不产生前台可见的延迟。
    """
    global _BACKFILL_CHARS
    with _BACKFILL_COND:
        if not _BACKFILL_Q and timeout > 0:
            _BACKFILL_COND.wait(timeout=timeout)
        if not _BACKFILL_Q:
            return "idle"
        if not _backfill_allowed():
            key, text = _BACKFILL_Q.popleft()
            _BACKFILL_SEEN.discard(key)
            _BACKFILL_CHARS -= len(text)
            return "disabled"
        fp, text = _BACKFILL_Q[0]
    if _BG_PREEMPT.is_set():
        _backfill_bump("preempted")
        return "preempted"
    with _SEM_STATS_LOCK:
        inflight = int(_SEM_STATS["inflight"])
    if inflight > 0:
        _backfill_bump("preempted")
        return "busy"
    with _BUCKET_LOCK:
        tokens = float(_BUCKET["tokens"])
    if tokens < float(_NER_BUCKET_CAP_MS) * _BACKFILL_MIN_BUCKET:
        _backfill_bump("throttled")
        return "throttled"
    with _BACKFILL_COND:
        if not _BACKFILL_Q:
            return "idle"
        fp, text = _BACKFILL_Q.popleft()
    filled = False
    try:
        _run_backfill_item(text, fp)
        with _CACHE_LOCK:
            filled = fp in _CACHE
    except Exception:
        pass
    finally:
        with _BACKFILL_COND:
            _BACKFILL_SEEN.discard(fp)
            _BACKFILL_CHARS -= len(text)
            _BACKFILL_STATS["done"] += 1
            if filled:
                _BACKFILL_STATS["filled"] += 1
    return "done"


def _backfill_worker_loop():
    while True:
        try:
            status = _backfill_drain_once(timeout=2.0)
        except Exception:
            status = "idle"
        if status in ("preempted", "busy", "throttled"):
            time.sleep(0.5)


def _ensure_backfill_worker():
    """惰性启动后台线程（只在真的要补时才建；不预创建空转线程）。"""
    if _BACKFILL_STARTED[0]:
        return
    with _BACKFILL_LOCK:
        if _BACKFILL_STARTED[0]:
            return
        _BACKFILL_STARTED[0] = True
    try:
        threading.Thread(target=_backfill_worker_loop,
                         name="maskit-ner-backfill", daemon=True).start()
    except Exception:
        _BACKFILL_STARTED[0] = False


def _backfill_reset():
    """清空队列与统计（单测用；线上只会随进程启动处于空态）。"""
    global _BACKFILL_CHARS
    with _BACKFILL_LOCK:
        _BACKFILL_Q.clear()
        _BACKFILL_SEEN.clear()
        _BACKFILL_CHARS = 0
        for _k in _BACKFILL_STATS:
            _BACKFILL_STATS[_k] = 0


def request_metrics(reset=False):
    """取（或取完清空）本线程的 NER 运行指标。

    `init_ms` includes initialization-lock waiting; `infer_ms` is decode wall time
    (tokenization + ONNX + label decoding), not CPU time. `calls` counts decode
    attempts and `windows` counts ONNX run attempts. Cache counters count lookups,
    including complete negative hits. Wait metrics include unsuccessful waits.
    All values are numeric; no request text or model paths are included.
    """
    m = dict(getattr(_local, "metrics", None) or {})
    if reset:
        _local.metrics = _empty_metrics()
    return m


def _metric_add(key, value):
    try:
        m = getattr(_local, "metrics", None)
        if m is None:
            m = _local.metrics = _empty_metrics()
        m[key] = m.get(key, 0) + value
    except Exception:
        pass


def governor_status():
    """治理器快照（C-1：面板看得见并发数、限流次数与桶余量）。"""
    with _BUCKET_LOCK:
        tokens = round(float(_BUCKET["tokens"]), 1)
    with _SKIP_LOCK:
        throttled = int(_SKIP_STATS.get("global_throttled", 0))
        sem_timeouts = int(_SKIP_STATS.get("sem_timeout", 0))
        waited = int(_BUDGET_WAITED["n"])
    with _SEM_STATS_LOCK:
        out = dict(_SEM_STATS)
    out.update({
        "concurrency": _SEM_PERMITS,
        "budget_concurrency": _NER_CONCURRENCY,
        "budget_ms_per_s": _NER_BUDGET_MS_PER_S,
        # 批次 8：预算单位从「墙钟毫秒/秒」改成「CPU 毫秒/秒」，同时把实际生效的
        # 核数与线程数外发 —— 用户问「为什么 2 核跑满」时，这三个数就是答案。
        "budget_unit": "cpu_ms_per_s",
        "cpu_cores": effective_cpu_count(),
        "cpu_threads": _cpu_threads(),
        "bucket_tokens_ms": tokens,
        # 突发额度单独外发：面板上「桶有多少、回血多快」是两个数（2026-12-15），
        # 只报速率会让用户误以为容量也是 12000。
        "bucket_cap_ms": _NER_BUCKET_CAP_MS,
        "est_cpu_ms_per_char": _EST_CPU_MS_PER_CHAR,
        "skipped_throttled": throttled,
        "skipped_sem_timeout": sem_timeouts,
        "budget_waited": waited,
        "intra_threads": _INTRA_THREADS,
    })
    out["wait_ms_total"] = round(float(out.get("wait_ms_total") or 0.0), 1)
    out["wait_ms_max"] = round(float(out.get("wait_ms_max") or 0.0), 1)
    return out


def _cache_put(key, entities, text_len=0):
    """写入结果缓存（含负缓存：`entities` 为空表示「这段确实没有实体」）。

    只接受**完整**跑完的结果 —— 预算超时/推理异常返回的残缺列表不进缓存，
    否则该文本此后命中缓存就一直欠脱敏（审计 M6）。
    负缓存解决的是同源问题：无实体的长文本此前每次请求都重跑推理
    （≤2000 字约 500ms/次）。它与「没跑完」必须区分开，所以调用方只在
    `_decode_chunks` 报 complete 时才调这里。

    `key` 是 `_cache_fingerprint(text)`；值只存 `(start, end, type)` 三元组，
    **不存原文与 `text` 切片**（§G1）。命中时由调用方从当前文本即时切出，
    所以缓存里不再有任何原文副本。

    淘汰按「条数超限 **或** 字符总量超限」两者任一触发，取更长历史给新增让路。
    字符记账仍是**所代表的文本长度**（不是实际保留的字节）：保留原意是「这个缓存
    覆盖了多少原文长度的识别结果」，用来保住长会话整批叶子不被 LRU 挤空
    （2026-09-24 事故），与是否保留原文无关。
    """
    global _CACHE_CHARS
    # 同键覆盖要先扣掉旧值，否则字符计数只增不减，缓存会被自己挤空。
    with _CACHE_LOCK:
        old = _CACHE.pop(key, None)
        if old is not None:
            _CACHE_CHARS -= int(old[0]) if isinstance(old, tuple) and len(old) == 2 else 0
        _CACHE[key] = (int(text_len or 0), [(e["start"], e["end"], e["type"]) for e in entities])
        _CACHE_CHARS += int(text_len or 0)
        while _CACHE and (len(_CACHE) > _CACHE_MAX or _CACHE_CHARS > _CACHE_MAX_CHARS):
            old_key, old_val = _CACHE.popitem(last=False)
            _CACHE_CHARS -= int(old_val[0]) if isinstance(old_val, tuple) else 0


def cache_stats() -> Dict:
    """结果缓存的命中/未命中快照（含容量水位与命中率）。

    出口：`status()["cache"]` → 引擎 `engine-runtime.json` → 面板
    `/api/engine/metrics` → 自检/设置页。
    冷热差实测 138 倍（同一条内容 58548.9ms vs 422.7ms），没有这组计数就只能
    靠人肉翻事件库 —— 而「缓存命中率掉到 0」恰恰是长会话每轮都慢几十秒的直接原因。
    `hit_rate` 在没有任何一次查询时返回 None（而不是 0.0）：0.0 会被读成
    「查了但一次都没命中」，与「还没查过」是不同结论。
    """
    with _CACHE_LOCK:
        hit = int(_CACHE_STATS.get("hit", 0))
        miss = int(_CACHE_STATS.get("miss", 0))
        size = len(_CACHE)
        chars = _CACHE_CHARS
        split_n = int(_LONG_SPLIT.get("n", 0))
        split_chars = int(_LONG_SPLIT.get("chars", 0))
    total = hit + miss
    return {
        "hit": hit,
        "miss": miss,
        "hit_rate": round(hit / total, 4) if total else None,
        "size": size,
        "max": _CACHE_MAX,
        "chars": chars,
        "chars_max": _CACHE_MAX_CHARS,
        # `chars` 是缓存**所代表的文本长度**（不是实际保留的字节）：值为位置三元组，
        # 不再存原文（§G1），但记账保留原口径，因为「缓存能装下多少原文长度的结果」
        # 决定长会话能否避免整批 LRU 挤出（2026-09-24 事故）。
        # 超长文本分段识别（非降级，见 _LONG_SPLIT 注释）
        "long_split_calls": split_n,
        "long_split_chars": split_chars,
    }

# 调用方给「一串调用」设的总预算（threading.local：只对本线程生效）。
_local = threading.local()
# 跳过原因计数 + 「只记一次」集合：失败必须可见，但每个请求都刷日志同样不可接受。
_SKIP_STATS = {}
# 全局跳过计数的锁：蒙版专职线程与扩展链路的 Flask 线程会并发 read-modify-write
# （此前无锁，极端情况下会丢计数）。只在真发生跳过时拿，不是热路径。
_SKIP_LOCK = threading.Lock()
_SKIP_LOGGED = set()
# 「曾经缺额度、但等到补上了」的进程级计数（与 `_SKIP_STATS` 共用 `_SKIP_LOCK`）。
# 它与跳过计数是**不同结论**（补上了 vs 降级），混进 skip 表会让面板把它读成降级；
# 但它同样必须有个出口 —— 只写进线程本地的 request_metrics 就等于没有（实测：写入后
# 无任何消费者，而 CHANGELOG / SECURITY 已经把它当卖点写上了）。
_BUDGET_WAITED = {"n": 0}


def _bump_skip_stat(key):
    """进程级跳过计数 +1（设置页读 status().skips）。"""
    with _SKIP_LOCK:
        _SKIP_STATS[key] = _SKIP_STATS.get(key, 0) + 1


def _log_skip_once(key, msg):
    """同类原因每个进程只写一条日志（长会话会把日志刷满）。"""
    if key in _SKIP_LOGGED:
        return
    _SKIP_LOGGED.add(key)
    try:
        _logger.warning("[ner_engine] %s（同类问题后续不再重复记录）", msg)
    except Exception:
        pass


def _warn_once(key, msg):
    """记一次**进程级**跳过原因（计数 + 首条日志）。

    ⚠️ 叶子级跳过请用 `_note_skip(key, msg)`：它同时记「按请求」那份账，而事件与
    详情弹窗里的降级标记完全依赖那份（只调本函数 = 界面上永远是静默降级）。
    """
    _bump_skip_stat(key)
    _log_skip_once(key, msg)


def record_skip(key: str, msg: str = "") -> None:
    """记录一次跳过原因（计数 + 首条日志 + 按请求记账），供外部如 transparent 的坐标降级调用。"""
    _note_skip(key, msg or f"NER 跳过: {key}")


# 会让「本次识别结果残缺」的原因：这些原因下不能把结果写进上游的叶子缓存
# （否则残缺结果会被永久固化，与 NER 负缓存同一类坑）。
# `model_unavailable` 不算：模型缺失是**进程级常量**（同一进程内不可能自己变好），
# 此时 NER 本来就不产生任何替换，规则结果是完整的。
_CACHE_POISON_SKIPS = frozenset({
    "global_throttled", "sem_timeout", "deadline", "cancelled",
    "budget_exhausted", "infer_failed", "init_failed", "rpc_unavailable",
})
_SKIP_EPOCH = 0


def skip_epoch() -> int:
    """「结果残缺」事件的自增计数。

    给上游（transparent 的叶子结果缓存）判断「本次这个叶子是不是完整跑完的」：
    只比前后两个整数，不需要在这段热路径上加任何锁或取指标快照。
    并发请求会互相抬这个计数（导致对方保守地不写缓存），方向是安全的。
    """
    return _SKIP_EPOCH


def _note_skip(key: str, msg: str = "") -> None:
    """记录一次**叶子级**跳过：按请求记账 + 进程级计数 +（给了 msg 时）首条日志。

    按请求那份写在 threading.local 里，调用方（transparent 的脱敏管线跑在专职线程）
    用 `request_skips()` 取出，写进 MASK/RESTORE 事件 —— 静默降级等于「以为开了、
    其实没脱」。进程级那份供设置页展示。
    """
    global _SKIP_EPOCH
    if getattr(_local, "is_bg", False):
        # 后台补全自身的降级不进前台口径（见 `_run_backfill_item`）：它的跳过是
        # 「闲着才算」的应有结果，计进 `_SKIP_STATS` 会让设置页看起来像漏码变多。
        return
    if key in _CACHE_POISON_SKIPS:
        _SKIP_EPOCH += 1
    try:
        s = getattr(_local, "skips", None)
        if s is None:
            s = _local.skips = {}
        s[key] = s.get(key, 0) + 1
    except Exception:
        pass
    _bump_skip_stat(key)
    if msg:
        _log_skip_once(key, msg)


@contextlib.contextmanager
def prefetch_scope():
    """预取阶段的**叶子级跳过不计入本请求**（进程级计数照常累计）。

    为什么必须隔离（2026-10-04 评审发现）：预取的结论是**推测性**的 —— 它可能只是
    撞上了瞬时额度不足/槽位超时，而正常遍历随后会在同一份预算内对同一段文本重新
    裁定一次。把预取的降级写进请求记录，等于让「猜测」参与最终结论：
      · `request_skips()` 会带上一条其实已被推翻的原因（事件与导出里误报降级）；
      · 严格模式（`ner_require_complete`）下这些码是**阻断判据**（见
        `inspection.BLOCKING_CATEGORIES`）—— 一个其实完整扫完的请求会被 503。
        方向正好反了：fail-closed 应当拦住「没扫到」，而不是拦住「扫完了」。

    进程级的 `_SKIP_STATS` / `_bump_skip_stat` **不隔离**：那不是阻断判据，
    而且预取确实降级过，设置页与自检应当看得到。
    目前只有 transparent 的「最新消息优先预取」用它；以后凡是在正式扫描之前
    做“试探性”推理的路径都应包上。
    """
    saved = getattr(_local, "skips", None)
    _local.skips = {}
    try:
        yield
    finally:
        # 还原**原对象**而不是把临时字典的内容倒回去：`_note_skip` 是就地累加，
        # 指向同一字典的其它引用（若未来有）不该看到预取阶段的内容。
        _local.skips = saved if saved is not None else {}


def request_skips(reset: bool = False) -> Dict:
    """取（或取完清空）本线程自上次 `begin_budget` 以来的跳过计数。

    返回形如 `{"budget_exhausted": 3, "deadline": 1}`；空字典 = 本轮语义识别全程生效。
    （`too_long` 是 2026-09-28 前的旧键：那之前超长文本整条跳过；现在改为分段识别，
    因此新事件不会再出现它 —— 旧库里的事件仍可能带。）
    """
    s = dict(getattr(_local, "skips", None) or {})
    if reset:
        _local.skips = {}
    return s


def begin_budget(seconds, *, deadline=None, cancel_event=None, patient=False):
    """Begin a thread-local request budget; always pair with end_budget in finally.

    deadline is an optional absolute time.monotonic() processing deadline (including
    upstream worker queue time). cancel_event is an optional threading.Event owned
    by the caller. patient=True allows offline file jobs to wait for quota/slots
    within the overall deadline rather than dropping chunks on real-time 2s bounds.
    """
    effective = time.monotonic() + float(seconds)
    if deadline is not None:
        effective = min(effective, float(deadline))
    _local.doc_active = True
    _local.deadline = effective
    _local.cancel_event = cancel_event
    _local.patient = bool(patient)
    _local.skips = {}
    _local.metrics = _empty_metrics()


def end_budget():
    _local.doc_active = False
    _local.deadline = None
    _local.cancel_event = None
    _local.patient = False


def _cancelled():
    event = getattr(_local, "cancel_event", None)
    return event is not None and event.is_set()


def _current_deadline():
    """Absolute cooperative deadline; None means exhausted or cancelled."""
    now = time.monotonic()
    if _cancelled():
        return None
    dl = getattr(_local, "deadline", None)
    if getattr(_local, "doc_active", False) and dl is not None:
        if getattr(_local, "patient", False):
            return dl if now < dl else None
        return min(dl, now + CALL_BUDGET_S) if now < dl else None
    return now + CALL_BUDGET_S


def _stopped(deadline, reason="deadline"):
    if getattr(_local, "is_bg", False) and _BG_PREEMPT.is_set():
        # 前台一开工，后台补全在**下一个窗口边界**收手（不计降级：它本来就不是
        # 本次请求的一部分）。只对后台线程生效，前台 deadline 语义不变。
        return True
    if _cancelled():
        _note_skip("cancelled")
        return True
    if deadline is None or time.monotonic() >= deadline:
        if reason == "budget_exhausted":
            _note_skip("budget_exhausted")
        else:
            _note_skip("deadline")
        return True
    return False


def _acquire_until(lock, deadline):
    """Poll a lock without granting fresh time after expiry or cancellation."""
    while not _cancelled():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        if lock.acquire(timeout=min(0.05, remaining)):
            return True
    return False


ADDR_TAGS = frozenset({"GPE", "LOC", "FAC"})
# 行政区后缀：整段以此结尾且无门牌细节 → 只是「地名」不是「地址」（审计 L3）。
_ADMIN_SUFFIXES = (
    "自治区", "特别行政区", "自治州", "自治县", "地区", "省", "市", "县", "区", "国",
)
# 门牌/街道/楼栋细节后缀：出现任一即认为这是**具体地址**，必须打码。
_ADDR_DETAIL_CHARS = (
    "路", "街", "道", "巷", "弄", "号", "楼", "室", "栋", "幢", "座", "单元",
    "院", "园", "村", "镇", "乡", "大厦", "广场", "小区", "花园", "公馆", "层", "段",
)


def _is_bare_region(s: str) -> bool:
    """整段只是一个行政区名（无门牌/街道细节）→ 不当地址处理。

    GPE 会把「北京」「中国」「广东省」这类高熵为零的地名标出来。脱敏它们
    保护不了任何东西（几千万人共用一个地名），却会把词榜灌满噪声 ——
    审计 L3 实测的过度脱敏。判据刻意收得很紧：含数字、含街道/楼栋细节、
    或长度超过 10 字，一律不算「裸地名」，照常当地址打码。
    """
    if not s or len(s) > 10:
        return False
    if any(ch.isdigit() for ch in s):
        return False
    if any(c in s for c in _ADDR_DETAIL_CHARS):
        return False
    if s.endswith(_ADMIN_SUFFIXES):
        return True
    # 「北京」「上海」这类不带后缀的裸城市名：只有足够短才算地名，
    # 再长就可能是「海淀中关村」这种需要打码的具体片区。
    return len(s) <= 4
ORG_SUFFIXES = (
    "医院", "诊所", "卫生院", "妇幼保健院", "中医院", "大学", "学院", "学校",
    "分公司", "支行", "分行", "有限责任公司", "有限公司", "公司", "集团",
    "委员会", "事务所", "局", "厅", "处", "部", "院", "所", "中心", "实验室"
)
# 机构形态完整标记：用于区分真实短机构简称（如「301医院」「中科院」「工信部」）与普通词。
_ORG_SHAPE_SUFFIXES = ORG_SUFFIXES + (
    "中学", "小学", "幼儿园", "政府", "法院", "检察院", "公安局", "派出所",
    "仲裁委", "工作室", "基金会", "协会", "学会", "联盟", "基金", "控股",
    "证券", "保险", "银行", "传媒", "科技", "信息", "软件", "物流", "快递",
    "物业", "置业", "地产", "厂", "社", "馆", "站", "司", "行", "网", "台",
    "报", "刊", "会", "办",
)
# 无机构后缀时绝不可能是机构名的语法虚字与技术/界面词尾。
_NON_ORG_TAIL_CHARS = frozenset("端页栏框条项步层阶级类型值键码态器串块段片帧包流池锁槽的了着过吗呢吧啊")
_NON_ORG_COMMON_WORDS = frozenset({
    "前端", "后端", "网关", "代理", "配置", "日志", "引擎", "系统", "模块", "组件",
    "接口", "协议", "框架", "工具", "脚本", "文件", "目录", "路径", "代码", "变量",
    "函数", "方法", "参数", "返回", "异常", "错误", "状态", "结果", "数据", "模型",
    "规则", "词表", "缓存", "进程", "线程", "端口", "域名", "证书", "密钥", "密码",
    "账号", "用户", "权限", "角色", "请求", "响应", "流式", "脱敏", "还原", "审计",
    "统计", "测试", "单测", "门禁", "构建", "打包", "发布", "安装", "启动", "重启",
    "停止", "清理", "备份", "回滚", "迁移", "校验", "检测", "过滤", "拦截", "阻断",
    "放行", "透传", "重构", "优化", "修复", "新增", "删除", "修改", "查询", "导出",
    "导入", "上传", "下载", "预览", "弹窗", "按钮", "开关", "表单", "表格", "列表",
    "卡片", "标签", "面板", "页面", "路由", "桌面", "本地", "本机", "云端", "上游",
    "下游", "中转", "官方", "开源", "默认", "全局", "局部", "自动", "手动", "实时",
    "异步", "同步", "并发", "超时", "重试", "降级", "熔断", "兜底", "兼容", "语义",
    "正则", "全文", "整词", "前缀", "后缀", "边界", "区间", "坐标", "叶子", "节点",
    "数组", "对象", "数字", "布尔", "空值", "未知", "其他", "结论", "事实", "推断",
    "建议", "方案", "问题", "原因", "根因", "影响", "范围", "风险", "代价", "验证",
    "实测", "文档", "注释", "环境", "窗口", "会话", "历史", "上下文", "自定义",
    "中间件", "控制台", "浏览器", "命令行", "数据库", "工作台", "安装包", "版本号",
    "占位符", "敏感词", "白名单", "黑名单", "环境变量", "正则表达式", "热重载",
    "硬编码", "沙盒",
})
ADDR_SUFFIXES = (
    "路", "街", "大道", "巷", "弄", "里", "胡同", "桥", "段", "村", "镇", "乡",
    "区", "县", "市", "省", "大厦", "广场", "大楼", "中心", "园区",
    "花园", "小区", "城", "苑", "府", "公馆", "号", "栋", "幢", "层", "楼", "室", "单元", "座"
)


def has_org_shape(text: str) -> bool:
    """机构名是否带明确组织/机构后缀。"""
    s = (text or "").strip()
    return bool(s) and s.endswith(_ORG_SHAPE_SUFFIXES)


def _addr_noise(text: str) -> bool:
    """非具体中文地址噪声（纯 ASCII 文本、无地址细节字的短数字串等）→ True。"""
    s = (text or "").strip()
    if not s or _CJK_RX.search(s) is None:
        return True
    if len(s) <= 4 and not any(c in s for c in _ADDR_DETAIL_CHARS):
        if not s.endswith(ADDR_SUFFIXES) and not s.endswith(_ADMIN_SUFFIXES):
            return True
    return False


def _org_noise(text: str) -> bool:
    """明显非机构的通用技术词/虚词后缀噪声 → True。"""
    s = (text or "").strip()
    if not s or len(s) <= 1:
        return True
    if has_org_shape(s):
        return False
    if s in _NON_ORG_COMMON_WORDS:
        return True
    if len(s) <= 3 and s[-1] in _NON_ORG_TAIL_CHARS:
        return True
    return False


_ASTR_URL_RX = re.compile(
    r"^(?:https?|wss?|ftp)://([^\s/:<>\"'`]+)(?::\d+)?(?:/[^\s<>\"'`]*)?$",
    re.IGNORECASE,
)
_ASTR_URL_PATH_RX = re.compile(
    r"^([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.[A-Za-z]{2,})(?::\d+)?/[^\s<>\"'`]+$",
    re.IGNORECASE,
)
_ASTR_LOCAL_HOSTS = frozenset({"localhost"})
_ASTR_DATE_RX = re.compile(
    r"^(?:(?:19|20)\d{2}[-/.年]\d{1,2}(?:[-/.月]\d{1,2}日?)?|\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|(?:1[0-2]|[1-9])月(?:[12]?\d|3[01])日)$"
)
_ASTR_ACCOUNT_COMMON_RX = re.compile(r"^[a-z_-]{1,14}$")
_ASTR_SECRET_COMMON_RX = re.compile(r"^[a-z_.-]{1,20}$")


def _astr_url_noise(s: str) -> bool:
    st = s.strip()
    if len(st) < 8 or any(ch in st for ch in " \t\r\n<>\"'`()[]{}"):
        return True
    m = _ASTR_URL_RX.match(st) or _ASTR_URL_PATH_RX.match(st)
    if not m:
        return True
    host = (m.group(1) or "").strip("[]").lower()
    if not host or host in _ASTR_LOCAL_HOSTS:
        return True
    # Bare IP loopback or unroutable 127.x dev URLs should not break local tooling
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_unspecified:
            return True
    except ValueError:
        pass
    return False


def _astr_addr_noise(s: str) -> bool:
    st = s.strip()
    if len(st) < 4 or _ALNUM_RX.search(st) is None:
        return True
    if _is_bare_region(st):
        return True
    if " " not in st and _looks_like_code_identifier(st):
        return True
    if not any(ch.isalpha() or ("\u4e00" <= ch <= "\u9fff") for ch in st):
        return True
    return False


def _astr_account_noise(s: str) -> bool:
    st = s.strip()
    if len(st) < 5 or any(ch in st for ch in " \t\r\n()[]{}<>;=,\"'`"):
        return True
    if st.isdigit() and len(st) < 6:
        return True
    if _ASTR_ACCOUNT_COMMON_RX.match(st):
        return True
    if "." in st and _looks_like_code_identifier(st):
        return True
    return False


def _astr_secret_noise(s: str) -> bool:
    st = s.strip()
    if len(st) < 8 or any(ch.isspace() for ch in st):
        return True
    if _CJK_RX.search(st) and not any("A" <= ch <= "Z" or "a" <= ch <= "z" or "0" <= ch <= "9" for ch in st):
        return True
    if st.isdigit() and len(st) < 10:
        return True
    if _ASTR_SECRET_COMMON_RX.match(st):
        return True
    return False


def _is_false_positive_entity(etype: Optional[str], text: Optional[str],
                             backend: Optional[str] = None) -> bool:
    """统一实体出口降噪：代码/纯数字标识 + ADDR/ORG 形态守卫。

    `backend` 必须显式传入：下面的 `_addr_noise` / `_org_noise` 是**中文形态
    启发式**（无汉字即噪声、短词无机构后缀即噪声）。AstrLink 恰恰要覆盖英文地址，
    套上它们会把英文地址全部删掉（实测：`123 Synthetic Street, Test City` 在
    raw 里有、过一次过滤就没了）。

    非内置后端仍对 NAME 跑代码标识符过滤，同时对 AstrLink 独有的 URL/IP/DATE/
    ACCOUNT/SECRET/ADDR 等做最小形态护栏，避免 2~4 字代码碎片或本地环回被误切。
    """
    s = str(text or "")
    if (backend or _ACTIVE_BACKEND) != BACKEND_BUILTIN:
        st = s.strip()
        if len(st) < 2:
            return True
        if etype == "NAME":
            return _looks_like_code_identifier(s)
        if etype == "ADDR":
            return _astr_addr_noise(st)
        if etype == "URL":
            return _astr_url_noise(st)
        if etype == "DATE":
            return len(st) < 5 or not _ASTR_DATE_RX.match(st)
        if etype == "ACCOUNT":
            return _astr_account_noise(st)
        if etype == "SECRET":
            return _astr_secret_noise(st)
        if etype == "IP":
            try:
                ipaddress.ip_address(st)
                return False
            except ValueError:
                return True
        if etype == "EMAIL":
            return len(st) < 6 or "@" not in st or "." not in st.rsplit("@", 1)[-1]
        if etype == "PHONE":
            return sum(1 for ch in st if ch.isdigit()) < 7
        if etype == "CARD":
            return sum(1 for ch in st if ch.isdigit()) < 13
        return False
    if _looks_like_code_identifier(s):
        return True
    if etype == "ADDR":
        return _addr_noise(s)
    if etype == "ORG":
        return _org_noise(s)
    return False


def _missing_deps():
    """检查推理依赖是否可导入，返回缺失的模块名列表（空 = 齐备）。

    为什么必须单独查（2026-11-02 真机）：`is_ner_available()` 只看**模型文件**，
    于是「模型文件齐备但 `tokenizers`/`onnxruntime` 没装」时它返回 True，
    而每轮推理都静默失败（日志只有一行 `初始化失败：No module named 'tokenizers'`）。
    设置页那边因为 `available=True`，**不给任何提示**——用户看到开关是开的、
    以为在跑，实际一个实体都没识别。这是「开了没效果且无从归因」的典型。

    用 `importlib.util.find_spec` 而不是 `import`：本函数会在**状态轮询**里被调，
    导入 onnxruntime 是百毫秒级重活（不能挂在 2.5s 一次的轮询上）。
    find_spec 只查模块定位信息，不执行模块代码。
    """
    missing = []
    for mod in ("onnxruntime", "tokenizers"):
        try:
            import importlib.util
            if importlib.util.find_spec(mod) is None:
                missing.append(mod)
        except Exception:
            missing.append(mod)
    return missing


def is_ner_available() -> bool:
    """检查 NER 是否**真能跑**：模型文件齐备 **且** 推理依赖可导入。

    历史（2026-11-02 修）：原实现只看三个模型文件，不看依赖。后果是
    「文件在、依赖没装」时对外报 available=True，而实际每轮推理都失败——
    设置页因此不报任何原因，用户看到开关开着却毫无效果。
    `status()['reason']` 的文案也据此分叉（见 panel._ner_status_payload）。
    """
    if not all((_MODEL_DIR / f).is_file() for f in _active_files()):
        return False
    return not _missing_deps()


def status() -> Dict:
    """运行状态（面板/健康检查用）。

    available 只代表模型文件齐备；真正能否推理要看 initialized。
    这两者都不成立时必须让用户看得见，否则「开了 NER 却没打码」无从归因。
    """
    # 快照必须在锁内取：skip 计数由蒙版线程与 Flask 线程并发累加，口径与
    # `governor_status()` 一致（不要一个持锁、一个不持）。
    with _SKIP_LOCK:
        skips = dict(_SKIP_STATS)
    # 依赖缺失要在状态里单独报出（`available` 为 False 时用户需要知道
    # 「到底是缺模型还是缺依赖」——两者的处置完全不同：一个去装组件，
    # 一个重装客户端/装依赖）。
    missing_deps = _missing_deps()
    return {
        "available": is_ner_available(),
        "backend": _ACTIVE_BACKEND,
        "requested_backend": _REQUESTED_BACKEND,
        "backend_fallback": _BACKEND_FALLBACK,
        "backends": list_backends(),
        "missing_deps": missing_deps,
        "initialized": bool(_INITIALIZED),
        "failed": bool(_INIT_FAILED),
        "last_error": _LAST_ERROR,
        "model_dir": str(_MODEL_DIR),
        "max_text_chars": MAX_TEXT_CHARS,
        "call_budget_s": CALL_BUDGET_S,
        "cache_size": len(_CACHE),
        "cache_max": _CACHE_MAX,
        "cache_chars": _CACHE_CHARS,
        # C-2：冷热命中比例（旧字段保留是为了不破坏已有前端/诊断包读取方）
        "cache": cache_stats(),
        "skips": skips,
        # B-2/A-4：并发与限流可见性（面板与自检都读这里）
        "governor": governor_status(),
        # 后台补全（空闲补算被预算截断的叶子）：不可见就无法判断「为何慢 / 为何漏」
        "backfill": _backfill_stats(),
        "idle_release": ner_idle_release_status(),
        "shared_rpc": bool(_rpc_config()[0]),
    }


# ── NER 模型空闲自动释放（2026-12-31）────────────────────────────────────────
# 实测：内置 ONNX 模型加载后单进程独占物理内存（USS）增加约 192~214MB，且一旦加载
# 永不释放，主代理与订阅代理两路各常驻一份 ≈ 400MB。
# 实测释放 _SESSION/_TOKENIZER 并 gc 后 USS 从 228.6MB 掉回 36.1MB（真归还操作系统），
# 下次懒加载重载 + 推理仅约 0.2s（在后台脱敏线程池执行，不卡 UI）。
# 安全保证：
# - `_NER_INFLIGHT` 借用计数：有请求正在加载/推理时任何释放（含 force=True）一律拒绝，
#   避免旧请求持局部引用未跑完、新请求又加载第二份 session 造成内存瞬时翻倍；
# - 释放置空与 `_init_ner()` 重建同在 `_INIT_LOCK` 内互斥，状态原子置回未初始化，
#   下一次请求 100% 自动重载，绝不出现 session=None 还继续 run 的悬空窗口；
# - 纯缓存命中/文本早退也刷新 `_LAST_NER_USED`：持续对话期间模型保持热常驻，
#   只有停止对话满 TTL 秒后才自动释放。
_NER_DEFAULT_IDLE_TTL_S = 300
# 低内存容器（cgroup 限额 ≤2.25G）的空闲卸载上限：默认 300s 在 1G 档里等于「几乎不释放」，
# 与 OCR 的 600s 叠在一起就可能把容器顶到 OOMKilled（两份模型各 ≈200MB）。
# 只收紧「多久卸载」：卸载后下一次请求自动重载（实测约 0.2s，在后台脱敏线程池里跑，
# 不卡 UI）；配置文件与设置页面的值不被改写，环境变量 MASKIT_NER_IDLE_RELEASE_S
# 与显式配置的 0（常驻不释放）仍优先。
try:
    import resource_profile as _resource_profile
    _IDLE_TTL_CAP_S = _resource_profile.idle_release_ttl_cap_s()
except Exception:
    _resource_profile = None
    _IDLE_TTL_CAP_S = None
_NER_IDLE_TTL_S = float(max(0, _env_int("MASKIT_NER_IDLE_RELEASE_S", _NER_DEFAULT_IDLE_TTL_S)))
_LAST_NER_USED = time.monotonic()
_NER_BORROW_LOCK = threading.Lock()
_NER_INFLIGHT = 0
_NER_IDLE_CFG_LOCK = threading.Lock()
_NER_REAPER_STARTED = False


def set_idle_release_ttl(seconds):
    """设置 NER 模型空闲释放秒数（0 = 常驻不释放）。环境变量 MASKIT_NER_IDLE_RELEASE_S 优先。"""
    global _NER_IDLE_TTL_S
    with _NER_IDLE_CFG_LOCK:
        _NER_IDLE_TTL_S = float(max(0, min(86400, int(seconds))))


def _apply_idle_cap(ttl: float) -> float:
    """低内存画像的卸载上限（只收紧正数；0 = 显式常驻不释放，不改写）。"""
    if ttl <= 0 or not _IDLE_TTL_CAP_S:
        return ttl
    return min(ttl, float(_IDLE_TTL_CAP_S))


def _effective_ner_idle_ttl_s() -> float:
    with _NER_IDLE_CFG_LOCK:
        env_raw = (os.environ.get("MASKIT_NER_IDLE_RELEASE_S") or "").strip()
        if env_raw:
            try:
                return _apply_idle_cap(float(max(0, min(86400, int(env_raw)))))
            except ValueError:
                pass
        return _apply_idle_cap(float(_NER_IDLE_TTL_S))


def _touch_ner_activity() -> None:
    global _LAST_NER_USED
    _LAST_NER_USED = time.monotonic()


@contextmanager
def _borrow_ner_model():
    global _NER_INFLIGHT, _LAST_NER_USED
    with _NER_BORROW_LOCK:
        _NER_INFLIGHT += 1
    _LAST_NER_USED = time.monotonic()
    try:
        yield
    finally:
        with _NER_BORROW_LOCK:
            _NER_INFLIGHT = max(0, _NER_INFLIGHT - 1)
        _LAST_NER_USED = time.monotonic()


def _release_idle_ner_if_expired(force: bool = False) -> bool:
    global _SESSION, _TOKENIZER, _ID2LABEL, _INITIALIZED, _INIT_FAILED, _LAST_ERROR, _WARMED
    ttl = _effective_ner_idle_ttl_s()
    if ttl <= 0:
        return False
    if not force:
        with _NER_BORROW_LOCK:
            if _NER_INFLIGHT > 0:
                return False
        if time.monotonic() - _LAST_NER_USED < ttl:
            return False
    # 锁顺序：_INIT_LOCK 在外、_NER_BORROW_LOCK 仅在锁内瞬读计数；
    # `_borrow_ner_model` 持 _NER_BORROW_LOCK 时绝不碰 _INIT_LOCK，锁图单向无死锁。
    with _INIT_LOCK:
        if _SESSION is None and not _INITIALIZED:
            return False
        with _NER_BORROW_LOCK:
            if _NER_INFLIGHT > 0:
                return False
        if not force and time.monotonic() - _LAST_NER_USED < ttl:
            return False
        # 与 set_backend 的清理口径一致；_CACHE 只存坐标三元组（不占原文内存）予以保留，
        # 重载后命中缓存的叶子直接秒回，进一步降低重载感知。
        _SESSION = None
        _TOKENIZER = None
        _ID2LABEL = {}
        _INITIALIZED = False
        _INIT_FAILED = False
        _LAST_ERROR = ""
        _WARMED = False
    gc.collect()
    return True


def _ner_idle_reaper_loop() -> None:
    while True:
        ttl = _effective_ner_idle_ttl_s()
        interval = 30.0 if ttl <= 0 else max(5.0, min(60.0, ttl / 3.0))
        time.sleep(interval)
        try:
            _release_idle_ner_if_expired()
        except Exception:
            # 回收器任何异常绝不影响模型推理与脱敏主链路
            pass


def _ensure_idle_reaper() -> None:
    global _NER_REAPER_STARTED
    if _effective_ner_idle_ttl_s() <= 0:
        return
    with _NER_IDLE_CFG_LOCK:
        if _NER_REAPER_STARTED:
            return
        _NER_REAPER_STARTED = True
    t = threading.Thread(target=_ner_idle_reaper_loop, name="maskit-ner-idle-reaper", daemon=True)
    t.start()


def _rpc_config() -> Tuple[str, str]:
    """返回共享 NER RPC 配置 `(url, token)`；未启用或显式关闭时返回空串元组。"""
    if getattr(_local, "force_local", False):
        return "", ""
    if (os.environ.get("MASKIT_NER_SHARED") or "").strip() == "0":
        return "", ""
    url = (os.environ.get("MASKIT_NER_RPC_URL") or "").strip()
    token = (os.environ.get("MASKIT_NER_RPC_TOKEN") or "").strip()
    if not url:
        return "", ""
    return url, token


def ner_idle_release_status() -> Dict:
    return {
        "idle_ttl_s": _effective_ner_idle_ttl_s(),
        "loaded": bool(_INITIALIZED and _SESSION is not None),
        "inflight": int(_NER_INFLIGHT),
        "idle_s": round(max(0.0, time.monotonic() - _LAST_NER_USED), 1),
        "shared_rpc": bool(_rpc_config()[0]),
    }


def _init_ner():
    global _SESSION, _TOKENIZER, _ID2LABEL, _INITIALIZED, _INIT_FAILED, _LAST_ERROR
    if _INITIALIZED:
        return True
    if _INIT_FAILED:
        # 模型是**可下载**的（后端的全部意义就在此）：上一次因「文件缺失」失败后，
        # 用户可能已经把模型装进目录。只在这种失败下允许重试，且由 `is_ner_available()`
        # 先判文件（几次 stat，不建 session）。其它失败（依赖缺、标签非法）仍不重试 ——
        # 那个判据没变，反复重试只会把 cost 挂在每个请求上。
        if _LAST_ERROR and "模型文件缺失" in _LAST_ERROR and is_ner_available():
            with _INIT_LOCK:
                if _LAST_ERROR and "模型文件缺失" in _LAST_ERROR and is_ner_available():
                    _INIT_FAILED = False
                    _LAST_ERROR = ""
        else:
            return False

    deadline = _current_deadline()
    if deadline is None or not _acquire_until(_INIT_LOCK, deadline):
        return False
    try:
        if _cancelled() or time.monotonic() >= deadline:
            return False
        # 双检：拿到锁之后再确认一次，否则两个线程仍会各建一个 session
        if _INITIALIZED:
            return True
        if _INIT_FAILED:
            return False
        ok = _init_ner_locked()
        if ok:
            _ensure_idle_reaper()
        return ok
    finally:
        _INIT_LOCK.release()


def warmup(timeout_s: float = 60.0) -> bool:
    """启动预热：把模型加载与首窗推理从「第一个用户请求」挪到进程启动阶段。

    为什么需要（批次 8）：模型是**懒加载**的，第一个请求要额外承担
    InferenceSession 构建 + 图优化 + 首窗推理，实测冷启动数秒。那段耗时落在
    某个倒霉请求的 `mask_ms` 里，长会话下还会直接撞 `CALL_BUDGET_S`，
    表现为「刚启动那几轮特别慢、还可能漏码」。

    幂等；只做一次；失败不抛异常也不阻断（模型缺失/依赖缺失由既有告警路径说明）。
    """
    global _WARMED
    if _WARMED and _INITIALIZED:
        return True
    rpc_url, rpc_token = _rpc_config()
    if rpc_url:
        try:
            import ner_rpc
            resp = ner_rpc.rpc_warmup(
                rpc_url, rpc_token,
                backend=_ACTIVE_BACKEND,
                timeout_s=max(1.0, float(timeout_s)),
            )
            ok = bool(resp.get("warmed", True))
            _WARMED = ok
            return ok
        except Exception as e:                                   # noqa: BLE001
            _warn_once("warmup", f"共享语义识别预热失败（不影响后续请求）：{type(e).__name__}: {e}")
            return False
    if not is_ner_available():
        return False
    with _borrow_ner_model():
        if not _init_ner():
            return False
        _WARMED = True
        try:
            # 只建 session 不推理时，首次 run 仍要付图优化与内存池分配的钱。
            # 这里跑一个短窗（含汉字，不会被无汉字早返回跳过）把这份钱花在启动阶段。
            _decode_chunks("预热", time.monotonic() + max(1.0, float(timeout_s)))
        except Exception as e:                                   # noqa: BLE001
            _warn_once("warmup", f"语义识别预热推理失败（不影响后续请求）：{type(e).__name__}: {e}")
        return True


def _init_ner_locked():
    global _SESSION, _TOKENIZER, _ID2LABEL, _INITIALIZED, _INIT_FAILED, _LAST_ERROR
    global _INTRA_THREADS
    if not is_ner_available():
        _INIT_FAILED = True
        missing = _missing_deps()
        if missing and all((_MODEL_DIR / f).is_file() for f in _active_files()):
            _LAST_ERROR = (
                f"推理依赖缺失（{', '.join(missing)}，目录 {_MODEL_DIR}）"
            )
            _warn_once("init_failed", _LAST_ERROR + "，语义实体识别未启用")
        else:
            _LAST_ERROR = f"模型文件缺失（{NER_BACKENDS[_ACTIVE_BACKEND]['name']}，目录 {_MODEL_DIR}）"
            _warn_once("model_missing", _LAST_ERROR + "，语义实体识别未启用")
        return False

    try:
        import onnxruntime as ort
        from tokenizers import Tokenizer

        tok_path = _MODEL_DIR / "tokenizer.json"
        cfg_path = _MODEL_DIR / "config.json"
        # 模型与标签文件按**目录内容**选（不看全局后端）：`set_backend` 与
        # 测试里的 `_MODEL_DIR` 补丁不总是同步，按内容判才不会拿错文件。
        is_astr = _is_astr_dir(_MODEL_DIR)
        model_path = _MODEL_DIR / ("model_int8.onnx" if is_astr else "model_quantized.onnx")

        _TOKENIZER = Tokenizer.from_file(str(tok_path))
        label_path = (_MODEL_DIR / "labels.json") if (_MODEL_DIR / "labels.json").is_file() else cfg_path
        with open(label_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
        _ID2LABEL = cfg.get("id2label", {})

        # CPU 推理线程数按核数自适应（A-4），实测约 0.25ms/字，见模块头部成本模型。
        _INTRA_THREADS = _intra_threads()
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = _INTRA_THREADS
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        # 默认关闭只涨不缩的 CPU Arena（与 ocr_engine 对齐）：单次长文本峰值后不再永久锁死高水位。
        # 如需极限吞吐可显式设 MASKIT_NER_MEM_ARENA=1 恢复默认行为。
        if _env_int("MASKIT_NER_MEM_ARENA", 0) == 0:
            opts.enable_cpu_mem_arena = False
        # 关掉 ONNX 线程池的**空转**（批次 8 实测，这是「2 核跑满」的第三个来源）。
        # onnxruntime 的 intra-op 线程池默认在每次推理结束后继续忙等约 1 秒才挂起：
        # 实测一次推理完再空闲 1s，进程 CPU 又多了 1173ms（≈1.2 个核秒白烧）。
        # 真实负载里请求之间本来就有间隔，于是**每轮都白烧一次** —— 长会话下就是
        # “明明没在推理，CPU 却一直有底噪”。关掉后同一测试的空闲 CPU 为 0ms，
        # 而连续推理的墙钟/CPU 不变（83→90ms / 333→338ms，同量级）。
        # 老版本 onnxruntime 可能不认这个键：认不出就跳过，绝不因此让初始化失败。
        if _env_int("MASKIT_NER_SPINNING", 0) == 0:
            try:
                opts.add_session_config_entry("session.intra_op.allow_spinning", "0")
            except Exception:
                pass

        _SESSION = ort.InferenceSession(str(model_path), sess_options=opts, providers=["CPUExecutionProvider"])
        _INITIALIZED = True
        return True
    except Exception as e:
        _INIT_FAILED = True
        _LAST_ERROR = f"{type(e).__name__}: {e}"
        # 依赖缺失（onnxruntime/tokenizers 未安装）会走到这里，必须给出可执行的提示：
        # 正式包缺少依赖时只会打到这里，否则用户只看到「开了没效果」。
        _warn_once("init_failed",
                   f"初始化失败，语义实体识别不可用：{_LAST_ERROR}"
                   f"（缺少 onnxruntime/tokenizers 依赖或模型文件损坏；依赖见 requirements-dev.txt）")
        return False


def _map_category(tag: str) -> Optional[str]:
    """将 OntoNotes 细粒度标签映射到统一的标准脱敏标签。"""
    if tag == "PERSON":
        return "NAME"
    if tag == "ORG":
        return "ORG"
    if tag in ADDR_TAGS:
        return "ADDR"
    return None


_ASTR_CATEGORY = {
    "email": "EMAIL", "phone": "PHONE", "account": "ACCOUNT",
    "payment_card": "CARD", "ip_address": "IP", "url": "URL",
    "common_secret": "SECRET", "private_address": "ADDR",
    "private_date": "DATE", "private_person": "NAME",
}


def _decode_builtin_window(text, pos, preds, offsets, id2label):
    """内置 BERT 的 B/I/E/S BIO 解码（保持原有行为，不引入阈值）。"""
    spans, curr = [], None
    for pred, (s, e) in zip(preds, offsets):
        if s == e:
            continue
        lbl = id2label.get(str(int(pred)), "O")
        if len(lbl) < 3 or lbl[1] != "-":
            if curr:
                spans.append(curr)
            curr = None
            continue
        prefix, tag = lbl[0], lbl[2:]
        cat = _map_category(tag)
        if not cat:
            if curr:
                spans.append(curr)
            curr = None
            continue
        abs_s, abs_e = pos + s, pos + e
        if prefix in ("B", "S"):
            if curr:
                spans.append(curr)
            curr = {"type": cat, "start": abs_s, "end": abs_e, "text": text[abs_s:abs_e]}
            if prefix == "S":
                spans.append(curr)
                curr = None
        elif prefix in ("I", "E"):
            if curr and curr["type"] == cat:
                curr["end"] = abs_e
                curr["text"] = text[curr["start"]:abs_e]
                if prefix == "E":
                    spans.append(curr)
                    curr = None
            else:
                if curr:
                    spans.append(curr)
                curr = {"type": cat, "start": abs_s, "end": abs_e, "text": text[abs_s:abs_e]}
                if prefix == "E":
                    spans.append(curr)
                    curr = None
    if curr:
        spans.append(curr)
    return spans


def _decode_astr_window(text, pos, preds, probs, offsets, id2label):
    """AstrLink 的 B/I 解码；按模型卡推荐丢弃 span 分数 < 0.8 的结果。"""
    spans, curr = [], None
    threshold = float(NER_BACKENDS[BACKEND_ASTR]["min_score"])
    for pred, score, (s, e) in zip(preds, probs, offsets):
        if s == e:
            continue
        lbl = id2label.get(str(int(pred)), "O")
        tag, _, kind = lbl.partition("-")
        if tag == "O":
            curr = None
        elif tag == "B" or curr is None or curr["_kind"] != kind:
            curr = {"_kind": kind, "start": pos + s, "end": pos + e, "score": float(score)}
            spans.append(curr)
        else:
            curr["end"] = pos + e
            curr["score"] = min(curr["score"], float(score))
    out = []
    for sp in spans:
        if sp["score"] < threshold:
            continue
        cat = _ASTR_CATEGORY.get(sp["_kind"])
        if not cat:
            continue
        s0, e0 = sp["start"], sp["end"]
        raw = text[s0:e0]
        trimmed = raw.strip()
        if not trimmed:
            continue
        lead = len(raw) - len(raw.lstrip())
        s0 += lead
        e0 = s0 + len(trimmed)
        out.append({"type": cat, "start": s0, "end": e0,
                    "text": trimmed})
    return out


def _run_window_logits(session, windows, np):
    """对一组等长补齐的窗口跑一次 `session.run`，返回**每窗**的 logits。

    单窗口时保持旧的二维 shape 路径（不 padding），确保 `NER_BATCH=1` 与旧实现
    逐字节一致——这是线上回退档，不能有第二种行为。
    """
    if len(windows) == 1:
        w = windows[0]
        input_ids = np.array([w["ids"]], dtype=np.int64)
        inputs = {
            "input_ids": input_ids,
            "attention_mask": np.array([w["mask"]], dtype=np.int64),
            # 用 `zeros_like` 而不是 `zeros((1, n))`：边界测试用轻量假 numpy 跑
            # （只提供 array/zeros_like/argmax），`zeros` 不存在会直接 AttributeError。
            "token_type_ids": np.zeros_like(input_ids),
        }
        return [session.run(None, inputs)[0][0]]
    maxlen = max(len(w["ids"]) for w in windows)
    ids = np.zeros_like([[0] * maxlen for _ in windows], dtype=np.int64)
    mask = np.zeros_like([[0] * maxlen for _ in windows], dtype=np.int64)
    for i, w in enumerate(windows):
        n = len(w["ids"])
        ids[i, :n] = w["ids"]
        mask[i, :n] = w["mask"]
    inputs = {
        "input_ids": ids,
        "attention_mask": mask,
        "token_type_ids": np.zeros_like(ids, dtype=np.int64),
    }
    out = session.run(None, inputs)[0]
    return [out[i] for i in range(len(windows))]


def _decode_chunks(text: str, deadline: float) -> Tuple[List[Dict], bool]:
    """分块滑窗推理，返回 (原始实体片段, 是否完整跑完)。

    `complete` 必须如实回报：预算超时或单块推理异常都会 `break` 并带着**残缺**的
    实体列表返回，调用方据此决定要不要写缓存（审计 M6）。

    **会话参数在函数入口快照**：`set_backend` 可能在推理途中被配置热重载调用，
    它会把 `_SESSION` / `_TOKENIZER` / `_ID2LABEL` 换成新后端的。不抽快照的话，
    同一段文本会拿旧 session 的结果配新后端的标签表 —— 轻则漏码，重则
    `_SESSION.run` 摊上 None 抛异常，`complete=False` 后触发严格模式 503。

    **批推理（2026-12-15，默认关闭）**：窗口可收集成批（`NER_BATCH`，默认 1）一次 run。
    padding 位置的 logits 不参与解码，但**量化模型在不同 batch 形状下输出会变**——
    实测同一段文本 batch=1/4 的实体集合不同，且耗时无改善，所以线上口径是 1。
    批路径保留给非量化后端，批失败时自动逐窗重跑并计 `batch_fallback`。
    """
    import numpy as np

    session = _SESSION
    tokenizer = _TOKENIZER
    id2label = _ID2LABEL
    backend = _ACTIVE_BACKEND
    cjk_gate = bool(NER_BACKENDS[backend]["cjk_gate"])

    # 窗口大小 / 步长走模块级常量（`CHUNK_SIZE` / `STRIDE`，见定义处的实测依据）。
    text_len = len(text)
    raw_entities: List[Dict] = []
    complete = True
    batch_size = max(1, min(8, int(NER_BATCH or 1)))

    pending: List[Dict] = []
    pos = 0
    while pos < text_len or pending:
        # ---- 收集阶段：凑满一批窗口（纯英文窗口在这里跳过，不占 batch）----
        while pos < text_len and len(pending) < batch_size:
            if _stopped(deadline):
                complete = False
                break
            chunk = text[pos:pos + CHUNK_SIZE]
            if not chunk:
                pos = text_len
                break
            if cjk_gate and _CJK_RX.search(chunk) is None:
                if pos + CHUNK_SIZE >= text_len:
                    pos = text_len
                    break
                pos += STRIDE
                continue
            encoded = tokenizer.encode(chunk)
            # 硬上限：BERT 类模型的 position embedding 只有 512 个位置，超了 ONNX 会直接报错
            # （实测 AstrLink：513 token → `Add_1` BroadcastIterator 失败），而 XLM-R 对罕见
            # 字符会逐 byte 回退，最坏 4 token/字。这里按**字符比例缩窗**后重编，
            # 宁可少扫这几十字（下一窗有 50 字重叠），也不要把整段搞成 infer_failed。
            if len(encoded.ids) > _MAX_WINDOW_TOKENS:
                keep = max(32, int(len(chunk) * _MAX_WINDOW_TOKENS / max(1, len(encoded.ids))) - 2)
                chunk = chunk[:keep]
                encoded = tokenizer.encode(chunk)
                _warn_once("window_shrunk",
                           f"单窗口 token 数超过模型上限，已按比例缩窗至 {len(chunk)} 字")
            pending.append({
                "pos": pos, "ids": encoded.ids, "mask": encoded.attention_mask,
                "offsets": encoded.offsets,
            })
            # 推进量按**实际跑完的窗口**算（缩窗时不能用固定 STRIDE，否则会跳过中间未扫的字）。
            # 正常窗口 len(chunk)==CHUNK_SIZE → advance STRIDE。
            if pos + len(chunk) >= text_len:
                pos = text_len
                break
            pos += max(1, min(STRIDE, len(chunk) - (CHUNK_SIZE - STRIDE)))

        if not pending:
            if not complete:
                break
            if pos >= text_len:
                break
            continue      # 只发生了「纯英文跳过」，继续收集下一个窗口

        group, pending = pending, []
        if _stopped(deadline):
            complete = False
            break
        try:
            _metric_add("windows", len(group))
            logits_list = _run_window_logits(session, group, np)
        except Exception as e:
            # 批推理失败（形状/后端不支持等）→ 逐窗重跑。宁可慢，不能少扫。
            _metric_add("batch_fallback", 1)
            try:
                logits_list = []
                for w in group:
                    logits_list.extend(_run_window_logits(session, [w], np))
            except Exception as e2:
                # 逐窗也失败：记一次日志后收手，返回已收集的部分实体。
                # 曾完全静默 break，用户侧只表现为「部分文本没打码」。
                _note_skip("infer_failed",
                           f"推理异常，本段仅返回已识别结果：{type(e).__name__}: {e2}")
                complete = False
                break

        for win, logits in zip(group, logits_list):
            preds = np.argmax(logits, axis=-1)
            probs = None
            if backend == BACKEND_ASTR:
                z = logits - logits.max(axis=-1, keepdims=True)
                exp = np.exp(z)
                probs = exp / exp.sum(axis=-1, keepdims=True)
                probs = probs.max(axis=-1)
            offsets = win["offsets"]
            if backend == BACKEND_ASTR:
                raw_entities.extend(
                    _decode_astr_window(text, win["pos"], preds, probs, offsets, id2label))
            else:
                raw_entities.extend(
                    _decode_builtin_window(text, win["pos"], preds, offsets, id2label))

        if _stopped(deadline):
            complete = False
            break

    return raw_entities, complete


# 相邻同类型实体的缝合判据（2026-12-14）
#
# 现象（真机复现，内置模型）：
#   「国家税务总局重庆市税务局」→ ORG[0,6) + ORG[6,12)，正文里出现**两个**占位符；
#   「招商银行股份有限公司重庆分行营业部」→ ORG[0,10) + ORG[11,14)，中间那个
#   「重」既不属于任何实体也不打码 —— 单字明文出网（不只是难看）。
# 两段同标签、中间只隔 0~2 个汉字时，它几乎必然是同一个词的内部切口，缝合只会
# **扩大**覆盖范围（把中间那个字一起遮掉），不会让任何原本被遮的字符变回明文。
#
# 但不能无脑按标签缝：`华为技术有限公司与中兴通讯股份有限公司` 中间隔的是连词
# 「与」，缝起来会把两家公司并成一个占位符（还原仍正确，但语义糊成一团、
# 条目统计与详情页失真）。所以非 ADDR 标签只允许「空隔」或「纯汉字且不含
# 连接词/标点」的 0~2 字间隔；ADDR 沿用旧的 6 字宽松口径，只补上顿号冒号。
_STITCH_STOP_CHARS = set("与和及或的在于对等从由为是以并而则、，。；：！？,;:!?\n\r\t 　")
_STITCH_MAX_GAP_HAN = 2

# ORG 的「连接件间隔」白名单（2026-12-15，U5）。
#
# 真机最典型的切碎形态：模型把 `中国工商银行股份有限公司重庆市分行` 拆成
# `中国工商银行` + `重庆市分行`，中间隔 4 个汉字 `股份有限公司` —— 超过
# `_STITCH_MAX_GAP_HAN=2`，于是**同一个机构变成两个占位符**（用户看到的就是
# "一个完整的敏感词被识别成多个"）。
#
# 只放行这张表，不做"放宽到 N 个字"：机构名之间的连接件就那么几种，白名单既能
# 修掉真实切碎，又不会把 `华为技术有限公司` 与 `中兴通讯股份有限公司` 这种
# 真·两家公司（间隔是 `与`）缝在一起。
_ORG_BRIDGE_GAPS = frozenset({
    "股份有限公司", "有限责任公司", "有限公司", "股份", "集团", "控股", "分公司",
    "子公司", "支公司", "营业部", "办事处", "代表处", "总局", "管理局", "分部",
    "分行", "支行", "营业厅", "事业部", "研究院", "研究所", "委员会",
})


def _is_org_bridge_gap(gap):
    """gap 是不是「机构名内部连接件」的一部分（完整命中，或被模型切口切掉一半）。

    2026-12-16：实测模型切口常落在连接件**中间** —— `中国工商银行` + `重庆市分行`
    中间隔的是 `股份有限`（4 字），而不是完整的 `股份有限公司`，只认完整串等于
    漏掉真实切碎。所以对 ≥3 字、纯汉字、不含断点字的 gap，放行「某个白名单连接件的
    连续子串」（切口可能落在连接件任意位置：`有限责`/`限责任`/`责任公` 都是
    `有限责任公司` 的内部片段）。

    仍然不放行真·分隔词与地名片段：`与`/`和`/`的` 不足 3 字且是断点字，
    `重庆市`/`渝北区` 不在任何连接件里 —— 两家公司与「总行+分行」不会被缝到一起。
    """
    if not gap or len(gap) < 3:
        return False
    for ch in gap:
        if ch in _STITCH_STOP_CHARS or not ("\u4e00" <= ch <= "\u9fff"):
            return False
    for token in _ORG_BRIDGE_GAPS:
        if len(gap) < len(token) and gap in token:
            return True
    return False


def _stitch_gap_ok(label, gap):
    """两段同标签实体之间的 gap 是否该缝掉（True = 合并成一条）。纯函数，不抛异常。"""
    if label == "ADDR":
        return len(gap) <= 6 and not any(
            p in gap for p in ("，", "。", "！", "？", ";", ",", "、", "："))
    if gap == "":
        return True
    if label == "ORG" and (gap in _ORG_BRIDGE_GAPS or _is_org_bridge_gap(gap)):
        return True
    if len(gap) > _STITCH_MAX_GAP_HAN:
        return False
    for ch in gap:
        if ch in _STITCH_STOP_CHARS:
            return False
        if not ("\u4e00" <= ch <= "\u9fff"):
            return False
    return True


def _stitch_adjacent(ents, text):
    """把相邻同类型实体缝成一条（返回新列表，不改入参 dict）。"""
    out: List[Dict] = []
    for ent in ents:
        if out:
            prev = out[-1]
            if prev.get("type") == ent.get("type") and _stitch_gap_ok(
                    prev.get("type"), text[prev["end"]:ent["start"]]):
                out[-1] = dict(prev, end=ent["end"],
                               text=text[prev["start"]:ent["end"]])
                continue
        out.append(dict(ent))
    return out


# ── 机构名结构性召回（2026-12-15）────────────────────────────────────────────
# 为什么要这一层：内置 BERT 在**长上下文**里会整段漏掉机构名。同一句「客户单位为
# 重庆恒瑞建筑工程有限公司」单独喂进去能识别，混在 400 字的会话里就一条都不给
# （实测，见 DESIGN §U9）。机构名带确定性后缀，属于「形态可判」的实体，不该
# 完全依赖模型召回 —— 漏一个机构名就是一段明文出网。
#
# 安全方向：这一层**只增不减**（只在模型没覆盖的区间补 ORG），最坏是多重遮一个
# 词；漏遮才是不可逆的。所以护栏只用来挡「明显不是机构」的通用词，不用来
# 追求精确（精确不是这一层的目标）。
_ORG_STRUCT_SUFFIXES = (
    "有限责任公司", "股份有限公司", "集团有限公司", "有限公司", "分公司",
    "支行", "分行", "银行", "集团", "公司", "医院", "卫生院", "诊所",
    "大学", "学院", "学校", "中学", "小学", "幼儿园",
    "研究院", "研究所", "事务所", "酒店", "宾馆", "超市", "物业",
)
# 长后缀优先匹配（`有限公司` 不能被 `公司` 先吃掉，否则前缀会少两个字）。
_ORG_STRUCT_RX = re.compile("|".join(
    sorted(_ORG_STRUCT_SUFFIXES, key=len, reverse=True)))
# 向前回退时的**断点字**：虚词/数量词/单据标签字。
# 没有这一层，「客户所在单位为重庆恒瑞建筑工程有限公司」会把「客户所在单位为」也
# 圈进机构名（前缀回退到行首）；而「开户行中国工商银行…」会把「开户」当成名字的一部分。
# `行`/`户`/`号`/`名` 都在里面：它们是标签字（开户行、账号名），不是机构名本身。
_ORG_PREFIX_STOP = frozenset(
    "为是在的于由和与及或称叫名系即从向给让使对把被将了着过等行户号码笔张")
# 每个后缀要求的最短前缀（汉字数）。「公司/银行/医院」这类太泛，至少要 4 个字
# 才不像通用词（挡住「本公司」「贵公司」「这家银行」）；「大学/学院/有限公司」
# 自带上位限定，2 个字就够（挡住「大学」「学院」这类裸后缀）。
_ORG_PREFIX_MIN_DEFAULT = 2
_ORG_PREFIX_MIN = {
    "公司": 4, "分公司": 4, "集团": 4, "集团有限公司": 4,
    # 「XX有限公司」只要求 3 字：2 字常常是被断点字切开的半截
    # （「华为技术有限公司」只回退到「技术」），3 字会触发跨断点字再补，
    # 补完正好是「华为技术」。
    "有限公司": 3,
    "银行": 4, "支行": 4, "分行": 4, "医院": 4, "卫生院": 4, "诊所": 3,
    "酒店": 4, "宾馆": 4, "超市": 4, "物业": 4, "事务所": 3,
}
_ORG_PREFIX_MAX = 20
# 回退到句首时最常见的是**连词/动词**（「…申请表，并致电江北区支行确认」），
# 它们不属于机构名。逐个从**前缀开头**剥掉（只剥开头，不动中间：
# 「重庆电力公司」的「电」在中间，不会被剥）。
_ORG_LEAD_DROP = frozenset("并且又也就都仍再即故但因而且则其该此本我你他她它致使请让叫联电到去来往赴经已另并着过")
# 断点字里**允许跨过一次**的子集：它们既是标签字，也会真的出现在机构名内部
# （「华为技术有限公司」的「为」、「招商银行股份有限公司」的「行」）。
# 其余断点字（和/与/的/在/是/于/…）是**硬边界**：跨过去就会把前一个短语吞进
# 机构名 —— 实测「我们公司和贵公司都同意」被整段遮成「们公司和贵公司」，
# 「这份合同的公司名称有误」被遮成「这份合同的公司」。
_ORG_PREFIX_SOFT_CROSS = frozenset("为行")
# 前缀里的**非机构名词**（动词短语 / 单据名词 / 泛指词）：它们会被回退一起吞进来
# （实测「请把资料交到沙坪坝区人民医院」→ 前缀「资料交到沙坪坝区人民」）。
# 命中时把前缀**开头**的这类词逐个剥掉（不动中间），再重新判长度。
# 只收「几乎不可能出现在机构名里」的词：单字（本/贵/该）不在表内 —— 它们会
# 误伤「贵州银行」「日本银行」；真机构名里出现表内词（极罕见）时本层宁可放弃，
# 交给模型兜（这一层是补充召回，不是唯一防线）。
_ORG_PREFIX_JUNK = (
    "我们", "你们", "他们", "她们", "这家", "那家", "这份", "那份", "这个", "那个",
    "合同", "资料", "文件", "发票", "订单", "附件", "报表", "申请", "表单",
    "单位", "客户", "甲方", "乙方", "委托", "授权",
    "交到", "送到", "寄到", "位于", "来自", "属于", "关于", "根据", "按照",
    "通过", "联系", "收件", "发件", "付款", "收款", "转账", "备注", "说明", "通知", "确认",
)


def _trim_junk_prefix(text, start, stop):
    """把 `text[start:stop]` **开头**的垃圾词逐个剥掉，返回新起点。

    只剥开头，不动中间：机构名里出现表内词（极罕见）时不能把名字从中间切开 ——
    2026-12-16 第一版按「最后一个垃圾词之后」裁，结果「重庆客户服务中心有限公司」
    只剩「服务中心有限公司」，「重庆」反而变成明文。开头剥离既解决
    「资料交到XX医院」这种动词短语前缀，又不会切进真机构名。

    纯函数：开头没有垃圾词时原样返回 `start`。
    """
    cut = 0
    while cut < stop - start:
        rest = text[start + cut:stop]
        hit = None
        for tok in _ORG_PREFIX_JUNK:
            if rest.startswith(tok):
                hit = tok
                break
        if hit is None:
            break
        cut += len(hit)
    return start + cut


def _structural_org_spans(text):
    """按后缀找出「XX公司/XX银行」这类机构名区间（纯规则，不依赖模型）。"""
    if not text:
        return []
    out = []
    for m in _ORG_STRUCT_RX.finditer(text):
        end = m.end()
        suffix = m.group(0)
        need = _ORG_PREFIX_MIN.get(suffix, _ORG_PREFIX_MIN_DEFAULT)
        i = m.start()
        steps = 0
        while i > 0 and steps < _ORG_PREFIX_MAX:
            ch = text[i - 1]
            if not ("\u4e00" <= ch <= "\u9fff"):
                break                     # 标点/数字/英文/占位符边界
            if ch in _ORG_PREFIX_STOP:
                break
            i -= 1
            steps += 1
        if steps < need:
            # 前缀不够长时**跨过一个断点字再补**：断点字常常同时是机构名的一部分
            # （「华为技术有限公司」的「为」、「招商银行股份有限公司」的「行」）。
            # 2026-12-16 收紧：只允许跨 `_ORG_PREFIX_SOFT_CROSS` 里的字，且**最多跨
            # 一个**；跨完之后照常遇断点字就停。旧实现不区分断点字、不限次数，
            # 于是「我们公司和贵公司」「这份合同的公司」这类泛指写法被整段吞进
            # 机构名（与「泛指词不会被误遮」的承诺相反）。
            j, extra, crossed = i, 0, False
            limit = (need - steps) + 2
            while j > 0 and extra < limit:
                ch = text[j - 1]
                if not ("\u4e00" <= ch <= "\u9fff"):
                    break
                if ch in _ORG_PREFIX_STOP:
                    if crossed or ch not in _ORG_PREFIX_SOFT_CROSS:
                        break
                    crossed = True
                j -= 1
                extra += 1
            if steps + extra >= need:
                i, steps = j, steps + extra
        if steps < need:
            continue
        # 剥掉句首连词/动词（「并致电江北区支行」→「江北区支行」），剥完还不够长就放弃。
        while i < m.start() and text[i] in _ORG_LEAD_DROP:
            i += 1
            steps -= 1
        # 前缀里混进动词短语/单据名词（「资料交到沙坪坝区人民」）时截到该词之后。
        trimmed = _trim_junk_prefix(text, i, m.start())
        if trimmed != i:
            i, steps = trimmed, m.start() - trimmed
        if steps < need:
            continue
        # 尾随英文/数字（如 `公司2024`、`银行ABC`）不算机构名的一部分，保持原样。
        out.append((i, end, text[i:end]))
    return out


def _subtract_covered(span, covered):
    """返回 `span` 里**没被 `covered` 盖住**的子区间（升序、互不相接）。纯函数。"""
    start, end = span
    gaps = []
    cur = start
    for c_start, c_end in sorted(covered):
        if c_end <= cur:
            continue
        if c_start >= end:
            break
        if c_start > cur:
            gaps.append((cur, min(c_start, end)))
        cur = max(cur, c_end)
        if cur >= end:
            break
    if cur < end:
        gaps.append((cur, end))
    return [g for g in gaps if g[1] > g[0]]


def _merge_structural_orgs(ents, text):
    """把规则召回的机构名并进实体表：**补齐模型没覆盖的部分**。

    2026-12-16 修正（漏遮）：旧实现遇到「与模型实体有任何重叠」就整条放弃，于是
    模型只认出机构名的一小段（「重庆」）时，后半段（「恒瑞建筑工程有限公司」）
    会以明文出网 —— 与本层「只增不减、漏遮才是不可逆的」的初衷正好相反。

    现在改成**区间减法**：规则区间减去已被覆盖的部分，剩下的每一段都补成 ORG。
    这样既不会与已有实体重叠（下游不需要再去重），也不会因为「模型沾了一点边」
    就整条放过；补出来的相邻片段由 `_stitch_adjacent` 缝回一条（空 gap 必缝）。
    """
    spans = _structural_org_spans(text)
    if not spans:
        return ents
    out = [dict(e) for e in ents]
    for start, end, _raw in spans:
        covered = [(e["start"], e["end"]) for e in out
                   if e["start"] < end and e["end"] > start]
        for g_start, g_end in _subtract_covered((start, end), covered):
            out.append({"type": "ORG", "start": g_start, "end": g_end,
                        "text": text[g_start:g_end]})
    out.sort(key=lambda x: (x["start"], -x["end"]))
    return out


def extract_entities(text: str) -> List[Dict]:
    """提取文本中的命名实体（人名、机构名、地址）。

    返回: [{"type": "NAME"|"ORG"|"ADDR", "start": int, "end": int, "text": str}]
    返回的 dict 允许调用方读取，改动不会污染缓存（每次返回独立副本）。

    **这是唯一对外入口**：出口统一过一层「代码标识符」过滤
    （`_looks_like_code_identifier`，理由见其注释）——中文 BERT 在带中文注释的
    代码窗口里会把 `JSON.parse` 这类标识符判成人名，而误掩码会直接改坏模型
    看到的代码。过滤只删实体、不改变任何已通过判据的实体。
    """
    backend_snap = _ACTIVE_BACKEND
    entities = _extract_entities_raw(text)
    # 两个后端共用同一出口，但降噪判据不同（`_is_false_positive_entity` 内部按后端分叉）：
    # 内置中文 BERT 要挡 ASCII 标识符与中文形态噪声；AstrLink 恰恰要覆盖英文地址/凭据。
    return [e for e in entities
            if not _is_false_positive_entity(e.get("type"), e.get("text"), backend_snap)]


def _extract_entities_raw(text: str) -> List[Dict]:
    """`extract_entities` 的推理主体。

    **不要直接从业务代码调它**：出口过滤在公共入口那层，绕过等于放代码标识符
    继续被当作人名掩码。分段递归（`_extract_long`）也调本函数，避免同一实体
    被过滤两次。
    """
    if not text or not isinstance(text, str) or len(text.strip()) < 2:
        return []
    _touch_ner_activity()

    # 本次调用用哪个后端：**开头快照**，后面全部读这个局部值。
    # 配置热重载可能在任何时刻调 `set_backend`；中途换值会让“按 A 后端估价、
    # 用 B 后端推理”这种不一致出现（且 `_decode_chunks` 的快照会与这里不匹配）。
    backend = _ACTIVE_BACKEND

    # 纯英文/代码/无汉字文本直接跳过：本引擎基于中文 BERT（OntoNotes 5.0），
    # 仅负责人名 (NAME)、机构 (ORG)、详细地址 (ADDR) 三类中文实体。
    # 纯英文或代码中无中文实体，反而会被 BERT subword 切碎产生误报（如将英文参数误报为人名）。
    #
    # 这里用 `_is_fully_placeholderized` 而不是裸 `_CJK_RX.search`：后者会把
    # 「`{{NAME_xxx}}` + 标点 + 英文」这类**已完全遮好**的历史叶子当成待扫文本，
    # 每轮白跑一次推理（真机大量存在）。前者把占位符先删掉再判汉字 ——
    # 语义严格等价（删掉的本来就是不需要识别的占位符），但少了一次 50~250ms 的推理。
    # 早退：已经全部遮好的叶子不用再跑推理（两个后端判据不同，见两个函数注释）。
    if backend == BACKEND_BUILTIN:
        if _is_fully_placeholderized(text):
            return []
    elif _is_only_placeholders(text):
        return []

    if _cancelled():
        _note_skip("cancelled")
        return []

    # 超长文本 → 分段识别（旧行为是整条跳过并记 too_long，见 MAX_TEXT_CHARS 的注释）。
    if len(text) > MAX_TEXT_CHARS:
        return _extract_long(text)

    with _CACHE_LOCK:
        _fp = _cache_fingerprint(text)
        cached = _CACHE.get(_fp)
        if cached is not None:
            _CACHE.move_to_end(_fp)
            _CACHE_STATS["hit"] = _CACHE_STATS.get("hit", 0) + 1
        else:
            _CACHE_STATS["miss"] = _CACHE_STATS.get("miss", 0) + 1
    _metric_add("cache_hit" if cached is not None else "cache_miss", 1)
    if _cancelled():
        _note_skip("cancelled")
        return []
    # Completed cache entries need no inference budget. Cancellation still wins.
    if cached is not None:
        # 值只有位置与类别，`text` 从**当前文本**即时切出：命中即摘要相等，
        # 也就意味着文本逐字节相同，重建结果与当初完全一致。
        return [{"type": t, "start": s, "end": e, "text": text[s:e]}
                for (s, e, t) in cached[1]]
    # 真正走模型推理的分支：
    # - 启用共享 NER RPC（主代理 / 订阅代理子进程）时绝不在本进程加载 ONNX，
    #   所有 L1 缓存未命中统一委托给 panel 进程里的唯一共享推理服务；
    # - 否则在本进程借用模型并加载/推理（服务端、面板、单测走此路径）。
    rpc_url, rpc_token = _rpc_config()
    if rpc_url:
        return _extract_via_rpc(text, backend, _fp, rpc_url, rpc_token)
    with _borrow_ner_model():
        return _extract_uncached(text, backend, _fp)


def _extract_single_for_rpc(text: str) -> Tuple[List[Dict], bool]:
    """共享 NER 服务端入口：本进程强制本地推理并返回 `(entities, complete)`。"""
    prev = getattr(_local, "force_local", False)
    _local.force_local = True
    try:
        entities = _extract_entities_raw(text)
    finally:
        _local.force_local = prev
    skips = getattr(_local, "skips", None) or {}
    complete = not any(k in _CACHE_POISON_SKIPS for k in skips if skips.get(k))
    return entities, complete


def _extract_via_rpc(text: str, backend: str, _fp: str, rpc_url: str, rpc_token: str) -> List[Dict]:
    """代理子进程通过回环 Keep-Alive RPC 委托共享 NER 服务执行单段推理。"""
    deadline = _current_deadline()
    if _stopped(deadline, "budget_exhausted"):
        return []
    remaining_s = max(0.05, deadline - time.monotonic())
    patient = bool(getattr(_local, "patient", False))
    try:
        import ner_rpc
        resp = ner_rpc.rpc_extract(
            rpc_url,
            rpc_token,
            text,
            backend=backend,
            budget_s=remaining_s,
            patient=patient,
            timeout_s=min(remaining_s + 0.5, 30.0),
        )
    except TimeoutError:
        _note_skip("deadline", "共享语义推理请求超时")
        return []
    except Exception as exc:
        try:
            import ner_rpc
            ner_rpc.close_client_connections()
        except Exception:
            pass
        if (os.environ.get("MASKIT_NER_RPC_FALLBACK_LOCAL") or "").strip() == "1":
            with _borrow_ner_model():
                return _extract_uncached(text, backend, _fp)
        _note_skip("rpc_unavailable", f"共享语义推理服务暂不可达：{type(exc).__name__}")
        return []

    server_skips = resp.get("skips") if isinstance(resp.get("skips"), dict) else {}
    poisoned = False
    for raw_k, raw_cnt in server_skips.items():
        k = str(raw_k)
        try:
            cnt = max(0, min(64, int(raw_cnt)))
        except (TypeError, ValueError):
            cnt = 0
        if cnt <= 0:
            continue
        if k in _CACHE_POISON_SKIPS:
            poisoned = True
        for _ in range(cnt):
            _note_skip(k)

    server_metrics = resp.get("metrics") if isinstance(resp.get("metrics"), dict) else {}
    for mk, mv in server_metrics.items():
        if isinstance(mv, (int, float)) and not isinstance(mv, bool):
            _metric_add(str(mk), mv)

    entities: List[Dict] = []
    text_len = len(text)
    raw_spans = resp.get("spans") if isinstance(resp.get("spans"), list) else []
    for item in raw_spans:
        if not isinstance(item, (list, tuple)) or len(item) != 3:
            continue
        try:
            s, e = int(item[0]), int(item[1])
            etype = str(item[2])
        except (TypeError, ValueError):
            continue
        if 0 <= s < e <= text_len:
            entities.append({"type": etype, "start": s, "end": e, "text": text[s:e]})

    if bool(resp.get("complete")) and not poisoned and not _stopped(deadline):
        _cache_put(_fp, entities, text_len)
    return entities


def _extract_uncached(text: str, backend: str, _fp: str) -> List[Dict]:
    """前台推理入口：包一层「前台在跑」标记，让后台补全在窗口边界让路。

    `_BG_PREEMPT` 必须覆盖**整次**前台调用（含桶等待与槽位等待）：后台只看这一个
    信号就知道现在轮到谁。后台线程自己走 `_extract_uncached_inner`（见
    `_run_backfill_item`），不会给自己置位。
    """
    if getattr(_local, "is_bg", False):
        return _extract_uncached_inner(text, backend, _fp)
    _BG_PREEMPT.set()
    try:
        return _extract_uncached_inner(text, backend, _fp)
    finally:
        _BG_PREEMPT.clear()


def _extract_uncached_inner(text: str, backend: str, _fp: str) -> List[Dict]:
    deadline = _current_deadline()
    if _stopped(deadline, "budget_exhausted"):
        # 请求级预算已经用完（长会话的常态）：这段文本本轮一定不会被识别，
        # 而下一轮还会原样重发 —— 交给后台在空闲时补算并写缓存。
        _enqueue_backfill(text, _fp)
        return []

    t_init = time.monotonic()
    try:
        initialized = _init_ner()
    finally:
        _metric_add("init_ms", max(0.0, time.monotonic() - t_init) * 1000)
    if _stopped(deadline):
        return []
    if not initialized:
        _note_skip("model_unavailable")
        return []

    # 单次调用超时（`deadline` 键）与推理异常（`infer_failed` 键）由 `_decode_chunks`
    # 在发生处自己记账，这里**不要**再补一个笼统的键：同一个现象挂两个名字会让
    # 设置页与弹窗各显示一半，且会把异常误报成超时。
    # B-2：先拿"速率额度"，再拿"并发槽位"，最后才推理。
    # 顺序不能反：先占槽位再发现没额度，会把槽位白占一会儿，放大排队。
    # ⚠️ 估价必须**夹到桶容量**（0.6.0 修）：桶的容量是"每秒额度"
    # （`_NER_BUDGET_MS_PER_S` = 并发 × ONNX 线程数 × 750 CPU 毫秒），而单条长文本的
    # 线性估价可以远大于它（4000 字 ≈ 2400 CPU-ms，远超 2 核机器的 1500）。不夹的话
    # `_bucket_take` 永远失败 —— 于是超过容量的文本**永久**进不了语义识别，
    # 而且是"确定性漏码"而不是"负载降级"：用户只看到 global_throttled 计数上涨。
    # 桶的职责是限**速率**，不是限**单条大小**（单条大小由 CALL_BUDGET_S 与
    # 分段长度上限兜住）。
    # ⚠️ 批次 8：估价与结算都改成 **CPU 毫秒**（墙钟 × 线程数）—— 旧口径按墙钟计费，
    # 等于把「两个核全占满」记成「占了大半个核」，预算从不是真正的 CPU 上限。
    patient = bool(getattr(_local, "patient", False))
    threads = _cpu_threads()
    est_ms = max(1.0, len(text) * _est_cpu_ms_per_char(backend))
    est_ms = min(est_ms, float(_NER_BUCKET_CAP_MS))
    if not _bucket_take(est_ms):
        # 代理链路只在短窗口内等（避免队头阻塞）；文件工作台启用 patient=True 时可在总预算内耐心等完。
        if patient:
            budget_wait_s = max(0.0, deadline - time.monotonic())
        else:
            budget_wait_s = min(_NER_BUDGET_WAIT_MS / 1000.0,
                                max(0.0, deadline - time.monotonic() - _SEM_WAIT_MAX_S))
        t_budget = time.monotonic()
        try:
            got_tokens = budget_wait_s > 0 and _bucket_wait(est_ms, budget_wait_s)
        finally:
            budget_wait_ms = max(0.0, time.monotonic() - t_budget) * 1000
            _metric_add("budget_wait_ms", budget_wait_ms)
        if _stopped(deadline):
            if got_tokens:
                _bucket_refund(est_ms)
            return []
        if got_tokens:
            _metric_add("budget_waited", 1)
            with _SKIP_LOCK:
                _BUDGET_WAITED["n"] += 1
        else:
            _metric_add("global_throttled", 1)
            _note_skip("global_throttled",
                       f"语义识别的全局 CPU 预算已用尽（{_NER_BUDGET_MS_PER_S} CPU 毫秒/秒，"
                       f"已等 {budget_wait_ms / 1000:.1f}s），本条未做实体识别")
            _enqueue_backfill(text, _fp)
            return []
    if _stopped(deadline):
        _bucket_refund(est_ms)
        return []
    remaining = max(0.0, deadline - time.monotonic()) if patient else min(_SEM_WAIT_MAX_S, deadline - time.monotonic())
    t_wait0 = time.monotonic()
    got_slot = _acquire_until(_SEM, min(deadline, t_wait0 + remaining))
    wait_ms = max(0.0, time.monotonic() - t_wait0) * 1000
    _metric_add("sem_wait_ms", wait_ms)
    if _stopped(deadline):
        if got_slot:
            _SEM.release()
        _bucket_refund(est_ms)
        return []
    if not got_slot:
        # 槽位等不到 = 已经有人在推理且迟迟不放手：跳过而不是无限排队。
        _bucket_refund(est_ms)
        with _SEM_STATS_LOCK:
            _SEM_STATS["timeouts"] += 1
        _metric_add("sem_timeout", 1)
        _note_skip("sem_timeout",
                   f"语义识别并发槽位等待超过 {remaining:.1f}s，本条未做实体识别")
        _enqueue_backfill(text, _fp)
        return []
    with _SEM_STATS_LOCK:
        _SEM_STATS["waits"] += 1
        _SEM_STATS["wait_ms_total"] += wait_ms
        _SEM_STATS["wait_ms_max"] = max(_SEM_STATS["wait_ms_max"], wait_ms)
    t_infer0 = time.monotonic()
    with _SEM_STATS_LOCK:
        _SEM_STATS["inflight"] += 1
    with _SEM_STATS_LOCK:
        if _SEM_STATS["inflight"] > _SEM_STATS["peak_inflight"]:
            _SEM_STATS["peak_inflight"] = _SEM_STATS["inflight"]
    try:
        raw_entities, complete = _decode_chunks(text, deadline)
    finally:
        with _SEM_STATS_LOCK:
            _SEM_STATS["inflight"] -= 1
        _SEM.release()
        actual_ms = max(0.0, time.monotonic() - t_infer0) * 1000
        _metric_add("infer_ms", actual_ms)
        _metric_add("calls", 1)
        # 按**实际 CPU 开销**结算（墙钟 × 线程数）：估高了退还，估低了追缴
        # （允许余额为负）。旧实现只退不追，超支永远不记账，预算形同虚设。
        _bucket_settle(est_ms, actual_ms * threads)
    # Even the last ONNX window can outlive cancellation/deadline. Never publish
    # that attempt as a complete cache entry; running calls release their own slot.
    if complete and _stopped(deadline):
        complete = False
    if not complete:
        # 残缺结果**不入缓存**（审计 M6），但这不代表这段文本从此消失：客户端每轮
        # 都会把整段历史逐字节重发，同一个叶子会被反复截断。交给后台空闲补算，
        # 下一轮到达时缓存里已有完整结果，预算就能继续往后推。
        _enqueue_backfill(text, _fp)
    if not raw_entities:
        # 负缓存（审计 M6 同源问题）：无实体的长文本此前**每次请求都重跑推理**
        # （≤2000 字约 500ms/次，实测成本模型 0.25ms/字）。
        # ⚠️ 只在 `complete` 时才写：预算超时 / 推理异常返回的空结果是「没跑完」，
        # 缓存下来会让这段文本在此后永久不再被识别（该打码的不打）。
        #
        # 但「模型什么都没给」不等于「这段没有敏感信息」：长上下文里模型整段放弃
        # 是常态（实测 1200 字重复文本全 O）。规则层的机构名兜底必须照跑，
        # 并与主路径同口径做相邻缝合（否则相邻机构+分支会被拆成两条 ORG 占位符）。
        fallback = _stitch_adjacent(_merge_structural_orgs([], text), text)
        if complete and not _stopped(deadline):
            _cache_put(_fp, fallback, len(text))
        return [dict(e) for e in fallback]

    # 去重与区间排序。重叠时**裁剪**而不是整条丢弃（审计 L2）：
    # 旧写法 `if ent["start"] < last_end: continue` 会把「起点落在前一个实体内、
    # 但终点更远」的那条整个丢掉，于是 [last_end, ent_end) 这段既不属于任何实体、
    # 也不被打码 —— 注释里「不会漏明文」的断言并不严格成立。
    raw_entities.sort(key=lambda x: (x["start"], -x["end"]))
    deduped = []
    last_end = -1
    for ent in raw_entities:
        if ent["start"] < last_end:
            if ent["end"] <= last_end:
                continue                      # 完全被前一个覆盖：真丢
            ent = dict(ent, start=last_end, text=text[last_end:ent["end"]])
        deduped.append(ent)
        last_end = ent["end"]

    # 实体精炼与边界平滑
    refined = []
    for ent in deduped:
        etype = ent["type"]
        start, end = ent["start"], ent["end"]

        # 后缀贪婪扩充
        if etype == "ORG":
            tail = text[end:end + 12]
            for sfx in ORG_SUFFIXES:
                if tail.startswith(sfx):
                    end += len(sfx)
                    break
        elif etype == "ADDR":
            tail = text[end:end + 20]
            # 门牌与楼栋吸附。注意：字符类里的连续数字串靠「结构化规则先跑」才安全
            # （卡号那时已变成 {{...}}，`{` 不在字符类里），改执行顺序要重新评估。
            m = re.match(r"^([0-9A-Za-z一二三四五六七八九十\-号栋幢层楼室单元座段]+)", tail)
            if m:
                end += len(m.group(1))

        ent_text = text[start:end]
        # 过滤极短或无意义实体（人名需至少 2 字；机构和地址需至少 2 字）
        if len(ent_text) <= 1:
            continue
        if any(c in ent_text for c in ("\n", "\r", "\t")):
            continue
        # 纯行政区名不当地址（审计 L3）：GPE 会把「北京」「中国」这类高熵为零的
        # 地名标出来，脱敏它们只是把高频词换成占位符、把词榜灌满噪声，保护不了
        # 任何东西。判据要求**整段**都是行政区名（无门牌/街道/楼栋细节）——
        # 「北京市朝阳区建国路88号」有数字和街道后缀，照常打码。
        if etype == "ADDR" and _is_bare_region(ent_text):
            continue

        refined.append({
            "type": etype,
            "start": start,
            "end": end,
            "text": ent_text,
        })

    # 后缀扩充发生在去重**之后**，可能越过下一个实体的起点（前一个把后一个吞掉）。
    # 这里按起点重排并裁剪与前一个已接受实体重叠的项（审计 L2）：
    # 旧写法整条 `continue`，注释断言「被吞掉的文本仍在前一个实体区间内」——
    # 这只在被吞的那条**完全落在**前一个区间内时成立。若它的终点更远
    # （前一个 end 被后缀扩充推过了它的 start），[前一个 end, 它的 end) 这段
    # 就既不属于任何实体、也不被打码，是实打实的漏明文。改成保留尾部区间。
    refined.sort(key=lambda x: (x["start"], -x["end"]))
    trimmed = []
    for ent in refined:
        if trimmed and ent["start"] < trimmed[-1]["end"]:
            if ent["end"] <= trimmed[-1]["end"]:
                continue                      # 完全被覆盖：丢弃
            ent = dict(ent, start=trimmed[-1]["end"],
                       text=text[trimmed[-1]["end"]:ent["end"]])
        trimmed.append(ent)

    # 相邻同类型实体缝合（被切碎的地址块 / 被模型切开的长机构名）。
    # 2026-12-14：旧实现只缝 ADDR，ORG 被切成两段时留两个占位符；更糟的是两段之间
    # 若夹着 1 个汉字（模型把「重庆」切成「重」+「庆分行」），那个字既不属于任何
    # 实体也不打码 —— 单字明文出网。判据见 `_stitch_gap_ok`。
    final_merged = _stitch_adjacent(trimmed, text)
    # 结构性机构名兜底（见 `_structural_org_spans` 的注释）。放在缝合之后：
    # 缝合只处理相邻同类型，规则召回要看到「最终覆盖了哪些区间」才知道补哪。
    # 补完再缝一次：规则补出来的「重庆渝北支行」常与模型给的「中国工商银行」紧邻，
    # 不缝就是同一家银行两个占位符（模型侧看到的是两段，语义被切碎）。
    final_merged = _stitch_adjacent(_merge_structural_orgs(final_merged, text), text)

    # 只有**完整**跑完的结果才入缓存（审计 M6）：预算超时（`deadline` 分支）与
    # 单块推理异常都会带着残缺实体列表走到这里，缓存下来等于让该文本此后每次
    # 命中缓存都返回同一份残缺结果——即使系统空闲也不再补全，持续欠脱敏。
    if complete and not _stopped(deadline):
        _cache_put(_fp, final_merged, len(text))
    return [dict(e) for e in final_merged]


def _long_seg_cuts(text: str) -> List[int]:
    """长文本切点列表（升序，不含 0 与 len(text)）。纯函数，不抛异常。

    切点只由**前缀**决定（网格锚在绝对偏移上、吸附只看切点附近的字符），
    所以「尾部追加新内容」不会移动已有切点 —— 客户端每轮重发整段历史时，
    前面各段的内容逐字节不变，段级缓存照常命中。

    代价：`re.search` 扫的是吸附窗口（最多 64 字）而不是全篇（C 层），
    比逐字符滚动哈希便宜得多（后者 1MB 要 ~100ms 的 Python 循环，
    而这一段跑在脱敏 worker 的热路径上）。
    """
    cuts: List[int] = []
    total = len(text)
    if total <= MAX_TEXT_CHARS:
        return cuts
    pos = _SEG_GRID
    while pos < total:
        m = _SEG_BOUNDARY_RX.search(text, pos, min(total, pos + _SEG_SNAP))
        cut = m.end() if m is not None else pos
        if cut >= total:
            break
        cuts.append(cut)
        pos = cut + _SEG_GRID
    return cuts


def _extract_long(text: str) -> List[Dict]:
    """超长文本的分段识别：按 `MAX_TEXT_CHARS` 切窗口后逐段走正常路径，再平移偏移。

    存在的理由（P1，2026-09-28）：真实长会话里单条 6208~几万字的正文很常见
    （tool 输出、贴进 prompt 的日志/源码），而旧行为是**整条不做 NER**（too_long）——
    那一段里的中文人名/机构/地址全部明文上行。分段后要么全识别，要么受预算约束
    只识别前若干段（并记 `budget_exhausted`），不再有「静默的整条跳过」。

    为什么不是简单放大 MAX_TEXT_CHARS：单次成本线性（0.28ms/字），5 万字单次要 14s，
    会长期占着推理槽位并撞 `CALL_BUDGET_S`；分段后每段 ≤MAX_TEXT_CHARS（≈0.5~1.1s），
    且每段单独进缓存 —— 长会话反复重发同一段时第二轮接近零成本。

    重叠窗口（`_LONG_SEG_OVERLAP`）保证落在切点上的实体能在相邻段里被完整看到；
    重叠区产生的重要实体由 `_merge_overlaps` 去重裁剪。
    """
    out: List[Dict] = []
    # 重叠量不能超过窗口的一半：否则回看起点会跨过前一段，段长失控。
    overlap = min(_LONG_SEG_OVERLAP, max(0, MAX_TEXT_CHARS // 2))
    total = len(text)
    segs = 0
    prev = 0
    for cut in _long_seg_cuts(text) + [total]:
        if cut <= prev:
            continue
        # 起点回看 overlap 字：切点上的实体能在**前一段**里被完整看到（切点已吸附到
        # 换行/句末，回看只是第二道保险）。段长上界仍是 MAX_TEXT_CHARS：
        # `_SEG_GRID + _SEG_SNAP` 已经把 overlap 的量预留出来了。
        start = 0 if prev == 0 else max(0, prev - overlap)
        seg = text[start:cut]
        segs += 1
        assert len(seg) <= MAX_TEXT_CHARS, len(seg)
        ents = _extract_entities_raw(seg)
        for e in ents:
            # 平移回整条文本的坐标系；`text` 字段与段内一致，无需重取。
            out.append({
                "type": e["type"],
                "start": e["start"] + start,
                "end": e["end"] + start,
                "text": e["text"],
            })
        prev = cut
        # Continue cheap cache lookups after inference budget expiry; a miss will
        # not start inference. A cancelled whole request must stop immediately.
        if _cancelled():
            break
    if segs > 1:
        with _CACHE_LOCK:
            _LONG_SPLIT["n"] = int(_LONG_SPLIT.get("n", 0)) + 1
            _LONG_SPLIT["chars"] = int(_LONG_SPLIT.get("chars", 0)) + total
    return _merge_overlaps(out, text)


def _merge_overlaps(ents: List[Dict], text: str) -> List[Dict]:
    """分段结果的去重与重叠裁剪（口径与 `extract_entities` 内的一致）。

    重叠窗口让同一个实体可能在相邻两段各被识别一次（起终点一致或小幅漂移）；
    跨切点的实体会以两段各一半的形态出现 —— 保留更靠前、更长的那条，
    后面的重叠部分裁剪而不是整条丢弃（丢弃会漏掉尾部那一段）。
    """
    if not ents:
        return []
    ents.sort(key=lambda x: (x["start"], -x["end"]))
    out: List[Dict] = []
    for ent in ents:
        if out and ent["start"] < out[-1]["end"]:
            if ent["end"] <= out[-1]["end"]:
                continue
            ent = dict(ent, start=out[-1]["end"], text=text[out[-1]["end"]:ent["end"]])
        out.append(ent)
    return out

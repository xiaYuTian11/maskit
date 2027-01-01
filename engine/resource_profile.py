"""低配机与容器资源画像（cgroup v1/v2 CPU 与内存限额识别）。

为什么单独成模块：
- Docker 里 `--cpus=1 --memory=1g` 时，`os.cpu_count()` 与物理内存读到的是宿主机的值，
  直接按宿主机核数开缓存/线程会在 1G 容器里把内存顶穿、触发 OOMKilled；
- 纯 stdlib 实现、零第三方依赖、**任何函数都不抛异常**（异常一律回落保守值）；
- 只调整**缓存容量与临时缓冲保留上限**，绝不调整规则扫描范围，绝不截断扫描字节。
"""
from __future__ import annotations

import math
import os
import sys

# cgroup v1 常见「不限内存」哨兵（接近 2^63 或页对齐后的最大值）
_UNLIMITED_MEM_THRESHOLD = 1 << 60
_MAX_SANE_MEM = 1 << 50  # 1 PiB 以上视为异常值忽略


def _read_small_text(path):
    try:
        with open(path, "r", encoding="ascii", errors="ignore") as f:
            return f.read(4096).strip()
    except Exception:
        return ""


def _safe_cgroup_dir(root, rel):
    try:
        candidate = os.path.normpath(os.path.join(root, rel.lstrip("/")))
        root_norm = os.path.normpath(root)
        if candidate == root_norm or candidate.startswith(root_norm + os.sep):
            return candidate
    except Exception:
        pass
    return root


def _cgroup_rel_paths():
    """解析 /proc/self/cgroup，返回 (v2_rel, v1_mem_rel, v1_cpu_rel)。"""
    v2_rel = None
    v1_mem = None
    v1_cpu = None
    raw = _read_small_text("/proc/self/cgroup")
    for line in raw.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        controllers, rel = parts[1], parts[2]
        if controllers == "":
            v2_rel = rel
        else:
            ctrls = controllers.split(",")
            if "memory" in ctrls and v1_mem is None:
                v1_mem = rel
            if "cpu" in ctrls and v1_cpu is None:
                v1_cpu = rel
    return v2_rel, v1_mem, v1_cpu


def _walk_cgroup_dirs(root, rel):
    """从进程所在 cgroup 目录逐级向上到挂载根（叶子限制与父级限制都要看，取最紧）。"""
    start = _safe_cgroup_dir(root, rel or "")
    dirs = []
    cur = start
    root_norm = os.path.normpath(root)
    while True:
        dirs.append(cur)
        if cur == root_norm or not cur.startswith(root_norm + os.sep):
            break
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return dirs


def _min_finite_cgroup_values(filename, parse_fn, root, rel):
    best = None
    try:
        for d in _walk_cgroup_dirs(root, rel):
            txt = _read_small_text(os.path.join(d, filename))
            if not txt:
                continue
            val = parse_fn(txt)
            if val is None or val <= 0 or val >= _UNLIMITED_MEM_THRESHOLD:
                continue
            if best is None or val < best:
                best = val
    except Exception:
        pass
    return best


def cgroup_memory_limit_bytes():
    """当前进程受 cgroup 限制的内存字节数；无限制或未在 Linux 返回 None。"""
    if not sys.platform.startswith("linux"):
        return None
    try:
        v2_rel, v1_mem, _ = _cgroup_rel_paths()

        def _parse_mem(txt):
            if txt == "max":
                return None
            return int(txt.split()[0])

        best = _min_finite_cgroup_values(
            "memory.max", _parse_mem, "/sys/fs/cgroup", v2_rel)
        if best is None and v2_rel is None:
            # 非 cgroup 命名空间路径异常时兜底根目录
            best = _min_finite_cgroup_values(
                "memory.max", _parse_mem, "/sys/fs/cgroup", "")
        v1_best = _min_finite_cgroup_values(
            "memory.limit_in_bytes", _parse_mem, "/sys/fs/cgroup/memory", v1_mem)
        if v1_best is None and v1_mem is None:
            v1_best = _min_finite_cgroup_values(
                "memory.limit_in_bytes", _parse_mem, "/sys/fs/cgroup/memory", "")
        vals = [v for v in (best, v1_best) if v is not None and 0 < v < _MAX_SANE_MEM]
        return min(vals) if vals else None
    except Exception:
        return None


def system_total_memory_bytes():
    """宿主机/物理内存总量（Windows 走 GlobalMemoryStatusEx，POSIX 走 sysconf）。"""
    try:
        if os.name == "nt":
            import ctypes

            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            st = _MEMORYSTATUSEX()
            st.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st)):
                v = int(st.ullTotalPhys)
                return v if v > 0 else None
            return None
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
        if isinstance(pages, int) and isinstance(page_size, int) and pages > 0 and page_size > 0:
            v = pages * page_size
            return v if v < _MAX_SANE_MEM else None
    except Exception:
        pass
    return None


def effective_memory_limit_bytes():
    """进程实际可支配的内存上界：min(cgroup 限额, 系统物理内存)，取不到返回 None。"""
    vals = [v for v in (cgroup_memory_limit_bytes(), system_total_memory_bytes())
            if v is not None and v > 0]
    return min(vals) if vals else None


def cgroup_cpu_quota():
    """cgroup CPU 配额（核数，浮点）；未设置返回 None。"""
    if not sys.platform.startswith("linux"):
        return None
    try:
        v2_rel, _, v1_cpu = _cgroup_rel_paths()

        def _parse_v2(txt):
            parts = txt.split()
            if not parts or parts[0] == "max" or len(parts) < 2:
                return None
            q, p = float(parts[0]), float(parts[1])
            return q / p if q > 0 and p > 0 else None

        best = None
        try:
            for d in _walk_cgroup_dirs("/sys/fs/cgroup", v2_rel):
                txt = _read_small_text(os.path.join(d, "cpu.max"))
                if txt:
                    val = _parse_v2(txt)
                    if val and val > 0 and (best is None or val < best):
                        best = val
        except Exception:
            pass

        def _parse_v1_quota(txt):
            try:
                v = float(txt)
                return v if v > 0 else None
            except Exception:
                return None

        for d in _walk_cgroup_dirs("/sys/fs/cgroup/cpu", v1_cpu):
            q = _parse_v1_quota(_read_small_text(os.path.join(d, "cpu.cfs_quota_us")))
            p = _parse_v1_quota(_read_small_text(os.path.join(d, "cpu.cfs_period_us")))
            if q and p:
                val = q / p
                if best is None or val < best:
                    best = val
        return best if best and best > 0 else None
    except Exception:
        return None


def effective_cpu_count():
    """实际可用 CPU 核数：进程亲和性掩码与 cgroup 配额取小，至少 1。"""
    try:
        getter = getattr(os, "process_cpu_count", None) or os.cpu_count
        cores = getter() or os.cpu_count() or 1
        try:
            if hasattr(os, "sched_getaffinity"):
                aff = len(os.sched_getaffinity(0))
                if aff > 0:
                    cores = min(cores, aff)
        except Exception:
            pass
        quota = cgroup_cpu_quota()
        if quota:
            cores = min(cores, max(1, math.ceil(quota)))
        return max(1, int(cores))
    except Exception:
        return 1


def suggest_cache_limits(mem_limit_bytes=None):
    """按可支配内存给出保守缓存建议（只缩缓存，不改扫描正确性）。

    返回值字段为 None 表示「沿用引擎默认」，调用方取 min(默认值, 建议上限)。
      - 1G 容器（≤1152 MiB）：叶子字符预算压到 100 万字、叶子 1024 条、sent 1024 条、
        复用表（原文↔占位符）1024 条以内，原生临时缓冲最多保留 256 KiB、预筛线程备忘
        只在 ≤32K 字符叶子上启用；
      - 2G 容器（≤2304 MiB）：叶子字符 200 万字、叶子/sent 2048 条、复用表 16384 条，
        原生临时缓冲保留 1 MiB；
      - 更大内存：默认上限不变，但原生临时缓冲保留上限仍设 2 MiB（防止偶发扫一次 32 MiB
        后在线程局部槽里永久钉住 32 MiB 缓冲）。

    `recent_max_cap` 是唯一会改到「复用命中率」的一条：复用表存原文，1G 档默认的 32768 条
    实测峰值约 25~32MB，在 1G 容器里属于纯粹的浪费预算 —— 容器里长会话本来就少见，
    缩表只是让更早的映射被淘汰（表现为重签新占位符），不影响脱敏与还原正确性。

    `ner_cache_entries_cap` / `ner_cache_chars_cap`（2027-01-01）：语义识别结果缓存。
    它只存 `(start, end, type)` 三元组、不存原文，但**条数**才是内存的真正驱动 ——
    一条 300 消息的长会话在满缓存下是几万条三元组（Python 对象开销约 30~60B/条 +
    每个 int 对象），1G 档不设上限等于把 LRU 容量当成了「必须用完」的预算。
    缩它只影响「哪一轮需要重算」，不影响任何一次判定的正确性。
    """
    if mem_limit_bytes is None:
        mem_limit_bytes = effective_memory_limit_bytes()
    out = {
        "mem_limit_bytes": mem_limit_bytes,
        "cpu_count": effective_cpu_count(),
        "leaf_max_cap": None,
        "leaf_chars_cap": None,
        "sent_max_cap": None,
        "native_scratch_keep_bytes": 2 * 1024 * 1024,
        "native_memo_max_chars": 1 << 20,
        "recheck_pos_budget": None,
        "recent_max_cap": None,
        "ner_cache_entries_cap": None,
        "ner_cache_chars_cap": None,
        "low_memory": False,
    }
    if mem_limit_bytes is not None and 0 < mem_limit_bytes <= (1152 * 1024 * 1024):
        out.update({
            "leaf_max_cap": 1024,
            "leaf_chars_cap": 1_000_000,
            "sent_max_cap": 1024,
            "native_scratch_keep_bytes": 256 * 1024,
            "native_memo_max_chars": 32 * 1024,
            "recheck_pos_budget": 4096,
            "recent_max_cap": 1024,
            "ner_cache_entries_cap": 4096,
            "ner_cache_chars_cap": 2_000_000,
            "low_memory": True,
        })
    elif mem_limit_bytes is not None and 0 < mem_limit_bytes <= (2304 * 1024 * 1024):
        out.update({
            "leaf_max_cap": 2048,
            "leaf_chars_cap": 2_000_000,
            "sent_max_cap": 2048,
            "native_scratch_keep_bytes": 1024 * 1024,
            "native_memo_max_chars": 128 * 1024,
            "recent_max_cap": 16384,
            "ner_cache_entries_cap": 8192,
            "ner_cache_chars_cap": 4_000_000,
            "low_memory": True,
        })
    return out


# 低内存档的「模型空闲释放」上限（秒）。默认 300/600s 的驻留窗口在低频使用下几乎
# 永远走不到释放，而 1G 容器里 NER(≈200MB) + OCR(≈200MB) 同时常驻就逼近 OOMKilled。
# 只收紧「空闲多久卸载」，不改任何计算结果：释放后下一次请求自动重载（实测 NER 重载
# + 推理约 0.2s，在后台脱敏线程池执行，不卡 UI）。
_IDLE_TTL_CAP_LOW = 120
_IDLE_TTL_CAP_MID = 240


def idle_release_ttl_cap_s(mem_limit_bytes=None):
    """空闲卸载阈值上限（秒）；不限制时返回 None。

    调用方只在「配置值 > 上限」时收紧，且**必须放行 0**（0 = 用户显式要求常驻不释放，
    属显式选择，不在这里被静默改写）。
    """
    if mem_limit_bytes is None:
        mem_limit_bytes = effective_memory_limit_bytes()
    if mem_limit_bytes is None or mem_limit_bytes <= 0:
        return None
    if mem_limit_bytes <= (1152 * 1024 * 1024):
        return _IDLE_TTL_CAP_LOW
    if mem_limit_bytes <= (2304 * 1024 * 1024):
        return _IDLE_TTL_CAP_MID
    return None

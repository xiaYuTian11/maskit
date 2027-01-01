"""Maskit 原生热路径内核加载器（ctypes C ABI 封装，纯 Python 兜底优先保证）。

设计原则：
1. **可选增强，永不成为单点故障**：任何平台/架构找不到动态库、ABI 版本不符、
   文件损坏、lone surrogate 编码失败、FFI 返回负状态码或内部异常，一律返回 None /
   让调用方回退原纯 Python 实现。结果字节序列与纯 Python 100% 等价。
2. **零后台线程、零子进程、零异步运行时**：ctypes 调用 CDLL 函数期间 CPython
   自动释放 GIL，多核机器由现有 `_MASK_POOL` 线程池自然并行，1 核 1G Docker
   容器不会多占一个核或一个进程。
3. **跨堆内存安全**：Rust 返回的 `MkBuf` 先 `string_at` 复制成 Python bytes，
   再在 `finally` 里把原始 `(ptr, len, cap)` 原样交还 `mk_free_buffer` 由 Rust 释放。
4. **低配内存自适应**：按 cgroup v1/v2 / 物理内存画像设置 Rust thread-local scratch
   的保留字节上限（1G 档 256 KiB，2G 档 1 MiB，普通机器 2 MiB），超出即收缩释放。
5. **急停开关**：环境变量 `MASKIT_NATIVE_CORE=0` 立即整体禁用原生路径（下次调用生效），
   `MASKIT_NATIVE_CORE_PATH` 可显式指定动态库绝对路径（排查与测试用）。
"""

from __future__ import annotations

import array
import ctypes
import json
import os
import struct
import sys
import threading

MK_ABI_VERSION = 1
_MAX_TEXT_BYTES = 64 * 1024 * 1024
_U32_MAX = 0xFFFFFFFF

_FALSE_ENV = ("0", "false", "off", "no")


class NativeCallError(RuntimeError):
    pass


class _MkBuf(ctypes.Structure):
    _fields_ = [("ptr", ctypes.c_void_p), ("len", ctypes.c_size_t), ("cap", ctypes.c_size_t)]


class _MkPrefilterOut(ctypes.Structure):
    _fields_ = [("mask", ctypes.c_uint64), ("ci_nonascii_mask", ctypes.c_uint64)]


def _lib_filename():
    if sys.platform == "win32":
        return "maskit_core.dll"
    if sys.platform == "darwin":
        return "libmaskit_core.dylib"
    return "libmaskit_core.so"


def _candidate_paths():
    """候选动态库路径（去重、全部绝对路径，不依赖 cwd）。"""
    out = []
    explicit = (os.environ.get("MASKIT_NATIVE_CORE_PATH") or "").strip()
    if explicit:
        return [os.path.abspath(explicit)]

    name = _lib_filename()
    raw_dirs = []

    def _add_dir(d):
        if not d:
            return
        try:
            if not os.path.isabs(d):
                return
        except Exception:
            return
        for sub in (d, os.path.join(d, "native"), os.path.join(d, "_internal"),
                    os.path.join(d, "_internal", "native")):
            raw_dirs.append(sub)

    # PyInstaller onedir/onefile
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass and os.path.isabs(str(meipass)):
        _add_dir(str(meipass))
    exe_dir = os.path.dirname(os.path.abspath(sys.executable)) if sys.executable else None
    if exe_dir and not os.path.basename(exe_dir).lower().startswith("python"):
        _add_dir(exe_dir)
        # macOS .app/Contents/MacOS/<exe> -> Contents/Frameworks
        parent = os.path.dirname(exe_dir)
        if os.path.basename(exe_dir) == "MacOS":
            raw_dirs.append(os.path.join(parent, "Frameworks"))

    # 源码态：engine/native_core.py 所在 engine/ 目录及 repo 根下 crates target
    try:
        engine_dir = os.path.dirname(os.path.abspath(__file__))
    except Exception:
        engine_dir = None
    if engine_dir:
        raw_dirs.append(engine_dir)
        raw_dirs.append(os.path.join(engine_dir, "native"))
        repo_root = os.path.dirname(engine_dir)
        crate_target = os.path.join(repo_root, "crates", "maskit-core", "target")
        for profile in ("release", "debug"):
            raw_dirs.append(os.path.join(crate_target, profile))
            # 交叉编译/显式 target 目录
            for triple in (
                "x86_64-pc-windows-msvc",
                "aarch64-pc-windows-msvc",
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-musl",
                "aarch64-unknown-linux-gnu",
                "aarch64-apple-darwin",
                "x86_64-apple-darwin",
            ):
                raw_dirs.append(os.path.join(crate_target, triple, profile))

    for d in raw_dirs:
        p = os.path.join(d, name)
        if p not in out:
            out.append(p)
    return out


def _scratch_keep_bytes():
    # 与 resource_profile.suggest_cache_limits() 单一事实源保持一致，不另写阈值。
    try:
        import resource_profile
        return int(resource_profile.suggest_cache_limits().get("native_scratch_keep_bytes"))
    except Exception:
        return 256 * 1024


class _Core:
    def __init__(self, lib, path):
        self.lib = lib
        self.path = path
        c_u8p = ctypes.POINTER(ctypes.c_uint8)
        c_voidp = ctypes.c_void_p
        c_size = ctypes.c_size_t
        c_i32 = ctypes.c_int32
        c_u64 = ctypes.c_uint64

        lib.mk_abi_version.argtypes = []
        lib.mk_abi_version.restype = ctypes.c_uint32
        lib.mk_set_scratch_keep_bytes.argtypes = [c_u64]
        lib.mk_set_scratch_keep_bytes.restype = c_i32
        lib.mk_free_buffer.argtypes = [c_voidp, c_size, c_size]
        lib.mk_free_buffer.restype = None

        lib.mk_prefilter_new.argtypes = [c_u8p, c_size, ctypes.POINTER(c_i32)]
        lib.mk_prefilter_new.restype = c_voidp
        lib.mk_prefilter_free.argtypes = [c_voidp]
        lib.mk_prefilter_free.restype = None
        lib.mk_prefilter_bits.argtypes = [c_voidp, ctypes.c_char_p, c_size, ctypes.POINTER(_MkPrefilterOut)]
        lib.mk_prefilter_bits.restype = c_i32

        lib.mk_known_new.argtypes = [c_u8p, c_size, ctypes.POINTER(c_i32)]
        lib.mk_known_new.restype = c_voidp
        lib.mk_known_free.argtypes = [c_voidp]
        lib.mk_known_free.restype = None
        lib.mk_known_scan.argtypes = [c_voidp, ctypes.c_char_p, c_size, ctypes.c_char_p, c_size, ctypes.POINTER(_MkBuf)]
        lib.mk_known_scan.restype = c_i32

        lib.mk_pending_new.argtypes = [c_u8p, c_size, ctypes.POINTER(c_i32)]
        lib.mk_pending_new.restype = c_voidp
        lib.mk_pending_free.argtypes = [c_voidp]
        lib.mk_pending_free.restype = None
        lib.mk_pending_has_uncovered.argtypes = [
            c_voidp, ctypes.c_char_p, c_size, c_u64,
            ctypes.POINTER(ctypes.c_uint32), c_size, ctypes.c_uint32, ctypes.POINTER(c_i32),
        ]
        lib.mk_pending_has_uncovered.restype = c_i32

        lib.mk_zh_names_new.argtypes = [c_u8p, c_size, ctypes.POINTER(c_i32)]
        lib.mk_zh_names_new.restype = c_voidp
        lib.mk_zh_names_free.argtypes = [c_voidp]
        lib.mk_zh_names_free.restype = None
        lib.mk_zh_find_names.argtypes = [c_voidp, ctypes.c_char_p, c_size, ctypes.POINTER(_MkBuf)]
        lib.mk_zh_find_names.restype = c_i32

        lib.mk_set_scratch_keep_bytes(_scratch_keep_bytes())

    def _new_handle(self, fn, cfg_bytes, free_fn):
        cfg = bytes(cfg_bytes)
        buf = (ctypes.c_uint8 * max(1, len(cfg)))()
        if cfg:
            ctypes.memmove(buf, cfg, len(cfg))
        st = ctypes.c_int32(0)
        ptr = fn(buf, len(cfg), ctypes.byref(st))
        if ptr and st.value == 0:
            return ptr
        if ptr:
            # ABI 允许「构造失败但已分配句柄」（返回值与状态码是两个通道），此时必须把
            # 句柄还回去：否则每次失败都漏一份 Rust 堆，而调用方只会看到「原生不可用、
            # 回退纯 Python」，漏内存这件事在功能上完全隐形。当前 Rust 实现在失败路径
            # 一律返回空指针，所以这是防御性归还（改 ABI 语义后才会真起作用）。
            try:
                free_fn(ptr)
            except Exception:
                pass
            return None
        raise NativeCallError("native constructor failed: %d" % st.value)

    def _copy_buf(self, buf):
        # 只负责复制字节；释放统一由调用方的外层 finally 执行一次
        if buf.len > 0 and buf.ptr:
            return ctypes.string_at(buf.ptr, buf.len)
        return b""



class _BaseHandle:
    _kind = ""

    def __init__(self, core, ptr):
        self._core = core
        self._ptr = ptr
        self._closed = False

    def close(self):
        if self._closed:
            return
        self._closed = True
        ptr = self._ptr
        self._ptr = None
        if ptr and self._core is not None:
            try:
                free_fn = {
                    "prefilter": self._core.lib.mk_prefilter_free,
                    "known": self._core.lib.mk_known_free,
                    "pending": self._core.lib.mk_pending_free,
                    "zh": self._core.lib.mk_zh_names_free,
                }[self._kind]
                free_fn(ptr)
            except Exception:
                pass

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass


class NativePrefilter(_BaseHandle):
    _kind = "prefilter"

    def bits(self, text):
        """text: str 或 bytes。返回 (mask, ci_nonascii_mask)。"""
        raw = _encode_text(text)
        if raw is None or self._closed or not self._ptr:
            raise NativeCallError("unencodable text or closed handle")
        out = _MkPrefilterOut()
        # ctypes.c_char_p 直传 bytes 内部只读缓冲（零额外分配/零拷贝），调用期间引用存活。
        rc = self._core.lib.mk_prefilter_bits(self._ptr, raw, len(raw), ctypes.byref(out))
        if rc != 0:
            raise NativeCallError("mk_prefilter_bits rc=%d" % rc)
        return int(out.mask), int(out.ci_nonascii_mask)


class NativeKnown(_BaseHandle):
    _kind = "known"

    def __init__(self, core, ptr, items):
        super().__init__(core, ptr)
        # items 与 Rust 内部 pattern id 严格同序：[(orig, token, label), ...]
        self.items = items

    def scan(self, text, disabled_labels):
        """返回 [(s_char, e_char, token, label), ...]，与 Python `_known_lookup_spans` 同构。"""
        raw = _encode_text(text)
        if raw is None or self._closed or not self._ptr:
            raise NativeCallError("unencodable text or closed handle")
        if disabled_labels:
            dis_bytes = json.dumps(sorted(disabled_labels), ensure_ascii=False).encode("utf-8")
        else:
            dis_bytes = b"[]"
        buf = _MkBuf()
        try:
            rc = self._core.lib.mk_known_scan(
                self._ptr, raw, len(raw), dis_bytes, len(dis_bytes), ctypes.byref(buf))
            if rc != 0:
                raise NativeCallError("mk_known_scan rc=%d" % rc)
            raw_out = self._core._copy_buf(buf)
        finally:
            if buf.ptr:
                self._core.lib.mk_free_buffer(buf.ptr, buf.len, buf.cap)
                buf.ptr = None
        if not raw_out:
            return []
        if sys.byteorder == "little":
            arr = array.array("I")
            if arr.itemsize != 4:
                vals = struct.unpack("<%dI" % (len(raw_out) // 4), raw_out)
            else:
                arr.frombytes(raw_out)
                vals = arr
        else:
            vals = struct.unpack("<%dI" % (len(raw_out) // 4), raw_out)
        items = self.items
        n_items = len(items)
        out = []
        for i in range(0, len(vals), 3):
            pid = vals[i + 2]
            if pid >= n_items:
                raise NativeCallError("known pid out of range")
            entry = items[pid]
            out.append((vals[i], vals[i + 1], entry[1], entry[2]))
        return out


class NativePending(_BaseHandle):
    _kind = "pending"

    def __init__(self, core, ptr, pending_key):
        super().__init__(core, ptr)
        self.pending_key = pending_key

    def has_uncovered(self, text, min_seq, cov_u32_array, budget):
        raw = _encode_text(text)
        if raw is None or self._closed or not self._ptr:
            raise NativeCallError("unencodable text or closed handle")
        if cov_u32_array.itemsize != 4:
            raise NativeCallError("array('I') itemsize != 4")
        n_cov = len(cov_u32_array)
        cov_ptr = (ctypes.c_uint32 * n_cov).from_buffer(cov_u32_array) if n_cov else None
        uncov = ctypes.c_int32(0)
        rc = self._core.lib.mk_pending_has_uncovered(
            self._ptr, raw, len(raw), int(min_seq) & 0xFFFFFFFFFFFFFFFF,
            cov_ptr, n_cov, max(0, int(budget)) & 0xFFFFFFFF, ctypes.byref(uncov))
        if rc != 0:
            raise NativeCallError("mk_pending_has_uncovered rc=%d" % rc)
        return bool(uncov.value)


class NativeZhNames(_BaseHandle):
    _kind = "zh"

    def find(self, text):
        raw = _encode_text(text)
        if raw is None or self._closed or not self._ptr:
            raise NativeCallError("unencodable text or closed handle")
        buf = _MkBuf()
        try:
            rc = self._core.lib.mk_zh_find_names(self._ptr, raw, len(raw), ctypes.byref(buf))
            if rc != 0:
                raise NativeCallError("mk_zh_find_names rc=%d" % rc)
            raw_out = self._core._copy_buf(buf)
        finally:
            if buf.ptr:
                self._core.lib.mk_free_buffer(buf.ptr, buf.len, buf.cap)
                buf.ptr = None
        if not raw_out:
            return []
        if sys.byteorder == "little":
            arr = array.array("I")
            if arr.itemsize != 4:
                vals = struct.unpack("<%dI" % (len(raw_out) // 4), raw_out)
            else:
                arr.frombytes(raw_out)
                vals = arr
        else:
            vals = struct.unpack("<%dI" % (len(raw_out) // 4), raw_out)
        return [(vals[i], vals[i + 1]) for i in range(0, len(vals), 2)]

    def find_named(self, text, label):
        """直接返回 [(s, e, label), ...]，不经过中间二元组列表（热路径省一次万级对象分配）。"""
        raw = text if isinstance(text, bytes) else _encode_text(text)
        if raw is None or len(raw) >= (1 << 31) or self._closed or not self._ptr:
            raise NativeCallError("unencodable or oversized text or closed handle")
        buf = _MkBuf()
        try:
            rc = self._core.lib.mk_zh_find_names(self._ptr, raw, len(raw), ctypes.byref(buf))
            if rc != 0:
                raise NativeCallError("mk_zh_find_names rc=%d" % rc)
            raw_out = self._core._copy_buf(buf)
        finally:
            if buf.ptr:
                self._core.lib.mk_free_buffer(buf.ptr, buf.len, buf.cap)
                buf.ptr = None
        if not raw_out:
            return []
        if sys.byteorder == "little" and array.array("I").itemsize == 4:
            vals = array.array("I")
            vals.frombytes(raw_out)
        else:
            vals = struct.unpack("<%dI" % (len(raw_out) // 4), raw_out)
        return [(vals[i], vals[i + 1], label) for i in range(0, len(vals), 2)]


def _encode_text(text):
    if isinstance(text, (bytes, bytearray, memoryview)):
        raw = bytes(text)
        if len(raw) > _MAX_TEXT_BYTES:
            return None
        return raw
    if not isinstance(text, str):
        return None
    try:
        raw = text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        # lone surrogate：原生精确路径回退，由纯 Python 处理 surrogatepass 文本
        return None
    if len(raw) > _MAX_TEXT_BYTES:
        return None
    return raw


_LOAD_LOCK = threading.Lock()
_CORE = None
_LOAD_TRIED = False
_LAST_ERROR = ""


def set_scratch_keep_bytes(n):
    """设置 Rust thread-local scratch 保留字节上限（测试与资源画像用），返回生效值。"""
    core = get_core()
    if core is None:
        return None
    try:
        core.lib.mk_set_scratch_keep_bytes(max(0, int(n)))
        return max(0, int(n))
    except Exception:
        return None


def get_core():
    """返回已加载的 `_Core` 实例；不可用时返回 None（进程内只尝试加载一次）。"""
    global _CORE, _LOAD_TRIED, _LAST_ERROR
    env = (os.environ.get("MASKIT_NATIVE_CORE") or "").strip().lower()
    if env in _FALSE_ENV:
        return None
    if _LOAD_TRIED:
        return _CORE
    with _LOAD_LOCK:
        if _LOAD_TRIED:
            return _CORE
        _LOAD_TRIED = True
        explicit = bool((os.environ.get("MASKIT_NATIVE_CORE_PATH") or "").strip())
        candidates = _candidate_paths()
        for p in candidates:
            try:
                if not os.path.isfile(p):
                    continue
                lib = ctypes.CDLL(p)
                core = _Core(lib, p)
                ver = int(lib.mk_abi_version())
                if ver != MK_ABI_VERSION:
                    _LAST_ERROR = "ABI mismatch %s != %s in %s" % (ver, MK_ABI_VERSION, p)
                    if explicit:
                        break
                    continue
                _CORE = core
                return _CORE
            except Exception as exc:
                _LAST_ERROR = "%s: %s" % (type(exc).__name__, exc)
                if explicit:
                    break
        return None


def reset_for_tests():
    """测试专用：重置加载缓存，让环境变量变化（如指定路径/禁用开关）重新生效。"""
    global _CORE, _LOAD_TRIED, _LAST_ERROR
    with _LOAD_LOCK:
        old = _CORE
        _CORE = None
        _LOAD_TRIED = False
        _LAST_ERROR = ""
    if old is not None:
        # 旧 _Core 对应的库保持已加载状态不 dlclose（ctypes CDLL 无安全 unload 语义），
        # 仅丢弃 Python 引用即可。
        pass


def last_error():
    return _LAST_ERROR


def _raw_env_value(name):
    """直接读 `os.environ` 底层 dict，跳、`_Environ` 的 encodekey/decodevalue 包装。

    ⚠ POSIX 下 `_data` 的**键是 fsencode 后的 bytes**（`posix._Environ.encodekey`），
    Windows 下才是 str。只查 str 键会让 `MASKIT_NATIVE_CORE=0` 在 Linux/macOS 上
    完全失效（CI 2027-01-01 实测：python 模式差分对拍红）—— 两种键都要查。
    仍然是每次实时读取底层 dict，测试里改 os.environ 或 mock.patch.dict 立即生效。
    """
    d = getattr(os.environ, "_data", None)
    if type(d) is dict:
        v = d.get(name)
        if v is None:
            v = d.get(name.encode("utf-8", "surrogateescape"))
        return v
    return os.environ.get(name)


def is_env_disabled():
    v = _raw_env_value("MASKIT_NATIVE_CORE")
    if v is None:
        return False
    if type(v) is bytes:
        v = v.decode("utf-8", "surrogateescape")
    if type(v) is str:
        if v in _FALSE_ENV:
            return True
        if not v:
            return False
        return v.strip().lower() in _FALSE_ENV
    return bool(v)


def prefilter_new(labels_cfg_bytes):
    core = get_core()
    if core is None or is_env_disabled():
        return None
    try:
        ptr = core._new_handle(core.lib.mk_prefilter_new, labels_cfg_bytes,
                               core.lib.mk_prefilter_free)
        return NativePrefilter(core, ptr)
    except Exception:
        return None


def known_new(origs, labels, items):
    core = get_core()
    if core is None or is_env_disabled():
        return None
    try:
        payload = json.dumps({"origs": list(origs), "labels": list(labels)},
                             ensure_ascii=False).encode("utf-8")
        ptr = core._new_handle(core.lib.mk_known_new, payload, core.lib.mk_known_free)
        return NativeKnown(core, ptr, list(items))
    except Exception:
        return None


def pending_new(pending_pairs):
    """pending_pairs: [(seq, orig), ...]（已排序、非空）。"""
    core = get_core()
    if core is None or is_env_disabled():
        return None
    try:
        seqs = [int(s) for s, _o in pending_pairs]
        origs = [str(o) for _s, o in pending_pairs]
        payload = json.dumps({"origs": origs, "seqs": seqs},
                             ensure_ascii=False).encode("utf-8")
        ptr = core._new_handle(core.lib.mk_pending_new, payload, core.lib.mk_pending_free)
        return NativePending(core, ptr, tuple(pending_pairs))
    except Exception:
        return None


def zh_names_new(labels_cfg_dict):
    core = get_core()
    if core is None or is_env_disabled():
        return None
    try:
        payload = json.dumps(labels_cfg_dict, ensure_ascii=False).encode("utf-8")
        ptr = core._new_handle(core.lib.mk_zh_names_new, payload, core.lib.mk_zh_names_free)
        return NativeZhNames(core, ptr)
    except Exception:
        return None

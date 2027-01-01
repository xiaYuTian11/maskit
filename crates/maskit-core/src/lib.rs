//! Maskit 原生热路径内核（纯同步 C ABI，**零后台线程、零异步运行时**）。
//!
//! 设计约束（多平台 + 低配机优先）：
//! - 不创建任何 worker 线程 / 线程池；调用方（Python `ctypes`）在 C 调用期间自动释放 GIL，
//!   多核由操作系统调度现有 Python 线程并行，1 核容器自然只占 1 核；
//! - 不引入任何 C 依赖 crate（只用纯 Rust 的 `aho-corasick` / `serde` / `std`），
//!   保证 Windows MSVC、macOS arm64、Linux glibc/musl（x86_64 与 aarch64）一致可编；
//! - 每个导出函数都经 `catch_unwind` 包裹，panic 绝不跨越 FFI 边界；
//! - 返回给 Python 的缓冲区由 Rust 自己的分配器分配、也由本库导出的 `mk_free_buffer`
//!   释放（避免 Windows CRT / macOS 跨堆释放问题）；
//! - 句柄（plan）一经构建即不可变（纯 `Sync` 只读数据），允许多个 Python 线程无锁并发读。

mod known;
mod prefilter;
mod zh_names;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const ABI_VERSION: u32 = 1;

pub const OK: i32 = 0;
pub const ERR_INVALID_ARG: i32 = -1;
pub const ERR_PANIC: i32 = -2;
pub const ERR_CONFIG: i32 = -3;
pub const ERR_TOO_LARGE: i32 = -4;
pub const ERR_INVALID_UTF8: i32 = -5;

/// 单次 FFI 文本输入的硬上界（64 MiB，高于业务单请求 32 MiB 上限，兜底防野指针长度）。
pub const MAX_FFI_INPUT: usize = 64 * 1024 * 1024;
/// covering 区间数组最多接受的 u32 元素数（32M 个 u32 = 128 MiB 上限保护）。
const MAX_COV_U32: usize = 32 * 1024 * 1024;

/// 线程局部临时缓冲的保留字节上限（超过则在函数返回前 shrink_to(0) 释放回分配器）。
/// Python 侧根据 cgroup/物理内存画像通过 `mk_set_scratch_keep_bytes` 下发
/// （1G 容器默认 256 KiB，2G 容器 1 MiB，普通机器 2 MiB；超限即释放交还系统）。
pub static SCRATCH_KEEP_BYTES: AtomicUsize = AtomicUsize::new(2 * 1024 * 1024);

#[repr(C)]
pub struct MkBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct MkPrefilterOut {
    pub mask: u64,
    pub ci_nonascii_mask: u64,
}

pub fn into_buf(data: Vec<u8>) -> MkBuf {
    let mut v = data;
    let ptr = v.as_mut_ptr();
    let len = v.len();
    let cap = v.capacity();
    std::mem::forget(v);
    MkBuf { ptr, len, cap }
}

pub fn write_status(status_out: *mut i32, code: i32) {
    if !status_out.is_null() {
        unsafe { *status_out = code; }
    }
}

pub unsafe fn read_input<'a>(ptr_in: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len > MAX_FFI_INPUT {
        return Err(ERR_TOO_LARGE);
    }
    if len == 0 {
        return Ok(&[]);
    }
    if ptr_in.is_null() {
        return Err(ERR_INVALID_ARG);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr_in, len) })
}

#[inline]
pub fn is_ascii_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

pub fn trim_bytes_if_large(v: &mut Vec<u8>) {
    let keep = SCRATCH_KEEP_BYTES.load(Ordering::Relaxed);
    if v.capacity() > keep {
        v.clear();
        v.shrink_to(0);
    }
}

pub fn trim_generic_if_large<T>(v: &mut Vec<T>) {
    let keep = SCRATCH_KEEP_BYTES.load(Ordering::Relaxed);
    let cap_bytes = v.capacity().saturating_mul(std::mem::size_of::<T>().max(1));
    if cap_bytes > keep {
        v.clear();
        v.shrink_to(0);
    }
}

fn guard_status<F>(f: F) -> i32
where
    F: FnOnce() -> Result<(), i32>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => OK,
        Ok(Err(code)) => code,
        Err(_) => ERR_PANIC,
    }
}

#[no_mangle]
pub extern "C" fn mk_abi_version() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn mk_set_scratch_keep_bytes(bytes: u64) -> i32 {
    let clamped = (bytes as usize).clamp(16 * 1024, 64 * 1024 * 1024);
    SCRATCH_KEEP_BYTES.store(clamped, Ordering::Relaxed);
    OK
}

/// 释放 `mk_*` 函数返回的 `MkBuf` 缓冲区。必须与返回时的 `(ptr, len, cap)` 原样配对调用。
#[no_mangle]
pub unsafe extern "C" fn mk_free_buffer(ptr: *mut u8, len: usize, cap: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            unsafe { drop(Vec::from_raw_parts(ptr, len, cap)); }
        }
    }));
}

// ---------------- prefilter exports ----------------

#[no_mangle]
pub unsafe extern "C" fn mk_prefilter_new(
    cfg_ptr: *const u8,
    cfg_len: usize,
    status_out: *mut i32,
) -> *mut std::ffi::c_void {
    match catch_unwind(AssertUnwindSafe(|| -> Result<*mut std::ffi::c_void, i32> {
        let bytes = unsafe { read_input(cfg_ptr, cfg_len)? };
        let plan = prefilter::PrefilterPlan::from_json(bytes)?;
        Ok(Box::into_raw(Box::new(plan)) as *mut std::ffi::c_void)
    })) {
        Ok(Ok(p)) => {
            write_status(status_out, OK);
            p
        }
        Ok(Err(c)) => {
            write_status(status_out, c);
            ptr::null_mut()
        }
        Err(_) => {
            write_status(status_out, ERR_PANIC);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mk_prefilter_free(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !h.is_null() {
            unsafe { drop(Box::from_raw(h as *mut prefilter::PrefilterPlan)); }
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn mk_prefilter_bits(
    h: *mut std::ffi::c_void,
    text_ptr: *const u8,
    text_len: usize,
    out_ptr: *mut MkPrefilterOut,
) -> i32 {
    guard_status(|| {
        if h.is_null() || out_ptr.is_null() {
            return Err(ERR_INVALID_ARG);
        }
        unsafe { *out_ptr = MkPrefilterOut::default(); }
        let text = unsafe { read_input(text_ptr, text_len)? };
        let plan = unsafe { &*(h as *const prefilter::PrefilterPlan) };
        let out = prefilter::prefilter_bits(plan, text);
        unsafe { *out_ptr = out; }
        Ok(())
    })
}

// ---------------- known exports ----------------

#[no_mangle]
pub unsafe extern "C" fn mk_known_new(
    cfg_ptr: *const u8,
    cfg_len: usize,
    status_out: *mut i32,
) -> *mut std::ffi::c_void {
    match catch_unwind(AssertUnwindSafe(|| -> Result<*mut std::ffi::c_void, i32> {
        let bytes = unsafe { read_input(cfg_ptr, cfg_len)? };
        let plan = known::KnownPlan::from_json(bytes)?;
        Ok(Box::into_raw(Box::new(plan)) as *mut std::ffi::c_void)
    })) {
        Ok(Ok(p)) => {
            write_status(status_out, OK);
            p
        }
        Ok(Err(c)) => {
            write_status(status_out, c);
            ptr::null_mut()
        }
        Err(_) => {
            write_status(status_out, ERR_PANIC);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mk_known_free(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !h.is_null() {
            unsafe { drop(Box::from_raw(h as *mut known::KnownPlan)); }
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn mk_known_scan(
    h: *mut std::ffi::c_void,
    text_ptr: *const u8,
    text_len: usize,
    disabled_ptr: *const u8,
    disabled_len: usize,
    out_buf: *mut MkBuf,
) -> i32 {
    guard_status(|| {
        if h.is_null() || out_buf.is_null() {
            return Err(ERR_INVALID_ARG);
        }
        unsafe { *out_buf = MkBuf { ptr: ptr::null_mut(), len: 0, cap: 0 }; }
        let text = unsafe { read_input(text_ptr, text_len)? };
        let disabled_bytes = unsafe { read_input(disabled_ptr, disabled_len)? };
        let plan = unsafe { &*(h as *const known::KnownPlan) };
        let res = known::known_scan(plan, text, disabled_bytes)?;
        unsafe { *out_buf = into_buf(res); }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn mk_pending_new(
    cfg_ptr: *const u8,
    cfg_len: usize,
    status_out: *mut i32,
) -> *mut std::ffi::c_void {
    match catch_unwind(AssertUnwindSafe(|| -> Result<*mut std::ffi::c_void, i32> {
        let bytes = unsafe { read_input(cfg_ptr, cfg_len)? };
        let plan = known::PendingPlan::from_json(bytes)?;
        Ok(Box::into_raw(Box::new(plan)) as *mut std::ffi::c_void)
    })) {
        Ok(Ok(p)) => {
            write_status(status_out, OK);
            p
        }
        Ok(Err(c)) => {
            write_status(status_out, c);
            ptr::null_mut()
        }
        Err(_) => {
            write_status(status_out, ERR_PANIC);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mk_pending_free(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !h.is_null() {
            unsafe { drop(Box::from_raw(h as *mut known::PendingPlan)); }
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn mk_pending_has_uncovered(
    h: *mut std::ffi::c_void,
    text_ptr: *const u8,
    text_len: usize,
    min_seq: u64,
    cov_ptr: *const u32,
    cov_u32_len: usize,
    pos_budget: u32,
    uncovered_out: *mut i32,
) -> i32 {
    guard_status(|| {
        if h.is_null() || uncovered_out.is_null() {
            return Err(ERR_INVALID_ARG);
        }
        unsafe { *uncovered_out = 0; }
        if cov_u32_len > MAX_COV_U32 {
            return Err(ERR_TOO_LARGE);
        }
        if cov_u32_len > 0 && cov_ptr.is_null() {
            return Err(ERR_INVALID_ARG);
        }
        let text = unsafe { read_input(text_ptr, text_len)? };
        let cov: &[u32] = if cov_u32_len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(cov_ptr, cov_u32_len) }
        };
        let plan = unsafe { &*(h as *const known::PendingPlan) };
        let uncov = known::pending_has_uncovered(plan, text, min_seq, cov, pos_budget)?;
        unsafe { *uncovered_out = if uncov { 1 } else { 0 }; }
        Ok(())
    })
}

// ---------------- zh_names exports ----------------

#[no_mangle]
pub unsafe extern "C" fn mk_zh_names_new(
    cfg_ptr: *const u8,
    cfg_len: usize,
    status_out: *mut i32,
) -> *mut std::ffi::c_void {
    match catch_unwind(AssertUnwindSafe(|| -> Result<*mut std::ffi::c_void, i32> {
        let bytes = unsafe { read_input(cfg_ptr, cfg_len)? };
        let plan = zh_names::ZhNamesPlan::from_json(bytes)?;
        Ok(Box::into_raw(Box::new(plan)) as *mut std::ffi::c_void)
    })) {
        Ok(Ok(p)) => {
            write_status(status_out, OK);
            p
        }
        Ok(Err(c)) => {
            write_status(status_out, c);
            ptr::null_mut()
        }
        Err(_) => {
            write_status(status_out, ERR_PANIC);
            ptr::null_mut()
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn mk_zh_names_free(h: *mut std::ffi::c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !h.is_null() {
            unsafe { drop(Box::from_raw(h as *mut zh_names::ZhNamesPlan)); }
        }
    }));
}

#[no_mangle]
pub unsafe extern "C" fn mk_zh_find_names(
    h: *mut std::ffi::c_void,
    text_ptr: *const u8,
    text_len: usize,
    out_buf: *mut MkBuf,
) -> i32 {
    guard_status(|| {
        if h.is_null() || out_buf.is_null() {
            return Err(ERR_INVALID_ARG);
        }
        unsafe { *out_buf = MkBuf { ptr: ptr::null_mut(), len: 0, cap: 0 }; }
        let text = unsafe { read_input(text_ptr, text_len)? };
        let plan = unsafe { &*(h as *const zh_names::ZhNamesPlan) };
        let res = zh_names::find_names(plan, text)?;
        unsafe { *out_buf = into_buf(res); }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn ffi_rejects_null_and_huge_inputs_without_crashing() {
        let mut out = MkPrefilterOut::default();
        // len > MAX_FFI_INPUT 直接拒绝
        assert_eq!(
            unsafe { mk_prefilter_bits(ptr::null_mut(), ptr::null(), MAX_FFI_INPUT + 1, &mut out) },
            ERR_INVALID_ARG
        );
        let mut st = 0;
        let p = unsafe { mk_prefilter_new(ptr::null(), 10, &mut st) };
        assert!(p.is_null());
        assert!(st < 0);
        let buf = unsafe { mk_zh_find_names(p, ptr::null(), 0, ptr::null_mut()) };
        assert_eq!(buf, ERR_INVALID_ARG);
        unsafe { mk_free_buffer(ptr::null_mut(), 0, 0) };
    }

    #[test]
    fn abi_version_is_stable() {
        assert_eq!(mk_abi_version(), ABI_VERSION);
        assert_eq!(mk_set_scratch_keep_bytes(1), OK);
        assert_eq!(mk_set_scratch_keep_bytes(4 * 1024 * 1024), OK);
    }
}

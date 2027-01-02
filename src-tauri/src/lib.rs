// Data Maskit — 本地 LLM 敏感信息脱敏代理
// Copyright (C) 2026 TMW
//
// 本程序是自由软件：你可以依据自由软件基金会发布的 GNU Affero 通用公共许可证
// （版本 3）条款重新分发和/或修改它。本程序不附带任何担保。
// 详见 <https://www.gnu.org/licenses/>。

// Data Maskit — Tauri 壳层
// 方案 §4.1/§4.2/§4.4/§4.7/§12.5/§13.4：
// - sidecar 引擎进程管理（resources/engine 整体携带，非 externalBin）
// - token 经 IPC 读取（不进 HTML）
// - 就绪探测 + 崩溃自动重启 + 三段式退出

use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use serde::Serialize;
use tauri::{AppHandle, Manager, RunEvent};

#[cfg(target_os = "linux")]
mod linux_tray;

/// 引擎 API 端口（panel.py PANEL_PORT = 5801）。
///
/// **必须优先读 `LLM_SHIELD_PANEL_PORT`**：那是 panel.py 自己决定监听端口的变量
/// （`_default_panel_port()`）。此前壳只认 `SHIELD_ENGINE_PORT`，于是用户按引擎侧
/// 文档改端口后，引擎换了端口而壳仍探 5801 —— 永远判不出「已就绪」，前端一直转圈。
/// `SHIELD_ENGINE_PORT` 保留为兼容别名（早期测试脚本与外部工具在用）。
fn engine_port() -> u16 {
    resolve_engine_port(|key| std::env::var(key).ok())
}

/// `engine_port` 的纯函数部分：优先级可单测，且不碰进程级环境变量
/// （`std::env::set_var` 在多线程测试里会互相干扰）。
fn resolve_engine_port(get: impl Fn(&str) -> Option<String>) -> u16 {
    for key in ["LLM_SHIELD_PANEL_PORT", "SHIELD_ENGINE_PORT"] {
        if let Some(port) = get(key).and_then(|v| v.trim().parse::<u16>().ok()) {
            return port;
        }
    }
    5801
}

/// 桌面端**支持**的面板端口范围：与 `tauri.conf.json` 的 CSP `connect-src`、
/// `capabilities/default.json` 的 `http:scope` 一一对应（两者都是构建期固定的）。
///
/// 为什么不用「限制解析范围」来实现：环境变量是引擎侧与壳层共用的真值源，
/// 引擎会在任意端口监听（`panel.py` 读同一个变量），壳层单方面不认只会让
/// 两边端口对不上；而把 CSP 放宽到 `127.0.0.1:*` 又等于给页面 JS 开一条
/// 经 Rust 代发、绕过 CORS 探测本机全部 HTTP 服务的通道。
/// 所以保留解析、在就绪判定里**明确告知**（见 `readiness_loop`）。
const SUPPORTED_PANEL_PORTS: std::ops::RangeInclusive<u16> = 5801..=5805;

fn panel_port_supported(port: u16) -> bool {
    SUPPORTED_PANEL_PORTS.contains(&port)
}
/// 就绪等待上限（秒）
const READY_TIMEOUT_SECS: u64 = 20;
/// 崩溃自动重启：1 分钟窗口内的最大重启次数
const MAX_RESTARTS_PER_MIN: u32 = 3;
/// 假死判定：进程还活着但端口连续探测失败的次数（× 2s 轮询 = 12s 无响应才动手，
/// 避免引擎启动/重载期间的短暂不可达被误判成挂死）
const HANG_STRIKES: u32 = 6;

/// GUI 进程拉控制台子进程（taskkill / reg）必须带 CREATE_NO_WINDOW，
/// 否则每次退出清理、每次设开机自启都会闪一个黑色控制台窗口
#[cfg(windows)]
fn no_window(cmd: &mut Command) -> &mut Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW)
}

#[cfg(not(windows))]
fn no_window(cmd: &mut Command) -> &mut Command {
    cmd
}

/// 校验 pid 是否本产品的引擎进程，返回三态：
/// `Some(true)` = 确认引擎；`Some(false)` = 确认非本产品（或进程已不存在）；
/// `None` = 无法确认身份（查询工具缺失/权限不足）——此时绝不 kill，但也不能
/// 断言「非本产品」（文案要区分，macOS 曾因 /proc 恒 false 而误报）。
///
/// 孤儿清理会 taskkill /F /T 整棵进程树，绝不能只凭「谁占着端口就杀谁」：
/// state.pid 在复用分支来自 pid_listening_on_port——用户自己的 dev server、
/// 其他工具、正在重启窗口期的外部引擎都可能占 5801，误杀等于数据丢失。
/// 只认引擎二进制名（与 engine_exe 的 ENGINE_NAMES / PyInstaller spec 一致）。
fn engine_process_identity(pid: u32) -> Option<bool> {
    #[cfg(target_os = "windows")]
    fn image_name(pid: u32) -> Option<String> {
        use std::ffi::c_void;
        type Handle = *mut c_void;
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const ERROR_ACCESS_DENIED: u32 = 5;
        const ERROR_INVALID_PARAMETER: u32 = 87;

        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
            fn QueryFullProcessImageNameW(
                process: Handle,
                flags: u32,
                exe_name: *mut u16,
                size: *mut u32,
            ) -> i32;
            fn CloseHandle(object: Handle) -> i32;
            fn GetLastError() -> u32;
        }

        struct HandleGuard(Handle);
        impl Drop for HandleGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe { CloseHandle(self.0); }
                }
            }
        }

        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            let err = unsafe { GetLastError() };
            return match err {
                // 进程不存在（或 PID 无效）→ 明确非本产品
                ERROR_INVALID_PARAMETER => Some(String::new()),
                // 权限不足等无法确认状态 → 保守返回 None，绝不误杀
                ERROR_ACCESS_DENIED | _ => None,
            };
        }
        let _guard = HandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) };
        if ok == 0 || size == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..size as usize]);
        Some(
            std::path::Path::new(&full)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or(full),
        )
    }
    #[cfg(not(target_os = "windows"))]
    fn image_name(pid: u32) -> Option<String> {
        // Linux：/proc 直接读；macOS 无 /proc，回退 ps -o comm=
        if let Ok(p) = std::fs::read_link(format!("/proc/{pid}/exe")) {
            return p.file_name().map(|n| n.to_string_lossy().into_owned());
        }
        let out = no_window(&mut Command::new("ps"))
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let txt = String::from_utf8_lossy(&out.stdout);
        let name = txt.trim();
        if name.is_empty() {
            // ps 正常返回但无输出：进程已不存在 → 确认非本产品
            return Some(String::new());
        }
        // macOS 的 comm= 返回可执行文件全路径（Linux 是 basename），
        // 统一取 basename，消除平台差异
        Some(
            std::path::Path::new(name)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| name.to_string()),
        )
    }
    let name = image_name(pid)?.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name).to_string();
    Some(name == "maskitengine" || name == "llmshieldengine")
}

/// Windows 当前会话是否正在关机/注销（`SM_SHUTTINGDOWN`）。
///
/// 系统关机时窗口先收到 `WM_QUERYENDSESSION`，放行后进入 `WM_ENDSESSION` 阶段，
/// 用户会话开始销毁：此时**新派生任何外部进程**都可能因 DLL 初始化失败弹
/// 「应用程序无法正常启动 (0xc0000142)」系统错误框（issue #60 现场的 taskkill.exe），
/// 而真正的优雅清理也来不及完成——整个会话的进程很快会被系统回收。
#[cfg(target_os = "windows")]
fn session_is_shutting_down() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetSystemMetrics(n_index: i32) -> i32;
    }
    const SM_SHUTTINGDOWN: i32 = 0x2000;
    unsafe { GetSystemMetrics(SM_SHUTTINGDOWN) != 0 }
}

#[cfg(not(target_os = "windows"))]
fn session_is_shutting_down() -> bool {
    false
}

/// Windows 原生进程树终止：只用内核调用枚举与结束进程，**不派生任何外部进程**。
///
/// 为什么不用 `taskkill /F /T /PID`（issue #60）：
/// - 系统关机（WM_ENDSESSION）期间会话正在销毁，新起控制台进程会在 DLL 初始化阶段失败
///   （STATUS_DLL_INIT_FAILED = 0xc0000142），系统弹出「taskkill.exe - 应用程序错误」
///   对话框，且父进程显示为 Maskit.exe；
/// - 正常运行时每次调用也会闪一个控制台窗口，并被安全软件当作可疑子进程行为。
///
/// 实现：Toolhelp32 快照拿到 (pid, ppid) 表 → BFS 收集全部子孙 → 自底向上
/// `OpenProcess(PROCESS_TERMINATE|SYNCHRONIZE)` + `TerminateProcess` + 短暂等待退出。
/// 任何一步失败都不 panic：调用方仍有 `Child::kill` 作为最后一道兜底。
#[cfg(target_os = "windows")]
mod win_process_tree {
    use std::ffi::c_void;

    type Handle = *mut c_void;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const MAX_PATH: usize = 260;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; MAX_PATH],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> Handle;
        fn Process32FirstW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: Handle, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> Handle;
        fn TerminateProcess(h_process: Handle, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: Handle, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: Handle) -> i32;
    }

    fn is_invalid_handle(h: Handle) -> bool {
        h.is_null() || h == (-1isize as Handle)
    }

    /// (pid, ppid) 快照；失败返回空表（调用方仍有 Child::kill 兜底）。
    fn snapshot() -> Vec<(u32, u32)> {
        let mut rows = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if is_invalid_handle(snap) {
                return rows;
            }
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    rows.push((entry.th32_process_id, entry.th32_parent_process_id));
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        rows
    }

    fn terminate_pid(pid: u32) -> bool {
        if pid == 0 || pid == std::process::id() {
            return false;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid);
            if handle.is_null() {
                return false;
            }
            let ok = TerminateProcess(handle, 1) != 0;
            if ok {
                // 等进程真正退出再返回（最多 2s），避免再拉起引擎时端口/文件仍被占着。
                let _ = WaitForSingleObject(handle, 2000);
            }
            CloseHandle(handle);
            ok
        }
    }

    /// 终止 `root` 及其全部子孙进程（先子后父），不派生任何外部进程。
    pub(super) fn terminate_tree(root: u32) {
        if root == 0 || root == std::process::id() {
            return;
        }
        let rows = snapshot();
        let mut descendants: Vec<u32> = Vec::new();
        let mut queue: Vec<u32> = vec![root];
        while let Some(parent) = queue.pop() {
            for &(pid, ppid) in &rows {
                if ppid == parent
                    && pid != root
                    && pid != 0
                    && pid != parent
                    && !descendants.contains(&pid)
                {
                    descendants.push(pid);
                    queue.push(pid);
                }
            }
        }
        // 先结束子进程再结束父进程：父进程先消失会把子进程重新挂到别的父名下，
        // 甚至触发守护逻辑补拉新子进程，导致漏杀。
        for pid in descendants.iter().rev() {
            terminate_pid(*pid);
        }
        terminate_pid(root);
    }
}

/// 终止由壳层自己拉起的引擎及其代理子进程。
///
/// Windows：原生 Win32 快照 + TerminateProcess（见 `win_process_tree`），不派生
/// `taskkill.exe`；Unix 没有等价的跨发行版 Rust 标准库 API，因此用系统自带的
/// `pgrep -P` 递归收集子孙进程，再自底向上发送 TERM/KILL，最后由 Child::wait 回收僵尸。
/// 两条路径失败时都由调用方的 Child::kill 兜底，不把清理失败静默成成功。
fn terminate_process_tree(pid: u32) {
    // 防御：pid=0（在 POSIX 上 kill(0,...) 会波及整个进程组）与自身 pid 一律不动。
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        win_process_tree::terminate_tree(pid);
    }

    #[cfg(unix)]
    {
        fn descendants(root: u32) -> Vec<u32> {
            let mut result = Vec::new();
            let mut queue = vec![root];
            while let Some(parent) = queue.pop() {
                let parent_text = parent.to_string();
                let output = Command::new("pgrep")
                    .args(["-P", &parent_text])
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output();
                let Ok(output) = output else { break };
                for child in String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter_map(|line| line.trim().parse::<u32>().ok())
                {
                    if child != root && !result.contains(&child) {
                        result.push(child);
                        queue.push(child);
                    }
                }
            }
            result
        }

        let mut pids = descendants(pid);
        pids.reverse();
        pids.push(pid);
        for signal in ["-TERM", "-KILL"] {
            for target in &pids {
                let target_text = target.to_string();
                let _ = no_window(&mut Command::new("kill"))
                    .args([signal, &target_text])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// 仅对壳层持有的 Child 做强制清理；复用外部已监听引擎时 child 为 None，不能误杀它。
fn kill_owned_child(child: &mut Child) {
    let pid = child.id();
    terminate_process_tree(pid);
    // terminate_process_tree 可能因权限等问题漏掉个别进程，Child::kill 是最后一道兜底。
    let _ = child.kill();
    let _ = child.wait();
}

/// 保证 `restart_in_flight` 一定会被复位（Drop 兜底）。
///
/// 该标志位一旦留在 true，watchdog 每轮都会直接 `continue` —— 引擎崩溃自愈能力
/// **永久静默失效**，与审计 P0（限频分支只 continue 导致永不重试）是同一失效模式。
/// 手动重启流程在独立线程里跑，任何 panic 都会跳过手写的复位语句，因此这里用
/// Drop 保证复位，不依赖「每个分支都记得写」。
struct ResetInFlightOnDrop<'a>(&'a AtomicBool);

impl Drop for ResetInFlightOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

// ========== 引擎进程状态 ==========

#[derive(Serialize, Clone)]
struct EngineState {
    ready: bool,
    /// 引擎实际监听端口（`LLM_SHIELD_PANEL_PORT` / `SHIELD_ENGINE_PORT` 可覆盖，
    /// 见 `engine_port()`）。前端据此拼 baseUrl——少了这个字段，App.tsx 的
    /// initEnginePort(s.port) 恒收到 undefined，覆盖端口后前端仍然死打 5801
    port: u16,
    pid: Option<u32>,
    started_at: Option<u64>,
    last_error: Option<String>,
    /// Rust 侧崩溃自动重启成功时间戳（前端横幅用，epoch 秒）
    auto_recovered_at: Option<u64>,
}

struct EngineManager {
    state: Arc<Mutex<EngineState>>,
    child: Mutex<Option<Child>>,
    restart_in_flight: AtomicBool,
}

impl EngineManager {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(EngineState {
                ready: false,
                port: engine_port(),
                pid: None,
                started_at: None,
                last_error: None,
                auto_recovered_at: None,
            })),
            child: Mutex::new(None),
            restart_in_flight: AtomicBool::new(false),
        }
    }

    fn set_last_error(&self, err: &str) {
        if let Ok(mut s) = self.state.lock() {
            s.last_error = Some(err.to_string());
        }
    }

    /// 引擎 exe 路径：多候选探测（开发直跑 / bundle 安装两种布局）
    fn engine_exe(app: &AppHandle) -> Result<PathBuf, String> {
        let res = app
            .path()
            .resource_dir()
            .map_err(|e| format!("资源目录不可用: {e}"))?;
        // 新名优先、旧名兜底：更名版本与旧版本可能共存于同一台机器。
        // Unix 的 PyInstaller 产物没有 `.exe` 后缀；把 Windows 名称硬编码在这里会
        // 让 macOS/Linux 构建成功但启动时永远报「引擎缺失」。
        #[cfg(target_os = "windows")]
        const ENGINE_NAMES: &[&str] = &["MaskitEngine.exe", "LLMShieldEngine.exe"];
        #[cfg(not(target_os = "windows"))]
        const ENGINE_NAMES: &[&str] = &["MaskitEngine", "LLMShieldEngine"];
        let mut candidates = Vec::new();
        for name in ENGINE_NAMES {
            candidates.push(res.join("engine").join(name));
            candidates.push(res.join("resources").join("engine").join(name));
            candidates.push(res.join(name));
        }
        // 绝对兜底：壳程序同目录（开发树和部分 AppImage 布局会落在这里）。
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(dir) = exe_path.parent() {
                for name in ENGINE_NAMES {
                    candidates.push(dir.join("engine").join(name));
                    candidates.push(dir.join("resources").join("engine").join(name));
                }
            }
        }
        for c in candidates {
            if c.is_file()
                && {
                    #[cfg(unix)]
                    {
                        c.metadata()
                            .map(|m| m.permissions().mode() & 0o111 != 0)
                            .unwrap_or(false)
                    }
                    #[cfg(not(unix))]
                    {
                        true
                    }
                }
            {
                return Ok(c);
            }
        }
        #[cfg(unix)]
        let detail = "文件不存在或缺少执行权限";
        #[cfg(not(unix))]
        let detail = "文件不存在";
        Err(format!(
            "引擎缺失（当前平台 {:?}，{detail}；已探测 {res:?} 下 engine/ 与 resources/engine/）",
            std::env::consts::OS
        ))
    }

    /// 拉起引擎（debug 构建不自动拉，dev 手动 `python panel.py --no-browser`——
    /// 那个入口只起面板、**不自启代理也不挂 fallback**，完整链路见 engine_entry.py；
    /// SHIELD_CLIENT_ONLY=1 时纯客户端模式，连外部引擎；
    /// 端口已有引擎监听时直接复用（升级/热切换场景，避免反复拉起失败）
    fn spawn(&self, app: &AppHandle) -> Result<(), String> {
        if cfg!(debug_assertions) || std::env::var_os("SHIELD_CLIENT_ONLY").is_some() {
            return Ok(());
        }
        if Self::port_ready() {
            // 端口有监听：可能是上一实例残留、用户手动启动的引擎，或正在启动中的引擎。
            // 不能直接置 ready —— 端口被无关进程占用时同样「连得上」，置 ready 会让
            // 前端显示就绪却所有请求失败。这里只记录 pid，是否就绪交给 readiness_loop
            // 按 /healthz 判定（调用方在 spawn 后总会跑 readiness_loop）。
            if let Ok(mut s) = self.state.lock() {
                s.ready = Self::panel_alive();
                s.last_error = None;
                // 复用已有引擎：探测并记录 pid（watchdog 存活校验 + 退出清理依赖它）
                // 曾漏设 → watchdog 一直认为「无 pid」不监控 + 退出不杀引擎
                if s.pid.is_none() {
                    if let Some(p) = pid_listening_on_port(engine_port()) {
                        s.pid = Some(p);
                    }
                }
            }
            return Ok(());
        }
        let exe = Self::engine_exe(app)?;
        let dir = exe.parent().ok_or("引擎目录解析失败")?.to_path_buf();
        // 引擎 stdout/stderr 落盘（数据目录下 engine-stdout.log）：
        // mitmdump 启动错误与面板自己的 [panel] 日志在此可见，排查启动失败/崩溃。
        // 引擎首启会做旧目录迁移，此处目录可能尚不存在，先建再开。
        let log_path = data_root()
            .map(|r| {
                let _ = std::fs::create_dir_all(&r);
                r.join("engine-stdout.log")
            })
            .unwrap_or_else(|| dir.join("engine-stdout.log"));
        rotate_engine_log(&log_path);
        let log_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("打开引擎日志失败: {e}"))?;
        let child = Command::new(&exe)
            .current_dir(&dir)
            // 无缓冲：引擎是常驻进程，且被壳层以 `taskkill /F /T` 强杀
            // （terminate_process_tree），没有 flush 机会。默认块缓冲（8KB）下，
            // print 的启动标记与 traceback 在进程存活期间根本不会进
            // engine-stdout.log —— 实测存活 1.5s 的文件仍是 0 字节，强杀后更加丢失。
            // 没有这一行，「启动失败无日志可查」是必然结果，而不是偶发。
            .env("PYTHONUNBUFFERED", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::from(log_file))
            .spawn()
            .map_err(|e| format!("拉起引擎失败: {e}"))?;
        let pid = child.id();
        if let Ok(mut c) = self.child.lock() {
            *c = Some(child);
        }
        if let Ok(mut s) = self.state.lock() {
            s.pid = Some(pid);
            s.started_at = Some(now_epoch());
            s.last_error = None;
            s.ready = false;
        }
        Ok(())
    }

    /// 就绪探测：5801 TCP 可达（300ms 超时）
    fn port_ready() -> bool {
        Self::port_ready_on(engine_port())
    }

    /// `port_ready` 的可测版本（显式端口，避免单测依赖真实引擎端口）。
    fn port_ready_on(port: u16) -> bool {
        let addr = format!("127.0.0.1:{port}")
            .to_socket_addrs()
            .ok()
            .and_then(|mut i| i.next());
        match addr {
            Some(a) => TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok(),
            None => false,
        }
    }

    /// 面板可用性探测：TCP 通 ≠ 面板能服务。
    ///
    /// `/healthz` 是免 token 的存活探针（见 panel.py `api_guard` 首行分支），
    /// 只回 `{"ok": true}`，不泄露任何状态，适合壳层高频调用。
    /// 只连 TCP 会在两类场景给出**假就绪**：
    /// 1. 端口被非面板进程占用（连得上，但永不回应 HTTP）；
    /// 2. Flask 已 listen、但工作线程未起来或已死锁（内核 accept 队列照常完成握手）。
    /// 两者都会让前端显示 ready=true、托盘显示「引擎已就绪」，而所有请求超时。
    ///
    /// ⚠️ 内部走 `reqwest::blocking`，**只能在普通线程调用**；在 async 上下文里会 panic。
    fn panel_alive() -> bool {
        Self::panel_alive_on(engine_port())
    }

    fn panel_alive_client() -> Option<&'static reqwest::blocking::Client> {
        static CLIENT: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
        CLIENT
            .get_or_init(|| {
                reqwest::blocking::Client::builder()
                    .no_proxy()
                    .timeout(Duration::from_millis(800))
                    .build()
                    .ok()
            })
            .as_ref()
    }

    /// `panel_alive` 的可测版本（显式端口，复用单例 Client，不再每 2s 建拆 TLS/Tokio）。
    fn panel_alive_on(port: u16) -> bool {
        let Some(client) = Self::panel_alive_client() else {
            return false;
        };
        client
            .get(format!("http://127.0.0.1:{port}/healthz"))
            .send()
            .ok()
            .filter(|r| r.status().is_success())
            .and_then(|r| r.json::<serde_json::Value>().ok())
            .and_then(|v| v.get("ok").and_then(|b| b.as_bool()))
            .unwrap_or(false)
    }

    /// 就绪轮询：等待引擎写 token 文件 + 面板 `/healthz` 可用（上限 READY_TIMEOUT_SECS）
    fn readiness_loop(&self) {
        // 端口超出 CSP/capability 覆盖范围时，WebView 侧根本发不出请求：继续探活
        // 只会刷一串无意义的失败，用户看到的是「白屏 + 一直转圈」，无从自救。
        // 直接给出可行动的结论（改回默认端口，或用浏览器访问）。
        let port = engine_port();
        if !panel_port_supported(port) {
            self.set_last_error(&format!(
                "面板端口 {port} 超出桌面端支持范围 5801-5805（受 WebView 安全策略限制）。\
                 请改回默认端口，或直接用浏览器访问 http://127.0.0.1:{port}/"
            ));
            return;
        }
        let start = std::time::Instant::now();
        let deadline = start + Duration::from_secs(READY_TIMEOUT_SECS);
        loop {
            // 用 panel_alive() 而不是 port_ready()：端口有监听不代表面板能服务，
            // 只认 TCP 会把「端口被占/Flask 假死」误报成就绪（见 panel_alive 注释）。
            if Self::panel_alive() && token_candidates().iter().any(|p| p.exists()) {
                if let Ok(mut s) = self.state.lock() {
                    s.ready = true;
                    s.last_error = None;
                }
                // 引擎就绪后探测一次当前运行状态并同步托盘菜单文案
                let token = token_candidates()
                    .iter()
                    .find_map(|p| std::fs::read_to_string(p).ok())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let base = format!("http://127.0.0.1:{}", engine_port());
                if let Ok(client) = reqwest::blocking::Client::builder().no_proxy()
                    .timeout(Duration::from_secs(3))
                    .build()
                {
                    if let Some(running) = client
                        .get(format!("{base}/api/status"))
                        .header("X-Shield-Token", &token)
                        .send()
                        .ok()
                        .and_then(|r| r.json::<serde_json::Value>().ok())
                        .and_then(|v| v.get("proxy_running").cloned())
                        .and_then(|v| v.as_bool())
                    {
                        update_tray_proxy_text(running);
                    }
                }
                return;
            }
            if std::time::Instant::now() > deadline {
                // 归因：三种完全不同的故障（端口被占 / 本产品残留引擎无响应 / token 没写出来）
                // 以前共用一句「未就绪（5801/token）」，用户只能猜——而被占时**根本不会有
                // 引擎进程被拉起**（spawn 在 port_ready 分支就 return 了），看起来和「引擎慢」
                // 一模一样。归因必须在超时处做，否则前端只能显示一句无法行动的废话。
                let reason = self.readiness_failure_reason();
                if let Ok(mut s) = self.state.lock() {
                    s.ready = false;
                    s.last_error = Some(reason);
                }
                return;
            }
            // 前 2 秒 50ms 极速探活，之后 200ms 探活，大幅降低就绪感知延迟
            let elapsed = start.elapsed();
            if elapsed < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(50));
            } else {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }

    /// 就绪失败归因（前端直接把 `last_error` 渲染给用户）。
    ///
    /// 三种故障都表现为「20s 后还是没就绪」，但处置方式完全不同：端口被无关进程占着
    /// 要去结束那个进程；本产品残留引擎无响应要重启软件；token 没写出来则是数据目录
    /// 不可写。共用一句「未就绪（5801/token）」等于让用户去猜——尤其端口被占时
    /// **根本不会有引擎进程被拉起**（`spawn` 在 `port_ready` 分支就 return 了），
    /// 在用户眼里和「引擎启动慢」一模一样。
    fn readiness_failure_reason(&self) -> String {
        // 有 child = 引擎是我们拉起的，端口上很可能就是它自己在 listen，
        // 不该把「还没起来」归因成「被别的进程占了」。
        let owns_child = self.child.lock().map(|c| c.is_some()).unwrap_or(false);
        if !owns_child {
            match pid_listening_on_port(engine_port()) {
                Some(pid) => {
                    return match engine_process_identity(pid) {
                        Some(true) => format!(
                            "端口 {} 被本产品残留引擎进程（pid {pid}）占用且无响应，请结束该进程或重启软件",
                            engine_port()
                        ),
                        Some(false) => format!(
                            "端口 {} 被其他进程（pid {pid}）占用，面板无法启动；请结束该进程或改用其他端口",
                            engine_port()
                        ),
                        None => format!(
                            "端口 {} 被 pid {pid} 占用但无法确认其身份（可能权限不足），请手动排查",
                            engine_port()
                        ),
                    };
                }
                None => {
                    // 端口在监听却连 PID 都取不到（netstat 缺失/被安全软件拦截/输出无法解析）：
                    // 既不能报「被占用」（不知道是谁），也不能让用户去查 token（方向错了）。
                    if Self::port_ready() {
                        return format!(
                            "端口 {} 有进程在监听，但系统查不到其 PID（netstat 不可用或被拦截），面板无法启动；请手动排查端口占用",
                            engine_port()
                        );
                    }
                }
            }
        }
        if !token_candidates().iter().any(|p| p.exists()) {
            return format!(
                "引擎 {READY_TIMEOUT_SECS}s 内未写出访问令牌（数据目录不可写？），面板无法就绪"
            );
        }
        format!("引擎 {READY_TIMEOUT_SECS}s 内未就绪（5801/token）")
    }

    /// 崩溃监控：进程退出 → 自动重启（限频）+ 记 auto_recovered_at
    ///
    /// 两类故障都要守：
    /// 1. 进程退出（try_wait 可见）；
    /// 2. **进程活着但端口不响应**（Flask 死锁 / 端口被抢 / 引擎假死）——只看 try_wait 会永远
    ///    认为"引擎健在"，前端 ready 也一直是 true，用户看到面板正常但所有请求超时。
    ///    连续 HANG_STRIKES 次端口探测失败才判定假死，然后按崩溃路径杀掉重拉。
    fn crash_watchdog(self: Arc<Self>) {
        let mut restarts: Vec<u64> = Vec::new();
        let mut strikes: u32 = 0;
        // 限频命中后的待重试时刻（epoch 秒）。限频分支**不能只 continue**：那一刻 child
        // 已被清空，下一轮 exited=false 且 hung=false，会永远卡在下面的 `!exited && !hung`
        // 上——「1 分钟后重试」变成永不重试，引擎崩溃后自愈能力永久静默失效（审计 P0）。
        let mut pending_restart: Option<u64> = None;
        // 假死孤儿（复用分支记录 pid 但无 child 句柄）的连续失联计数，与 has_child
        // 路径的 strikes 分开，避免两条判定互相清零。
        let mut orphan_strikes: u32 = 0;
        loop {
            // 稳态 5s 轮询降噪；异常重试或连续失联期间切回 2s 快速自愈。
            let poll_secs = if strikes > 0 || orphan_strikes > 0 || pending_restart.is_some() {
                2
            } else {
                5
            };
            std::thread::sleep(Duration::from_secs(poll_secs));
            let exited = {
                let mut c = match self.child.lock() {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                match c.as_mut() {
                    Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                    None => false,
                }
            };
            if self.restart_in_flight.load(Ordering::SeqCst) {
                continue;
            }
            // 假死检测：进程在但端口不通，连续多次才认账
            let (hung, has_child) = if exited {
                (false, true)
            } else {
                // 只有 child 由本壳持有时才允许 watchdog 判断假死并杀进程；
                // 复用用户手动启动的外部引擎不能被壳误杀。
                let has_child = self.child.lock().ok().map(|c| c.is_some()).unwrap_or(false);
                // 用 panel_alive() 而非 port_ready()：Flask 死锁时端口照常握手，
                // 只探 TCP 永远看不到「假死」，正是本分支要防的那类故障。
                if has_child && !Self::panel_alive() {
                    // 启动宽限：刚 spawn 的引擎在解压/import/建库，/healthz 不通是正常现象。
                    // 没有宽限时 strikes 从第一秒就计，6 轮（约 12s）就把**正在初始化**的
                    // 引擎 taskkill 掉，比 readiness_loop 的 20s 预算还早 8s——两个超时
                    // 没对齐，慢机上表现为「永远起不来 / 反复重启」（issue #41）。
                    let started_at = self.state.lock().ok().and_then(|s| s.started_at);
                    if start_grace_active(started_at, now_epoch()) {
                        strikes = 0;
                        (false, has_child)
                    } else {
                        strikes += 1;
                        (strikes >= HANG_STRIKES, has_child)
                    }
                } else {
                    strikes = 0;
                    (false, has_child)
                }
            };
            if !exited && !hung {
                if has_child {
                    // 引擎健在（通常是用户手动重启、或外部引擎接管）→ 撤销排队中的重试，
                    // 否则会走到下面的清理逻辑，把健康进程当崩溃进程杀掉。
                    pending_restart = None;
                    continue;
                }
                // 无 child：只有「限频排队已到点」才继续往下重试，其余保持原行为
                // （外部引擎模式，壳不主动拉进程）。
                if !pending_restart.map_or(false, |t| now_epoch() >= t) {
                    // 复用分支曾记录 pid 的「假死孤儿引擎」（kill 失败残留 / 外部
                    // 引擎接管后假死）：端口在监听、/healthz 不通 → 按孤儿清理后走
                    // 正常重启。此前这里直接 continue，watchdog 无 child、无
                    // pending_restart，永久静默空转，只能重启 App（审计 P2）。
                    // 连续多次不响应才认账：外部引擎重启窗口期（healthz 短暂不通）
                    // 不能误杀用户手动启动的实例。
                    let orphan_pid = self.state.lock().ok().and_then(|s| s.pid);
                    if let Some(pid) = orphan_pid {
                        if pid != 0 && !Self::panel_alive() {
                            orphan_strikes += 1;
                            if orphan_strikes >= HANG_STRIKES {
                                orphan_strikes = 0;
                                // 杀之前必须校验进程身份：pid 来自「谁占着 5801」，
                                // 无关进程（dev server / 外部引擎重启窗口期）不能杀。
                                // 三态：确认引擎才 kill；确认非本产品/无法确认都只清记录，
                                // 但文案必须区分——「无法确认」可能是权限问题，不是占用者的错。
                                match engine_process_identity(pid) {
                                    Some(true) => {
                                        self.set_last_error(
                                            "检测到假死引擎残留（端口占用但面板无响应），正在清理并重启",
                                        );
                                        terminate_process_tree(pid);
                                        if let Ok(mut s) = self.state.lock() {
                                            s.pid = None;
                                            s.ready = false;
                                        }
                                        std::thread::sleep(Duration::from_millis(800));
                                        // 落到下面的重启逻辑（限频/退避照常约束）
                                    }
                                    Some(false) => {
                                        self.set_last_error(&format!(
                                            "端口 {} 被非本产品进程（pid {pid}）占用且无响应，已停止接管；请手动排查该进程",
                                            engine_port()
                                        ));
                                        if let Ok(mut s) = self.state.lock() {
                                            s.pid = None;
                                            s.ready = false;
                                        }
                                        continue;
                                    }
                                    None => {
                                        self.set_last_error(&format!(
                                            "无法确认占用端口 {} 的进程（pid {pid}）身份，为防误杀已跳过清理；请手动排查",
                                            engine_port()
                                        ));
                                        if let Ok(mut s) = self.state.lock() {
                                            s.pid = None;
                                            s.ready = false;
                                        }
                                        continue;
                                    }
                                }
                            } else {
                                continue;
                            }
                        } else {
                            orphan_strikes = 0;
                            continue;
                        }
                    } else {
                        continue;
                    }
                }
            }
            if hung {
                strikes = 0;
                self.set_last_error("引擎端口无响应（疑似假死），正在强制重启");
                // 假死进程不会自己退出，必须先杀进程树再重拉，否则新引擎抢不到 5801
                if let Ok(mut child) = self.child.lock() {
                    if let Some(process) = child.as_mut() {
                        kill_owned_child(process);
                    }
                    *child = None;
                }
                std::thread::sleep(Duration::from_millis(800));
            }
            // 进程退出：清理引用（锁 poison 时不能 unwrap——watchdog 线程一 panic
            // 崩溃恢复能力就永久静默失效，这正是它要防的故障本身）
            if let Ok(mut c) = self.child.lock() {
                *c = None;
            }
            if let Ok(mut s) = self.state.lock() {
                s.pid = None;
                s.ready = false;
            }
            // 限频：1 分钟内最多 MAX_RESTARTS_PER_MIN 次。命中则**排队重试**而不是放弃：
            // 等最早一次重启滑出 60s 窗口再拉，错误文案里的秒数是真实倒计时。
            let now = now_epoch();
            restarts.retain(|t| now.saturating_sub(*t) < 60);
            if let Some(ready_at) = restart_backoff_until(&restarts, now) {
                pending_restart = Some(ready_at);
                self.set_last_error(&format!(
                    "引擎频繁崩溃，已暂停自动重启（{} 秒后自动重试）",
                    ready_at.saturating_sub(now).max(1)
                ));
                continue;
            }
            pending_restart = None;
            // CAS 抢占而不是 load 后 store：load 检查与 store 之间线程可能被调度
            // 暂停，手动 restart_engine 同样置位并 spawn → 两条路径并发拉起双引擎、
            // 抢 5801 后再触发一轮 watchdog 重启（churn 窗口）。抢不到就排 2s 重试。
            if self
                .restart_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                pending_restart = Some(now.saturating_add(2));
                continue;
            }
            // 限频计数必须在 CAS 成功之后才消耗：抢不到锁也 push 的话，极端下
            // 手动重启与 watchdog 交错会白白烧掉「1 分钟 3 次」配额，推迟自愈。
            restarts.push(now);
            // Drop 兜底：下面任一步 panic 都不会让标志位留在 true（那会让 watchdog
            // 从此每轮 continue，自愈能力永久静默失效）
            let _in_flight = ResetInFlightOnDrop(&self.restart_in_flight);
            match self.spawn(app_handle()) {
                Ok(_) => {
                    if let Ok(mut s) = self.state.lock() {
                        s.auto_recovered_at = Some(now);
                    }
                    // 就绪即清错：auto_recovered_at 已记录这次恢复（Dashboard 用它提示），
                    // last_error 留着会让顶栏一直挂红色「引擎错误」，与「已恢复」自相矛盾。
                    self.readiness_loop();
                    if let Ok(mut s) = self.state.lock() {
                        if s.ready {
                            s.last_error = None;
                        }
                    }
                }
                Err(e) => {
                    // 拉起失败（引擎缺失/端口被占）不能就此静默停摆：排一次 60s 后的重试，
                    // 让「自动恢复」对临时性故障仍然成立（连续失败仍受上面的限频约束）。
                    pending_restart = Some(now_epoch().saturating_add(60));
                    self.set_last_error(&e);
                }
            }
            // 复位交给 `_in_flight` 的 Drop（本轮结束即触发），不再手写 store(false)
        }
    }

    /// 三段式退出：HTTP /api/proxy/stop（skip_fallback=1，退出不挂兜底直连）→ 3s 超时 → 终止自己持有的进程树。
    /// 退出不挂兜底：兜底监听活不过随后的强杀，只会把未脱敏明文放出去 3 秒；
    /// 用户语义是「退出脱敏网关」，端口释放、客户端断连才是诚实行为。
    /// Windows 系统关机/注销（`SM_SHUTTINGDOWN`）走快速路径：跳过 1/2 步，直接原生终止进程树。
    fn shutdown(&self) {
        let owned = self
            .child
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|_| ()))
            .is_some();
        if !owned {
            return;
        }
        // 0) Windows 关机/注销快速路径：会话已在销毁（WM_ENDSESSION → RunEvent::Exit）。
        //    此时不能等 3 秒（拖慢关机、可能触发「此应用正在阻止关机」），也不能再调
        //    HTTP 优雅停或派生任何外部进程（issue #60：期间起 taskkill.exe 会因 DLL
        //    初始化失败弹 0xc0000142 错误框）。直接原生终止自己持有的进程树；会话结束
        //    本身也会回收其余进程，不存在明文泄漏窗口。
        if session_is_shutting_down() {
            if let Ok(mut child) = self.child.lock() {
                if let Some(process) = child.as_mut() {
                    kill_owned_child(process);
                }
                *child = None;
            }
            if let Ok(mut state) = self.state.lock() {
                state.pid = None;
                state.ready = false;
            }
            return;
        }
        // 1) 优雅停：带 token 调引擎 stop（stop_mode 语义 + env 还原）
        let _ = Self::http_stop_graceful();
        // 2) 等 3s 让引擎 shutdown() 收尾（写线程/env 还原）
        std::thread::sleep(Duration::from_secs(3));
        // 3) 强杀进程树（mitmdump 多代子进程）。只处理 child，不影响外部复用实例。
        if let Ok(mut child) = self.child.lock() {
            if let Some(process) = child.as_mut() {
                kill_owned_child(process);
            }
            *child = None;
        }
        if let Ok(mut state) = self.state.lock() {
            state.pid = None;
            state.ready = false;
        }
    }

    fn http_stop_graceful() -> Result<(), String> {
        let token = token_candidates()
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if token.is_empty() {
            return Err("token 为空，跳过优雅停".into());
        }
        let client = reqwest::blocking::Client::builder().no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|e| e.to_string())?;
        client
            .post(format!(
                "http://127.0.0.1:{}/api/proxy/stop?skip_fallback=1",
                engine_port()
            ))
            .header("X-Shield-Token", token)
            .send()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

// 全局 AppHandle：崩溃监控线程重拉引擎时使用（setup 时初始化）
static APP_HANDLE: OnceLock<AppHandle> = OnceLock::new();

// 托盘语言（zh / en）：前端把当前界面语言下发到这里，菜单文案随之切换。
// 为什么不让壳层自己读：语言只存在浏览器 `localStorage('dm-lang')`，Rust 侧看不到；
// 也不另建一条配置真值源 —— 那会出现「界面英文、托盘中文、配置里第三种」的多头。
static TRAY_LANG_EN: AtomicBool = AtomicBool::new(false);
// 最近一次代理运行状态：切换语言时要按它重算「启动/停止代理」，否则文案会翻错。
static TRAY_PROXY_RUNNING: AtomicBool = AtomicBool::new(false);

/// 托盘四段文案：显示窗口 / 启动代理 / 停止代理 / 退出。
fn tray_labels() -> [&'static str; 4] {
    if TRAY_LANG_EN.load(Ordering::Relaxed) {
        ["Show Window", "Start Proxy", "Stop Proxy", "Quit"]
    } else {
        ["显示窗口", "启动代理", "停止代理", "退出"]
    }
}

// 全局托盘菜单项引用：切换语言 / 代理状态时动态改写文案
#[cfg(not(target_os = "linux"))]
static TRAY_SHOW_ITEM: OnceLock<tauri::menu::MenuItem<tauri::Wry>> = OnceLock::new();
#[cfg(not(target_os = "linux"))]
static TRAY_TOGGLE_ITEM: OnceLock<tauri::menu::MenuItem<tauri::Wry>> = OnceLock::new();
#[cfg(not(target_os = "linux"))]
static TRAY_QUIT_ITEM: OnceLock<tauri::menu::MenuItem<tauri::Wry>> = OnceLock::new();

pub fn update_tray_proxy_text(running: bool) {
    TRAY_PROXY_RUNNING.store(running, Ordering::Relaxed);
    #[cfg(target_os = "linux")]
    linux_tray::update_proxy_text(running);
    #[cfg(not(target_os = "linux"))]
    if let Some(item) = TRAY_TOGGLE_ITEM.get() {
        let labels = tray_labels();
        let text = if running { labels[2] } else { labels[1] };
        let _ = item.set_text(text);
    }
}

fn app_handle() -> &'static AppHandle {
    APP_HANDLE.get().expect("AppHandle 未初始化")
}

/// 跨平台可写数据目录，必须与 panel.py `_default_data_root()` 完全一致：
/// Windows `%APPDATA%\Maskit` / macOS `~/Library/Application Support/Maskit`
/// / Linux `$XDG_DATA_HOME/maskit`（缺省 `~/.local/share/maskit`）。
/// 两侧不一致会让壳读不到引擎写的 proxy_token，表现为「引擎起来了但面板 401」。
fn data_root() -> Option<PathBuf> {
    // 与 panel.py 保持一致：测试/隔离运行可显式指定数据根目录。
    if let Ok(value) = std::env::var("LLM_SHIELD_DATA_DIR") {
        if !value.trim().is_empty() {
            return Some(PathBuf::from(value));
        }
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA")
            .ok()
            .filter(|a| !a.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs_home().map(|h| h.join("AppData").join("Roaming")))
            .map(|base| base.join("Maskit"))
    }
    #[cfg(target_os = "macos")]
    {
        dirs_home().map(|h| h.join("Library").join("Application Support").join("Maskit"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs_home().map(|h| h.join(".local").join("share")))
            .map(|b| b.join("maskit"))
    }
}

/// 更名前的数据目录（1.5.66 及以前）。迁移失败（跨盘/占用）时壳仍要能读到 token，
/// 所以候选路径里保留它作为回退，而不是直接假定迁移一定成功。
fn legacy_data_root() -> Option<PathBuf> {
    if let Ok(value) = std::env::var("LLM_SHIELD_DATA_DIR") {
        if !value.trim().is_empty() {
            // Legacy data lives beside the explicitly selected data root, matching the
            // normal platform migration layout without escaping the user-selected parent.
            if let Some(parent) = PathBuf::from(value).parent().map(PathBuf::from) {
                #[cfg(target_os = "windows")]
                return Some(parent.join("LLMShield"));
                #[cfg(target_os = "macos")]
                return Some(parent.join("LLMShield"));
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                return Some(parent.join("llmshield"));
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var("APPDATA")
            .ok()
            .filter(|a| !a.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs_home().map(|h| h.join("AppData").join("Roaming")))
            .map(|base| base.join("LLMShield"))
    }
    #[cfg(target_os = "macos")]
    {
        dirs_home().map(|h| h.join("Library").join("Application Support").join("LLMShield"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs_home().map(|h| h.join(".local").join("share")))
            .map(|base| base.join("llmshield"))
    }
}

fn dirs_home() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        std::env::var("USERPROFILE")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var("HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    }
}

/// proxy_token 候选路径：新数据目录 → 旧数据目录（迁移失败回退）→ 开发态项目根
fn token_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(root) = data_root() {
        paths.push(root.join("proxy_token"));
    }
    if let Some(root) = legacy_data_root() {
        paths.push(root.join("proxy_token"));
    }
    if let Ok(cwd) = std::env::current_dir() {
        paths.push(cwd.join("proxy_token"));
    }
    paths
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 引擎日志的轮转阈值：超过就把当前文件挪成 `.1`（覆盖上一份 `.1`）。
///
/// 引擎的 stdout/stderr 是以 append 打开的、自身不会轮转。托盘常驻 + 每次重启
/// 追加，长期运行会让 `engine-stdout.log` 涨到几百 MB —— 用户只会发现数据目录
/// 莫名变大，却不知道该删什么。只保留一份历史（`.1`）：崩溃现场要看的是最近
/// 这一次，再往前的历史没有排查价值，留着只是占盘。
const ENGINE_LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;

fn rotate_engine_log(path: &std::path::Path) {
    let too_big = std::fs::metadata(path)
        .map(|m| m.len() >= ENGINE_LOG_MAX_BYTES)
        .unwrap_or(false);
    if !too_big {
        return;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let rotated = path.with_file_name(format!("{name}.1"));
    let _ = std::fs::remove_file(&rotated); // 先删旧的 .1，否则 rename 在 Windows 上会失败
    let _ = std::fs::rename(path, &rotated);
}

/// 崩溃重启的限频判定（纯函数，便于单测）。
///
/// 返回 `None` = 现在可以重启；返回 `Some(ready_at)` = 已被限频，
/// `ready_at` 是**最早可以重试的时刻**（最早那次重启滑出 60s 窗口的瞬间）。
///
/// 抽成纯函数的原因：这段逻辑原先内联在 `crash_watchdog` 的循环里，配合
/// 「先清 child 再判限频」的顺序问题，会让崩溃自愈**永久静默失效**却零测试覆盖
/// （审计 P0）。决策与副作用（清 child / 拉进程）分开之后，限频行为可以单测。
fn restart_backoff_until(restarts: &[u64], now: u64) -> Option<u64> {
    let recent: Vec<u64> = restarts
        .iter()
        .copied()
        .filter(|t| now.saturating_sub(*t) < 60)
        .collect();
    if recent.len() < MAX_RESTARTS_PER_MIN as usize {
        return None;
    }
    // 最早一次滑出窗口即可重试；保证返回的是**未来**时刻，否则 pending 永远不到点。
    let ready_at = recent
        .iter()
        .copied()
        .min()
        .map(|t| t.saturating_add(60))
        .unwrap_or_else(|| now.saturating_add(60));
    Some(ready_at.max(now.saturating_add(1)))
}

/// 启动宽限判定（纯函数，便于单测）。
///
/// `started_at` 是本次 spawn 的时刻。引擎从 spawn 到 `/healthz` 可用之间要经过
/// PyInstaller 解压、import mitmproxy/onnxruntime、建库、Flask 绑定 —— 弱机上
/// 实测可超 10s，杀软全盘扫描时更久。
///
/// 这段窗口里 crash_watchdog 的假死探测必然全失败，而 `HANG_STRIKES(6) × 2s ≈ 12s`
/// 就会把**正在初始化**的引擎 taskkill 掉，比 `readiness_loop` 的 20s 预算还早 8s。
/// 两个超时没对齐时，慢机表现为「永远起不来 / 反复重启」（issue #41）。
/// 宽限期与 readiness 预算同值：20s 内只清零不判死，20s 后交给 watchdog 接管。
fn start_grace_active(started_at: Option<u64>, now: u64) -> bool {
    started_at
        .map(|t| now.saturating_sub(t) < READY_TIMEOUT_SECS)
        .unwrap_or(false)
}

/// 探测监听指定端口的 PID（复用已有引擎时用于状态展示）。
///
/// 这里只记录外部进程的 PID，不把它当成壳层拥有的 Child；退出和 watchdog 永远只
/// 终止 `child` 中自己拉起的进程。Unix 优先使用 lsof，精简 Linux 没有 lsof 时
/// 回退到 ss；两者都不存在则返回 None，不影响正常启动。
#[cfg(target_os = "windows")]
fn pid_listening_on_port(port: u16) -> Option<u32> {
    let out = no_window(&mut Command::new("netstat"))
        .args(["-ano", "-p", "TCP"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let needle = format!(":{} ", port);
    for line in txt.lines() {
        if line.contains("LISTENING") && line.contains(&needle) {
            // netstat 行格式：TCP 127.0.0.1:5801 0.0.0.0:0 LISTENING <PID>
            return line.split_whitespace().last().and_then(|s| s.parse().ok());
        }
    }
    None
}

#[cfg(unix)]
fn pid_listening_on_port(port: u16) -> Option<u32> {
    let spec = format!("-iTCP:{port}");
    if let Ok(out) = Command::new("lsof")
        .args(["-nP", &spec, "-sTCP:LISTEN", "-t"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if let Some(pid) = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(|line| line.trim().parse::<u32>().ok())
        {
            return Some(pid);
        }
    }

    let out = Command::new("ss")
        .args(["-ltnp"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let needle = format!(":{port}");
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if !line.contains(&needle) {
            continue;
        }
        if let Some(start) = line.find("pid=") {
            let pid_text = &line[start + 4..];
            if let Some(pid) = pid_text
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|s| s.parse::<u32>().ok())
            {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "windows", unix)))]
fn pid_listening_on_port(_port: u16) -> Option<u32> {
    None
}

/// 隐藏主窗口到托盘；Windows 额外隐藏底层 WebView，以触发
/// `ICoreWebView2Controller::SetIsVisible(false)` 让 Chromium 停止后台渲染与 GPU 合成。
/// macOS/Linux 上只藏原生窗口：单独隐藏内嵌 WebView 视图在 Dock/WM 直接唤醒窗口时可能出现白屏。
fn hide_to_tray(w: &tauri::WebviewWindow) {
    #[cfg(target_os = "windows")]
    {
        let webview: &tauri::Webview = w.as_ref();
        let _ = webview.hide();
    }
    let _ = w.hide();
    log::info!("window hidden to tray");
}

#[cfg(target_os = "windows")]
mod win32_placement {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct WinPoint {
        pub x: i32,
        pub y: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct WinRect {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct WindowPlacement {
        pub length: u32,
        pub flags: u32,
        pub show_cmd: u32,
        pub pt_min_position: WinPoint,
        pub pt_max_position: WinPoint,
        pub rc_normal_position: WinRect,
    }

    #[repr(C)]
    pub struct MonitorInfoW {
        pub cb_size: u32,
        pub rc_monitor: WinRect,
        pub rc_work: WinRect,
        pub dw_flags: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        pub fn GetWindowPlacement(hwnd: *mut c_void, wp: *mut WindowPlacement) -> i32;
        pub fn SetWindowPlacement(hwnd: *mut c_void, wp: *const WindowPlacement) -> i32;
        pub fn MonitorFromWindow(hwnd: *mut c_void, dw_flags: u32) -> *mut c_void;
        pub fn GetMonitorInfoW(hmon: *mut c_void, info: *mut MonitorInfoW) -> i32;
        pub fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
        pub fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
        pub fn IsIconic(hwnd: *mut c_void) -> i32;
    }

    pub const SW_SHOWNORMAL: u32 = 1;
    pub const SW_SHOWMAXIMIZED: u32 = 3;
    pub const MONITOR_DEFAULTTONEAREST: u32 = 2;
}

#[cfg(target_os = "windows")]
fn win32_force_show_window(w: &tauri::WebviewWindow) {
    use win32_placement::*;
    if let Ok(hwnd) = w.hwnd() {
        let raw = hwnd.0 as isize as *mut std::ffi::c_void;
        if !raw.is_null() {
            unsafe {
                let cmd = if w.is_maximized().unwrap_or(false) {
                    SW_SHOWMAXIMIZED as i32
                } else {
                    9 // SW_RESTORE
                };
                ShowWindow(raw, cmd);
                SetForegroundWindow(raw);
                if IsIconic(raw) != 0 {
                    ShowWindow(raw, cmd);
                    SetForegroundWindow(raw);
                }
            }
        }
    }
}

/// 把 WINDOWPLACEMENT.showCmd 永久写回正常显示(1)或最大化(3)，并保证 rcNormalPosition 健康。
/// 为什么必须写死 showCmd：tao 的 WindowFlags 任何 diff（包括 set_always_on_top、set_theme、
/// WebView2 初始化回调）末尾都会调用 ShowWindow(hwnd, SW_SHOW)。若 showCmd 残留为 2（最小化），
/// 这些后续的 SW_SHOW 会把窗口再次最小化到 (-18286,-18286) 屏幕外。
#[cfg(target_os = "windows")]
fn win32_normalize_placement(w: &tauri::WebviewWindow) {
    use win32_placement::*;
    if let Ok(hwnd) = w.hwnd() {
        let raw = hwnd.0 as isize as *mut std::ffi::c_void;
        if raw.is_null() {
            return;
        }
        unsafe {
            let mut wp = WindowPlacement {
                length: std::mem::size_of::<WindowPlacement>() as u32,
                flags: 0,
                show_cmd: SW_SHOWNORMAL,
                pt_min_position: WinPoint { x: 0, y: 0 },
                pt_max_position: WinPoint { x: 0, y: 0 },
                rc_normal_position: WinRect {
                    left: 0,
                    top: 0,
                    right: 1200,
                    bottom: 800,
                },
            };
            if GetWindowPlacement(raw, &mut wp) != 0 {
                let maxed = w.is_maximized().unwrap_or(false);
                wp.show_cmd = if maxed {
                    SW_SHOWMAXIMIZED
                } else {
                    SW_SHOWNORMAL
                };
                let r = wp.rc_normal_position;
                let rw = r.right - r.left;
                let rh = r.bottom - r.top;
                if rw < 400 || rh < 200 || r.left <= -10000 || r.top <= -10000 {
                    let work = monitor_work_rect(raw);
                    let avail_w = (work.right - work.left).max(800);
                    let avail_h = (work.bottom - work.top).max(600);
                    let nw = w
                        .inner_size()
                        .map(|s| s.width as i32)
                        .ok()
                        .filter(|v| *v >= 900)
                        .unwrap_or(1200)
                        .min(avail_w);
                    let nh = w
                        .inner_size()
                        .map(|s| s.height as i32)
                        .ok()
                        .filter(|v| *v >= 600)
                        .unwrap_or(800)
                        .min(avail_h);
                    let left = work.left + (avail_w - nw).max(0) / 2;
                    let top = work.top + (avail_h - nh).max(0) / 2;
                    wp.rc_normal_position = WinRect {
                        left,
                        top,
                        right: left + nw,
                        bottom: top + nh,
                    };
                }
                SetWindowPlacement(raw, &wp);
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn monitor_work_rect(raw: *mut std::ffi::c_void) -> win32_placement::WinRect {
    use win32_placement::*;
    unsafe {
        let mut mi = MonitorInfoW {
            cb_size: std::mem::size_of::<MonitorInfoW>() as u32,
            rc_monitor: WinRect::default(),
            rc_work: WinRect {
                left: 0,
                top: 0,
                right: 1920,
                bottom: 1040,
            },
            dw_flags: 0,
        };
        let hmon = MonitorFromWindow(raw, MONITOR_DEFAULTTONEAREST);
        if !hmon.is_null() && GetMonitorInfoW(hmon, &mut mi) != 0 {
            return mi.rc_work;
        }
        mi.rc_work
    }
}

/// 读取窗口的「还原后正常矩形」（最小化状态下也能拿到用户最小化前的真实尺寸与坐标）。
#[cfg(target_os = "windows")]
fn win32_normal_rect(w: &tauri::WebviewWindow) -> Option<(u32, u32, i32, i32)> {
    use win32_placement::*;
    let hwnd = w.hwnd().ok()?;
    let raw = hwnd.0 as isize as *mut std::ffi::c_void;
    if raw.is_null() {
        return None;
    }
    unsafe {
        let mut wp = WindowPlacement {
            length: std::mem::size_of::<WindowPlacement>() as u32,
            flags: 0,
            show_cmd: SW_SHOWNORMAL,
            pt_min_position: WinPoint { x: 0, y: 0 },
            pt_max_position: WinPoint { x: 0, y: 0 },
            rc_normal_position: WinRect {
                left: 0,
                top: 0,
                right: 1200,
                bottom: 800,
            },
        };
        if GetWindowPlacement(raw, &mut wp) == 0 {
            return None;
        }
        let r = wp.rc_normal_position;
        let rw = r.right - r.left;
        let rh = r.bottom - r.top;
        if rw >= 400 && rh >= 200 && r.left > -10000 && r.top > -10000 {
            Some((rw as u32, rh as u32, r.left, r.top))
        } else {
            None
        }
    }
}

/// 唤醒窗口并置顶。必须在主线程调用（外部请走 dispatch_show_and_focus），
/// 确保 tao 的 show/unminimize/set_focus/set_always_on_top 在主线程 inline 立即按序执行。
fn show_and_focus(w: &tauri::WebviewWindow) {
    // 顺序关键：先 show 再 unminimize。
    // 隐藏态 IsIconic=false，若先 unminimize，tao 认为无变化直接跳过，不清理 MINIMIZED 缓存位；
    // 先 show 后窗口按 placement 显示，若处于最小化则 IsIconic=true，随后 unminimize 立即触发
    // tao 的 SW_RESTORE + 清 WindowFlags::MINIMIZED + 去掉 WS_MINIMIZE 样式。
    let _ = w.show();
    let _ = w.unminimize();
    #[cfg(target_os = "windows")]
    {
        win32_normalize_placement(w);
        win32_force_show_window(w);
        let webview: &tauri::Webview = w.as_ref();
        let _ = webview.show();
        let bad_size = w
            .outer_size()
            .map(|s| s.width < 400 || s.height < 200)
            .unwrap_or(false);
        let bad_pos = w
            .outer_position()
            .map(|p| p.x <= -10000 || p.y <= -10000)
            .unwrap_or(false);
        if bad_size || bad_pos {
            let _ = w.set_size(tauri::Size::Logical(tauri::LogicalSize::new(1200.0, 800.0)));
            let _ = w.center();
            win32_normalize_placement(w);
            win32_force_show_window(w);
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(pos) = w.outer_position() {
            if pos.x <= -10000 || pos.y <= -10000 {
                let _ = w.center();
            }
        }
    }
    let _ = w.set_focus();
    let _ = w.set_always_on_top(true);
    let app_for_top = w.app_handle().clone();
    let app_for_top_cb = app_for_top.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(60));
        let _ = app_for_top.run_on_main_thread(move || {
            if let Some(cur) = app_for_top_cb.get_webview_window("main") {
                let _ = cur.set_always_on_top(false);
            }
        });
    });
    log::info!("window show_and_focus (visible={:?})", w.is_visible());
}

#[cfg(target_os = "windows")]
fn same_window_instance(cur: &tauri::WebviewWindow, other: &tauri::WebviewWindow) -> bool {
    match (cur.hwnd().ok(), other.hwnd().ok()) {
        (Some(h1), Some(h2)) => cur.label() == other.label() && h1 == h2,
        _ => false,
    }
}

#[cfg(not(target_os = "windows"))]
fn same_window_instance(cur: &tauri::WebviewWindow, other: &tauri::WebviewWindow) -> bool {
    cur.label() == other.label()
}

/// 把 show_and_focus 调度到窗口所属的 tao 主线程执行（已在主线程则直接同步执行）。
/// 不阻塞后台调用线程，避免任何死锁；排队期间窗口若已被销毁或替换则自动放弃过期任务。
fn dispatch_show_and_focus(app: &AppHandle, w: &tauri::WebviewWindow) {
    if std::thread::current().id() == *main_thread_id() {
        show_and_focus(w);
        return;
    }
    let w_clone = w.clone();
    let app_check = app.clone();
    if let Err(e) = app.run_on_main_thread(move || {
        if let Some(cur) = app_check.get_webview_window("main") {
            if same_window_instance(&cur, &w_clone) {
                show_and_focus(&cur);
            }
        }
    }) {
        log::error!("dispatch show_and_focus failed: {e}");
    }
}

// ========== 托盘闲置释放界面（隐藏超时销毁 WebView2，唤起时按需重建激活）==========
//
// 目标：Maskit 日常作为后台网关运行，用户点 X（或自定义标题栏关闭键）把窗口隐藏到托盘后，
// 如果持续隐藏超过设定分钟数（默认 10 分钟，可在设置页开关/调整），就把整个 WebView2 窗口
// 销毁以归还 Chromium 界面内存；当用户点击托盘图标、点托盘菜单「显示窗口」、再次双击桌面图标
// （单实例插件回调）或点 macOS Dock 图标时，统一经 `ensure_main_window` 重新创建并激活窗口。
//
// 三条安全红线：
// 1) **销毁绝不触发退出应用**：`WebviewWindow::destroy()` 不发送 `CloseRequested`，直接销毁；
//    同时 `.run()` 里拦截 `RunEvent::ExitRequested` 中 `code.is_none()` 的被动退出请求
//    （最后一个窗口关闭触发的默认行为），托盘网关与 Python 引擎永不因此退出；
//    只有托盘菜单「退出」（`app.exit(0)` → `code=Some(0)`）或更新重启才真正退出。
// 2) **重建配置不漂移**：重建使用 Tauri 已合并平台覆盖文件后的 `app.config().app.windows`
//    里的 `"main"` 配置（含 Windows `tauri.windows.conf.json` 的 `decorations:false` 无边框、
//    主题、背景色、最小尺寸等），再叠加用户上次关闭前的窗口尺寸/位置/最大化状态，
//    并做显示器坐标有效性检查（拔掉外接显示器后不会恢复到屏幕外看不见的位置）。
// 3) **草稿与页面不丢**：界面状态由前端写入 WebView2 磁盘持久化的 `localStorage`（不是进程
//    内存），销毁窗口不影响磁盘 profile；重建加载后前端自动恢复上次路由与未提交输入草稿。

fn last_hidden_at() -> &'static Mutex<Option<Instant>> {
    static SLOT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

/// (width, height, x, y, maximized)
type WindowGeom = (u32, u32, i32, i32, bool);

fn last_window_geom() -> &'static Mutex<Option<WindowGeom>> {
    static SLOT: OnceLock<Mutex<Option<WindowGeom>>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(None))
}

fn parse_ui_idle_prefs(value: &serde_json::Value) -> (bool, u64) {
    let enabled = value
        .get("ui_idle_release")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let minutes = value
        .get("ui_idle_release_minutes")
        .and_then(|v| v.as_u64())
        .unwrap_or(10)
        .clamp(1, 120);
    (enabled, minutes)
}

fn read_ui_idle_prefs() -> (bool, u64) {
    if let Some(root) = data_root() {
        if let Ok(text) = std::fs::read_to_string(root.join("config.json")) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                return parse_ui_idle_prefs(&val);
            }
        }
    }
    (true, 10)
}

fn should_release_hidden_window(
    enabled: bool,
    is_visible: bool,
    hidden_since: Option<Instant>,
    now: Instant,
    idle_minutes: u64,
) -> bool {
    if !enabled || is_visible {
        return false;
    }
    match hidden_since {
        Some(since) => now.saturating_duration_since(since) >= Duration::from_secs(idle_minutes * 60),
        None => false,
    }
}

fn position_on_any_monitor(w: &tauri::WebviewWindow, x: i32, y: i32) -> bool {
    let Ok(monitors) = w.available_monitors() else {
        return true;
    };
    if monitors.is_empty() {
        return true;
    }
    monitors.iter().any(|m| {
        let mx = m.position().x;
        let my = m.position().y;
        let mw = m.size().width as i32;
        let mh = m.size().height as i32;
        // 窗口左上角落在某块显示器可视范围内，且顶部不高于屏幕上沿（标题栏能拖得到）
        x >= mx - 200
            && x < mx + mw - 100
            && y >= my - 10
            && y < my + mh - 50
    })
}

fn build_main_window_sync(app: &AppHandle) -> Option<tauri::WebviewWindow> {
    // 防并发重复创建：若别的唤起线程已经建好，直接复用
    if let Some(w) = app.get_webview_window("main") {
        return Some(w);
    }
    let cfg = app
        .config()
        .app
        .windows
        .iter()
        .find(|c| c.label == "main")
        .cloned();
    let builder = match cfg {
        Some(ref c) => tauri::WebviewWindowBuilder::from_config(app, c).ok(),
        None => None,
    }
    .unwrap_or_else(|| {
        tauri::WebviewWindowBuilder::new(
            app,
            "main",
            tauri::WebviewUrl::App("index.html".into()),
        )
        .title("Data Maskit")
        .inner_size(1200.0, 800.0)
        .min_inner_size(900.0, 600.0)
        .resizable(true)
        .visible(false)
    });

    // 恢复上次销毁前的窗口尺寸/位置/最大化状态（统一使用物理像素，避免 HiDPI 150%/200% 屏每次重建放大 1.5~2 倍）。
    // 先克隆读取，仅在 build() 成功后消费；build 失败时保留历史几何供下次重试。
    let saved_geom = last_window_geom()
        .lock()
        .ok()
        .and_then(|slot| *slot);
    if let Some((gw, gh, gx, gy, maximized)) = saved_geom {
        match builder.build() {
            Ok(w) => {
                if let Ok(mut slot) = last_window_geom().lock() {
                    *slot = None;
                }
                if gw >= 400 && gh >= 200 {
                    let _ = w.set_size(tauri::Size::Physical(tauri::PhysicalSize::new(gw, gh)));
                }
                if gx > -10000 && gy > -10000 && position_on_any_monitor(&w, gx, gy) {
                    let _ = w.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(gx, gy)));
                } else {
                    let _ = w.center();
                }
                if maximized {
                    let _ = w.maximize();
                }
                return Some(w);
            }
            Err(e) => {
                log::error!("recreate main window failed: {e}");
                return None;
            }
        }
    }

    match builder.build() {
        Ok(w) => Some(w),
        Err(e) => {
            log::error!("recreate main window failed: {e}");
            None
        }
    }
}

fn main_thread_id() -> &'static std::thread::ThreadId {
    static ID: OnceLock<std::thread::ThreadId> = OnceLock::new();
    ID.get_or_init(|| std::thread::current().id()) // 首次调用兜底（正常路径在 setup 主线程预热）
}

/// 所有唤起主界面的入口统一走这里：窗口存在则显示激活，已被闲置释放则在主线程按需重建。
fn ensure_main_window(app: &AppHandle) {
    if let Ok(mut slot) = last_hidden_at().lock() {
        *slot = None;
    }
    if let Some(w) = app.get_webview_window("main") {
        dispatch_show_and_focus(app, &w);
        return;
    }

    // 防主线程自等死锁：托盘左键、单实例回调本身可能就在主线程触发。若当前已在主线程，
    // 直接同步构建，绝不 run_on_main_thread 后再阻塞等待 channel（否则主线程卡到超时）。
    if std::thread::current().id() == *main_thread_id() {
        if let Some(w) = build_main_window_sync(app) {
            dispatch_show_and_focus(app, &w);
        } else {
            log::error!("main window recreate on main thread returned None");
        }
        return;
    }

    // 跨主线程/子线程调用安全投递：窗口重建与显示激活全部放在同一个主线程任务里按序执行。
    // 这样 w.show()/unminimize()/SetWindowPlacement() 在 builder.build() 完成后立即 inline 执行，
    // 不会与后台线程产生时序竞态。
    let handle = app.clone();
    if let Err(e) = app.run_on_main_thread(move || {
        if let Some(w) = build_main_window_sync(&handle) {
            show_and_focus(&w);
        } else {
            log::error!("main window recreate on scheduled main thread returned None");
        }
    }) {
        log::error!("schedule recreate main window failed: {e}");
    }
}

fn ui_idle_reaper_loop(app: AppHandle) {
    loop {
        std::thread::sleep(Duration::from_secs(15));
        // 先检查窗口存在且不可见，避免窗口已销毁或正可见时每 15s 无意义读盘解析 config.json。
        let w = match app.get_webview_window("main") {
            Some(w) => w,
            None => {
                if let Ok(mut slot) = last_hidden_at().lock() {
                    *slot = None;
                }
                continue;
            }
        };
        let visible = w.is_visible().unwrap_or(true);
        if visible {
            if let Ok(mut slot) = last_hidden_at().lock() {
                *slot = None;
            }
            continue;
        }
        let (enabled, minutes) = read_ui_idle_prefs();
        if !enabled {
            if let Ok(mut slot) = last_hidden_at().lock() {
                *slot = None;
            }
            continue;
        }

        let now = Instant::now();
        let due = match last_hidden_at().lock() {
            Ok(mut slot) => {
                let since = slot.get_or_insert(now);
                should_release_hidden_window(true, false, Some(*since), now, minutes)
            }
            Err(_) => false,
        };
        if !due {
            continue;
        }
        // 临界复核：即将销毁前窗口可能刚被用户点开，再查一次可见性，绝不误关可见窗口
        if w.is_visible().unwrap_or(true) {
            if let Ok(mut slot) = last_hidden_at().lock() {
                *slot = None;
            }
            continue;
        }

        let maximized = w.is_maximized().unwrap_or(false);
        #[cfg(target_os = "windows")]
        let mut recorded = false;
        #[cfg(not(target_os = "windows"))]
        let recorded = false;
        #[cfg(target_os = "windows")]
        {
            // 若窗口当前处于最小化（用户最小化后又点 X 隐藏），outer_size/outer_position
            // 会是 (-18286,-18286,158x21)，必须用 WINDOWPLACEMENT.rcNormalPosition 保存还原尺寸。
            if let Some((nw, nh, nx, ny)) = win32_normal_rect(&w) {
                if let Ok(mut gs) = last_window_geom().lock() {
                    *gs = Some((nw, nh, nx, ny, maximized));
                    recorded = true;
                }
            }
        }
        if !recorded {
            if maximized {
                // 非 Windows 平台最大化时 outer_size/outer_position 是全屏矩形，不覆盖既有还原尺寸。
                if let Ok(mut gs) = last_window_geom().lock() {
                    let prev = gs.unwrap_or((1200, 800, 100, 100, true));
                    *gs = Some((prev.0, prev.1, prev.2, prev.3, true));
                }
            } else if let (Ok(sz), Ok(pos)) = (w.outer_size(), w.outer_position()) {
                if sz.width >= 400 && sz.height >= 200 && pos.x > -10000 && pos.y > -10000 {
                    if let Ok(mut gs) = last_window_geom().lock() {
                        *gs = Some((sz.width, sz.height, pos.x, pos.y, false));
                    }
                }
            }
        }
        let app_main = app.clone();
        let app_for_task = app_main.clone();
        let res = app_main.run_on_main_thread(move || {
            // 在真正销毁前最后一次确认窗口仍是隐藏状态
            if let Some(cur) = app_for_task.get_webview_window("main") {
                if !cur.is_visible().unwrap_or(true) {
                    log::info!(
                        "main window hidden over {}min; destroying WebView2 to free UI memory",
                        minutes
                    );
                    // destroy() 不发送 CloseRequested，不会被关窗拦截逻辑改回 hide()
                    let _ = cur.destroy();
                } else if let Ok(mut slot) = last_hidden_at().lock() {
                    *slot = None;
                }
            }
        });
        if res.is_err() {
            log::error!("failed to schedule idle window destroy on main thread");
        }
    }
}

// 所有平台的托盘菜单共用动作；Linux 的 D-Bus 回调也走这里。
fn handle_tray_menu_event(app: &AppHandle, id: &str) {
    match id {
        "show" => {
            ensure_main_window(app);
        }
        "toggle" => {
            // 必须另开线程：菜单回调跑在主线程，这里要发两个阻塞 HTTP
            // （查状态 + 启停），而 start_proxy 拉 mitmdump 可能好几秒——
            // 在主线程里等于把托盘和窗口一起冻住
            std::thread::spawn(|| {
                let token = token_candidates()
                    .iter()
                    .find_map(|p| std::fs::read_to_string(p).ok())
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                let base = format!("http://127.0.0.1:{}", engine_port());
                if let Ok(client) = reqwest::blocking::Client::builder().no_proxy()
                    .timeout(Duration::from_secs(5))
                    .build()
                {
                    let running = client
                        .get(format!("{base}/api/status"))
                        .header("X-Shield-Token", &token)
                        .send()
                        .ok()
                        .and_then(|r| r.json::<serde_json::Value>().ok())
                        .and_then(|v| v.get("proxy_running").cloned())
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let path = if running { "stop" } else { "start" };
                    // /api/proxy/* 业务失败也回 HTTP 200（body 带 ok:false），401/403
                    // 同样只算「传输完成」。只看传输层会把「没起来」显示成「运行中」
                    // ——窗口隐藏时前端轮询已停，这个错状态会一直留到用户下一次点击。
                    let action_ok = client
                        .post(format!("{base}/api/proxy/{path}"))
                        .header("X-Shield-Token", &token)
                        .send()
                        .ok()
                        .and_then(|r| r.json::<serde_json::Value>().ok())
                        .and_then(|v| v.get("ok").and_then(|v| v.as_bool()))
                        .unwrap_or(false);
                    if action_ok {
                        update_tray_proxy_text(!running);
                    }
                }
            });
        }
        "quit" => {
            // 三段式退出（Exit 事件统一处理）
            app.exit(0);
        }
        _ => {}
    }
}

// ========== Tauri Commands ==========

/// 系统代理地址（更新下载用）。
///
/// 为什么必须显式传而不是靠 reqwest 自动探测：实测（2026-08-17）同一个包
/// 直连 171 KB/s、走本机代理 2.21 MB/s，**差 13 倍**，而用户的
/// `ProxyEnable=1 / ProxyServer=127.0.0.1:7890` 明明设着，updater 却在直连。
///
/// 原因是这条链路的地理位置：安装包由 Cloudflare 边缘缓存（实测 cf-cache-status: HIT），
/// 但免费版 CF 不用中国境内 PoP，边缘节点是东京（CF-RAY 后缀 NRT）。
/// 每次下载都要跨一次国际线路，而本机代理恰好能绕开那段拥塞。
///
/// 交给代理还有一层好处：**由代理自己的规则决定走不走**。
/// 我们不替用户判断哪个域名该代理——他的规则集比我们清楚。
///
/// 顺序：环境变量（跨平台通用）→ Windows 注册表（图形界面设的代理只写这里，
/// 不会进环境变量，这正是自动探测漏掉它的那一格）。
fn system_proxy_url() -> Option<String> {
    for key in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(normalize_proxy_url(&v));
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        let key = r#"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"#;
        let enabled = no_window(&mut Command::new("reg"))
            .args(["query", key, "/v", "ProxyEnable"])
            .output()
            .ok()?;
        // 值形如 `ProxyEnable    REG_DWORD    0x1`。只认 0x1，0x0 表示用户关了代理。
        let text = String::from_utf8_lossy(&enabled.stdout);
        if !text.contains("0x1") {
            return None;
        }
        let server = no_window(&mut Command::new("reg"))
            .args(["query", key, "/v", "ProxyServer"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&server.stdout);
        // `ProxyServer    REG_SZ    127.0.0.1:7890`，也可能是
        // `http=host:port;https=host:port` 的分协议写法，取 https= 那段优先。
        let raw = text
            .lines()
            .find(|l| l.contains("ProxyServer"))
            .and_then(|l| l.split_whitespace().last())?
            .trim()
            .to_string();
        if raw.is_empty() {
            return None;
        }
        let picked = if raw.contains('=') {
            raw.split(';')
                .find_map(|p| p.strip_prefix("https="))
                .or_else(|| raw.split(';').find_map(|p| p.strip_prefix("http=")))
                .map(|s| s.to_string())?
        } else {
            raw
        };
        return Some(normalize_proxy_url(&picked));
    }
    #[cfg(not(target_os = "windows"))]
    None
}

/// 注册表里的代理是裸 `host:port`，reqwest::Proxy 要求带 scheme。
fn normalize_proxy_url(raw: &str) -> String {
    if raw.contains("://") {
        raw.to_string()
    } else {
        format!("http://{raw}")
    }
}

/// 给 updater 挂上系统代理。check 和 install 两条路径都要挂——
/// 只挂一条会出现「检查很快、下载很慢」这种更难归因的状态。
///
/// timeout 分两档（2026-11-01 v0.14.0 用户实测踩坑）：
/// - check 12s：latest.json 只有几 KB，断网/被墙时快速失败，不打断用户；
/// - install 15 分钟：插件的 timeout 同时作用于「查 latest.json」和「下载安装包」
///   两个请求（reqwest ClientBuilder::timeout 是**含响应体读取的总超时**），
///   安装包 ~130MB，12s 意味着必须全程 ≥11MB/s 才下得完——代理节点稍慢就是
///   「浏览器手动下载能成功、应用内更新必失败」。下载路径的 TCP 连接仍保持
///   15s 快速失败（configure_client 在插件设置完 timeout 之后执行，只补连接超时，
///   不覆盖总超时）。
fn updater_with_proxy(
    app: &AppHandle,
    for_download: bool,
    manifest_url: Option<&str>,
) -> Result<tauri_plugin_updater::Updater, String> {
    use tauri_plugin_updater::UpdaterExt;
    let timeout = if for_download {
        Duration::from_secs(900)
    } else {
        Duration::from_secs(12)
    };
    let mut builder = app.updater_builder().timeout(timeout);
    // Beta 清单地址由引擎侧 `/api/update/check?include_beta=1` 给出
    // （`releases/download/<tag>/beta.json`）。在这里覆盖 endpoint，而不是
    // 改 tauri.conf.json：正式版端点必须恒为 `releases/latest/download/latest.json`，
    // 那是 `releases/latest` 永远只指向稳定版的保证；把 Beta 写进构建期配置会让
    // 打包出来的正式客户端永久指向 Beta 源。
    if let Some(raw) = manifest_url.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = validate_update_manifest_url(raw)?;
        builder = builder
            .endpoints(vec![parsed])
            .map_err(|e| format!("更新清单地址不被接受: {e}"))?;
    }
    if for_download {
        builder = builder
            .configure_client(|c| c.connect_timeout(Duration::from_secs(15)));
    }
    if let Some(p) = system_proxy_url() {
        match url::Url::parse(&p) {
            Ok(u) => builder = builder.proxy(u),
            Err(e) => log::warn!("[updater] 系统代理地址无法解析，改直连: {p} ({e})"),
        }
    }
    builder.build().map_err(|e| format!("更新器未配置: {e}"))
}

/// 允许作为更新清单来源的仓库前缀（本项目官方发布地址）。
const UPDATE_MANIFEST_REPO_PREFIX: &str = "https://github.com/xiaYuTian11/maskit/releases/download/";

/// 校验更新清单地址：必须是官方 GitHub Release 下载路径下、与 tag 通道自洽的清单。
///
/// 为什么必须白名单而不是「能解析成 URL 就放行」：清单里带着**安装包下载地址与
/// 签名**，签名虽然仍由 `tauri.conf.json` 的 pubkey 校验，但把 endpoint 指向任意
/// 主机等于允许前端（或被注入的页面脚本）把更新器引向第三方清单——最坏情况是
/// 拿到一个签名无法验证、却诱导用户下载的地址，或者把请求打到内网主机。
/// 所以只接受 `https://github.com/<官方仓库>/releases/download/<tag>/<manifest>`：
/// 协议固定 https、主机与仓库路径固定、单 tag、无 query/fragment。
///
/// 文件名必须与 tag 通道自洽（**不是**只认 beta.json）：
///  - 预发布 tag（含 `-`）→ `beta.json`；
///  - 正式 tag → `latest.json`。
///
/// 为什么正式版也要允许走这条路：Beta 通道的候选集里可能选出一个**更高的正式版**
/// （例如用户停在 0.22.1，最新预发布是 0.23.0-beta.1 而同时存在正式版 0.23.0）。
/// 引擎此时返回 `/<tag>/latest.json`，把它固定到用户看到的那一个 tag 上比回落到
/// `releases/latest` 更准确（`releases/latest` 按发布时间取，不保证是 SemVer 最大）。
/// 反过来，若允许预发布 tag 指向 latest.json，就等于让预发布清单混入正式通道
/// ——那正是发版侧 fail-closed 要拦的事，这里同样拒绝。
fn validate_update_manifest_url(raw: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("更新清单地址非法: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("更新清单地址必须是 https".to_string());
    }
    // tail 形如 `<tag>/<manifest>`；拒绝 `../`、查询串与多重路径。
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("更新清单地址不允许携带查询串或锚点".to_string());
    }
    let text = parsed.as_str();
    let Some(tail) = text.strip_prefix(UPDATE_MANIFEST_REPO_PREFIX) else {
        return Err("更新清单地址不在官方发布路径下".to_string());
    };
    let mut parts = tail.split('/');
    let tag = parts.next().unwrap_or("");
    let file = parts.next().unwrap_or("");
    if parts.next().is_some()
        || tag.is_empty()
        || tag.contains("..")
        || tag.starts_with('.')
    {
        return Err("更新清单地址必须是 <tag>/<manifest>".to_string());
    }
    let expected = if is_prerelease_version(tag) {
        "beta.json"
    } else {
        "latest.json"
    };
    if file != expected {
        return Err(format!(
            "更新清单与版本通道不匹配：{tag} 只能使用 {expected}"
        ));
    }
    Ok(parsed)
}

/// 版本号归一化：只剥 tag 形态的前导 `v`（`v0.23.0-beta.1` → `0.23.0-beta.1`）。
fn normalize_update_version(raw: &str) -> String {
    raw.trim().trim_start_matches(['v', 'V']).to_string()
}

/// 是否预发布：与发版侧口径一致（版本串里出现 `-` 即预发布）。
/// 同时用于判定清单文件名（预发布 `beta.json` / 正式 `latest.json`）。
///
/// 用字符串判据而不是引入 `semver` 依赖：项目里三处发版判定
/// （`release.yml` 的 `is_prerelease`、docker `latest` 别名、`docker-publish.yml`）
/// 都是「tag 含 `-`」，这里保持同一口径才不会出现「发版算 Beta、客户端算正式」。
fn is_prerelease_version(version: &str) -> bool {
    version.contains('-')
}

/// 检查更新：命中 tauri.conf.json 的 plugins.updater.endpoints（签名由 pubkey 校验）
///
/// 返回给前端的字段刻意做成「无更新也是成功」而不是报错——检查更新失败（断网、
/// 服务器挂了）不能变成打断用户的错误弹窗，UI 按 `ok` 决定要不要提示。
#[tauri::command]
async fn check_update(
    app: AppHandle,
    manifest_url: Option<String>,
) -> Result<serde_json::Value, String> {
    let updater = updater_with_proxy(&app, false, manifest_url.as_deref())?;
    match updater.check().await {
        Ok(Some(update)) => {
            let version = normalize_update_version(&update.version);
            let current = normalize_update_version(&update.current_version);
            Ok(serde_json::json!({
                "ok": true,
                "has_update": true,
                "version": version,
                "current_version": current,
                "notes": update.body,
                "pub_date": update.date.map(|d| d.to_string()),
                "prerelease": is_prerelease_version(&version),
            }))
        }
        Ok(None) => Ok(serde_json::json!({"ok": true, "has_update": false})),
        Err(e) => Ok(serde_json::json!({"ok": false, "has_update": false, "error": e.to_string()})),
    }
}

fn parse_replace_pid<I, S>(args: I) -> Option<u32>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg.as_ref() == "--replace-pid" {
            return iter.next().and_then(|v| v.as_ref().to_str()?.trim().parse::<u32>().ok());
        }
    }
    None
}

fn build_restart_args<I, S>(args: I, current_pid: u32) -> Vec<std::ffi::OsString>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut out = Vec::new();
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if s == "--minimized" {
            continue;
        }
        if s == "--replace-pid" {
            let _ = iter.next();
            continue;
        }
        out.push(s.to_os_string());
    }
    out.push(std::ffi::OsString::from("--replace-pid"));
    out.push(std::ffi::OsString::from(current_pid.to_string()));
    out
}

#[cfg(target_os = "windows")]
fn wait_for_pid_exit(pid: u32, timeout: Duration) {
    use std::ffi::c_void;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn CloseHandle(object: *mut c_void) -> i32;
    }
    unsafe {
        let hp = OpenProcess(SYNCHRONIZE, 0, pid);
        if !hp.is_null() {
            let _ = WaitForSingleObject(hp, timeout.as_millis().min(u32::MAX as u128) as u32);
            CloseHandle(hp);
        }
    }
}

#[cfg(target_os = "windows")]
fn windows_single_instance_precheck() {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const WMCOPYDATA_SINGLE_INSTANCE_DATA: usize = 1542;
    const SMTO_ABORTIFHUNG: u32 = 0x0002;
    const SMTO_BLOCK: u32 = 0x0001;
    const SW_RESTORE: i32 = 9;

    #[repr(C)]
    struct CopyDataStruct {
        dw_data: usize,
        cb_data: u32,
        lp_data: *const c_void,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenMutexW(desired_access: u32, inherit_handle: i32, name: *const u16) -> *mut c_void;
        fn CloseHandle(object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }
    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> *mut c_void;
        fn SendMessageTimeoutW(
            hwnd: *mut c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
            flags: u32,
            timeout: u32,
            result: *mut usize,
        ) -> isize;
        fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    }

    const WM_COPYDATA: u32 = 0x004A;
    let wide = |s: &str| -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };
    let mutex_name = wide("com.maskit.app-sim");
    let class_name = wide("com.maskit.app-sic");
    let window_name = wide("com.maskit.app-siw");
    let main_title = wide("Data Maskit");

    let probe_mutex = || -> (bool, bool) {
        unsafe {
            let h = OpenMutexW(SYNCHRONIZE, 0, mutex_name.as_ptr());
            if !h.is_null() {
                CloseHandle(h);
                return (true, false);
            }
            (GetLastError() == ERROR_ACCESS_DENIED, true)
        }
    };

    let (exists, _) = probe_mutex();
    if !exists {
        return;
    }

    let cwd = std::env::current_dir().unwrap_or_default();
    let cwd_str = cwd.to_str().unwrap_or_default();
    let args = std::env::args().collect::<Vec<String>>().join("|");
    let payload = format!("{cwd_str}|{args}\0");
    let bytes = payload.as_bytes();
    let cds = CopyDataStruct {
        dw_data: WMCOPYDATA_SINGLE_INSTANCE_DATA,
        cb_data: bytes.len() as u32,
        lp_data: bytes.as_ptr() as *const c_void,
    };

    // 重试等待最多 2.5s：覆盖首实例尚未建好通信窗或更新重启正在释放锁的窗口期。
    for _ in 0..25 {
        let (still_exists, _) = probe_mutex();
        if !still_exists {
            return;
        }
        let hwnd = unsafe { FindWindowW(class_name.as_ptr(), window_name.as_ptr()) };
        if !hwnd.is_null() {
            let mut result: usize = 0;
            let sent = unsafe {
                SendMessageTimeoutW(
                    hwnd,
                    WM_COPYDATA,
                    0,
                    &cds as *const CopyDataStruct as isize,
                    SMTO_ABORTIFHUNG | SMTO_BLOCK,
                    3000,
                    &mut result,
                )
            };
            if sent != 0 {
                std::process::exit(0);
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 互斥锁仍在但找不到 single-instance 通信窗（或对方消息循环阻塞）时，
    // 尝试直接唤醒已有主窗口并退出，绝不继续往下建第二份 WebView2 造成后台卡死。
    let (still_exists, _) = probe_mutex();
    if !still_exists {
        return;
    }
    let main_hwnd = unsafe { FindWindowW(std::ptr::null(), main_title.as_ptr()) };
    if !main_hwnd.is_null() {
        unsafe {
            ShowWindow(main_hwnd, SW_RESTORE);
            SetForegroundWindow(main_hwnd);
        }
    }
    std::process::exit(0);
}

/// 更新完成后重启应用，剥掉 --minimized 参数，确保新进程窗口正常显示。
///
/// `app.restart()` 会把原命令行参数原样传给新进程。若当前实例是开机自启
/// （带 --minimized）启动的，更新后新进程 setup 里检测到 --minimized 会 hide
/// 窗口——用户刚更新完就看不到窗口，以为程序没起来。这里自己 spawn 新进程
/// 并传入 `--replace-pid <pid>` 等候旧进程释放单实例锁，避免新旧进程撞锁失窗。
fn restart_after_update(app: &AppHandle) -> ! {
    use std::process::{exit, Command};
    let exe = std::env::current_exe().unwrap_or_else(|_| {
        tauri::process::current_binary(&app.env()).unwrap_or_else(|_| {
            // 最后兜底：拿不到路径就退回 app.restart()，至少保证重启
            app.restart();
        })
    });
    let args = build_restart_args(std::env::args_os().skip(1), std::process::id());
    if let Err(e) = Command::new(&exe).args(&args).spawn() {
        log::error!("更新后重启失败: {e}");
        // 兜底：spawn 失败时退回 app.restart()（至少保证重启，即便窗口会隐藏）
        app.restart();
    }
    exit(0);
}

/// 下载并安装更新，完成后重启应用。
///
/// 进度经 `update://progress` 事件推给前端（started/progress/finished），
/// 否则大包下载期间界面完全没有反馈，用户会以为卡死然后强杀——
/// 强杀发生在 NSIS 替换文件的窗口期就会装坏。
#[tauri::command]
async fn install_update(
    app: AppHandle,
    expected_version: Option<String>,
    manifest_url: Option<String>,
) -> Result<serde_json::Value, String> {
    use tauri::Emitter;
    let updater = updater_with_proxy(&app, true, manifest_url.as_deref())?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("检查更新失败: {e}"))?
        .ok_or_else(|| "当前已是最新版本".to_string())?;

    let version = update.version.clone();
    // 安装必须绑定「用户看到并点下确认的那个版本」，因此 expected_version 必填。
    // 检查与安装之间隔着一次网络往返（用户可能隔了几分钟才点），期间源上的清单
    // 可能已经变了；若不核对，用户点的是 v0.23.0-beta.1，实际装上的可能是另一个
    // 版本——升级/降级都会变成「没被告知就换了版本」。这里直接拒绝而不是静默改装，
    // 让前端重新检查。做成必填而不是 Option：漏传就等于放弃这道校验，而漏传是
    // 最容易被后续改动引入的回归（新增调用方时不会报错）。
    let expected = normalize_update_version(expected_version.as_deref().unwrap_or(""));
    if expected.is_empty() {
        return Err("缺少待安装版本号，请重新检查更新".to_string());
    }
    if normalize_update_version(&version) != expected {
        return Err(format!(
            "更新源版本已变化（期望 {expected}，实际 {}），请重新检查更新",
            normalize_update_version(&version)
        ));
    }
    let mut downloaded: u64 = 0;
    let _ = app.emit(
        "update://progress",
        serde_json::json!({"event": "started", "version": version}),
    );
    // 写入更新标记文件：NSIS 安装完启动新进程时，新进程 setup 会读取该标记，
    // 强制显示并置顶窗口，无视旧进程透传给 NSIS 的 --minimized 参数
    if let Some(root) = data_root() {
        let flag_path = root.join(".just_updated");
        let _ = std::fs::write(&flag_path, b"1");
    }

    // 引擎必须在 NSIS 开始覆盖文件之前退出，否则 MaskitEngine.exe / *.pyd 被占用装不上。
    // 关键是时机：download_and_install 在 Windows 上会拉起 NSIS 然后让本进程退出，
    // 排在它后面的停机代码根本执行不到（实测确认）。第二个回调是「下载完成、
    // 即将安装」的钩子，这里才是唯一还能停引擎的地方。
    // 走 manager.shutdown() 而不是 taskkill：只杀自己拉起的那棵进程树。
    let engine_for_install = app.try_state::<Arc<EngineManager>>().map(|s| s.inner().clone());
    update
        .download_and_install(
            |chunk, total| {
                downloaded += chunk as u64;
                let _ = app.emit(
                    "update://progress",
                    serde_json::json!({
                        "event": "progress",
                        "downloaded": downloaded,
                        "total": total,
                    }),
                );
            },
            || {
                if let Some(root) = data_root() {
                    let _ = std::fs::write(root.join(".just_updated"), b"1");
                }
                if let Some(m) = &engine_for_install {
                    m.shutdown();
                }
                let _ = app.emit(
                    "update://progress",
                    serde_json::json!({"event": "finished"}),
                );
            },
        )
        .await
        .map_err(|e| format!("下载/安装更新失败: {e}"))?;

    // 兜底：万一本进程没被 NSIS 结束（非 Windows 或安装器行为变化），再停一次。
    // shutdown 幂等，重复调用无副作用。
    if let Some(manager) = app.try_state::<Arc<EngineManager>>() {
        manager.shutdown();
    }
    // 更新重启后窗口必须显示出来，不能沿用原启动参数里的 --minimized。
    restart_after_update(&app);
}

/// 读取引擎 token（dev/prod 双路径探测，§12.5）
/// 时序竞态防护：引擎每次启动生成新 token 并写入文件（app.run 之前），
/// 壳启动早于引擎就绪时读到的旧 token 会导致全部 403——因此等待
/// 引擎端口就绪后再读（就绪 = token 已写入，实测竞态修复 2026-08-12）。
/// async：避免同步阻塞 Tauri 主线程 25s（曾冻结 UI）
#[tauri::command]
async fn get_shield_token() -> Result<String, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(READY_TIMEOUT_SECS + 5);
    loop {
        // **先读文件，再看端口**（2026-11-02 修）。
        //
        // 原实现要求 `port_ready()` 为真才读 token，于是引擎重启期间
        // （升级 / 崩溃自愈 / 手动重启）端口短暂不可用时这个命令会一直等到超时，
        // 超时后返回**空字符串**；而前端 shield-fetch 的重试判据是 `if (fresh)`，
        // 空串为假 → 不重试、静默继续用旧 token → 此后所有 /api/* 全部 401
        // （实测日志：连续 8 条 `reason=invalid_token`，UI 一片空白）。
        //
        // token 文件是引擎**先写**的（启动时立刻落盘），端口就绪在后。所以
        // 读到文件就足以返回——它比端口状态更早可用，也更准确。
        // 端口检查仍保留：它在下面决定「还要不要继续等」（文件不存在时才需要）。
        if let Some(t) = token_candidates()
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return Ok(t);
        }
        // 文件还没有：等引擎写出来。这里刻意用 port_ready() 而非 panel_alive()，
        // panel_alive 走 reqwest::blocking，而本函数是 async 命令、跑在 tokio
        // 运行时线程上 —— reqwest::blocking 在 async 运行时会 panic。
        if std::time::Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(String::new())
}

/// 引擎状态（就绪/pid/自动恢复时间戳）
#[tauri::command]
fn engine_state(manager: tauri::State<'_, Arc<EngineManager>>) -> Result<EngineState, String> {
    manager
        .state
        .lock()
        .map(|s| s.clone())
        .map_err(|e| e.to_string())
}

/// 开机自启注册表值名。更名后必须换：旧值 "LLMShield" 指向旧安装路径的 exe，
/// 卸载旧版后仍留在 Run 键里 → 每次开机弹「找不到文件」。
#[cfg(target_os = "windows")]
const AUTOSTART_VALUE: &str = "Maskit";
/// 更名前的自启值名，用于开关自启时顺手清理残留
#[cfg(target_os = "windows")]
const AUTOSTART_VALUE_LEGACY: &str = "LLMShield";

/// 自启自愈：把 Run 项修正到**当前这个** exe，但不抢别人的。
///
/// 修的是一类必然复发的故障：Run 项里存的是**绝对路径**，而 exe 的位置会变——
/// 改名（llm-shield.exe → Maskit.exe）、换安装目录、开发机上曾指向构建树。
/// 路径一旦过期，开机拉起的要么是旧程序、要么直接报找不到文件，
/// 而用户完全无从察觉：面板照样显示「自启已开启」，因为 Run 键里确实有项。
///
/// 实测 2026-08-17：值名 `LLMShield` 指向 `...\target\release\llm-shield.exe`
/// （构建残留，文件还在所以旧的清理逻辑故意不删），新值名 `Maskit` 从未写入。
/// 开机拉起的是几天前的构建产物，装好的 0.1.x 反而没启动。
///
/// 判据（按值名分两套，因为两者的歧义程度不同）：
///
/// - **旧值名 `LLMShield`**：无条件迁移到当前 exe 再删掉它。
///   它是更名前的产品名，不可能有第二个「正在使用中的」程序用这个名字，
///   所以不存在抢别人的问题。这也是上面那个实测故障唯一能被修好的分支——
///   它指向的文件**是存在的**，任何「只在目标缺失时才动」的规则都救不了它。
///
/// - **新值名 `Maskit`**：只在「指向的 exe 已不存在」或「指向的就是自己」时才写。
///   否则说明另一份**装得好好的**副本占着自启，不该被顺手抢走：
///   `heal_autostart` 每次启动都跑，没有这道限制的话，跑一次便携版/测试副本
///   就会把开机自启永久改到那份上，而用户完全不知道（2026-08-17 评审提出）。
///   正常升级不受影响：NSIS 原地覆盖，路径不变，走「指向的就是自己」这一格。
///
/// 用 winreg 直接读值，不再 `reg query` 拿 stdout：
/// `reg` 在中文 Windows 上输出 GBK，按 UTF-8 解会把中文安装路径解坏，
/// 而这里要拿路径做比对，解坏了就会做出错误判断。winreg 走的是宽字符 API，没这问题。
#[cfg(target_os = "windows")]
fn heal_autostart() {
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
    use winreg::RegKey;

    let sub = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let Ok(run) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(sub, KEY_READ | KEY_SET_VALUE)
    else {
        return;
    };
    let legacy: Option<String> = run.get_value(AUTOSTART_VALUE_LEGACY).ok();
    let current: Option<String> = run.get_value(AUTOSTART_VALUE).ok();

    // 检查 config.json 中的自启配置，支持卸载重装后的自愈
    let config_autostart = data_root()
        .and_then(|r| std::fs::read_to_string(r.join("config.json")).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("autostart").and_then(|b| b.as_bool()))
        .unwrap_or(false);

    let Ok(exe) = std::env::current_exe() else { return };

    let should_write = match &current {
        // 注册表无当前项：若有旧项或 config 中开启了自启，必须补写当前 exe 路径
        None => legacy.is_some() || config_autostart,
        Some(v) => match autostart_target(v) {
            // 值解析不出路径（被人手改坏了）→ 当成过期，重写
            None => true,
            Some(p) => {
                let same = std::fs::canonicalize(&p)
                    .ok()
                    .zip(std::fs::canonicalize(&exe).ok())
                    .map(|(a, b)| a == b)
                    .unwrap_or(false);
                // 指向自己（正常升级）→ 重写无副作用；指向的东西没了 → 必须重写；
                // 指向另一份还活着的安装 → **不动**，那是别人的自启
                same || !std::path::Path::new(&p).exists()
            }
        },
    };

    if should_write {
        let cmd = format!("\"{}\" --minimized", exe.display());
        let _ = run.set_value(AUTOSTART_VALUE, &cmd);
    }
    if legacy.is_some() {
        let _ = run.delete_value(AUTOSTART_VALUE_LEGACY);
    }
}

/// 从 Run 值里取出 exe 路径。值形如 `"C:\...\Maskit.exe" --minimized`，
/// 也可能是没有引号的裸路径（旧版本或手工写入）。
#[cfg(target_os = "windows")]
fn autostart_target(value: &str) -> Option<String> {
    let v = value.trim();
    if let Some(rest) = v.strip_prefix('"') {
        return rest.split('"').next().map(|s| s.to_string()).filter(|s| !s.is_empty());
    }
    // 裸路径：按 " --" 之前截断（参数一律以 -- 开头，路径里不会有这个组合）
    let end = v.find(" --").unwrap_or(v.len());
    let p = v[..end].trim();
    if p.is_empty() { None } else { Some(p.to_string()) }
}

#[cfg(not(target_os = "windows"))]
fn config_autostart_enabled() -> bool {
    data_root()
        .and_then(|r| std::fs::read_to_string(r.join("config.json")).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.get("autostart").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
const MACOS_AUTOSTART_LABEL: &str = "com.maskit.app";

#[cfg(target_os = "macos")]
fn autostart_path() -> Option<PathBuf> {
    dirs_home().map(|h| h.join("Library").join("LaunchAgents").join(format!("{MACOS_AUTOSTART_LABEL}.plist")))
}

#[cfg(target_os = "linux")]
fn autostart_path() -> Option<PathBuf> {
    let base = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .map(PathBuf::from)
        .or_else(|| dirs_home().map(|h| h.join(".config")))?;
    Some(base.join("autostart").join("maskit.desktop"))
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn autostart_path() -> Option<PathBuf> {
    None
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
fn launchctl_domain() -> Result<String, String> {
    let out = Command::new("id")
        .arg("-u")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("读取当前用户 uid 失败: {e}"))?;
    if !out.status.success() {
        return Err("读取当前用户 uid 失败".into());
    }
    let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if uid.is_empty() || !uid.chars().all(|c| c.is_ascii_digit()) {
        return Err("当前用户 uid 无效".into());
    }
    Ok(format!("gui/{uid}"))
}

#[cfg(target_os = "macos")]
fn launchctl_bootout(domain: &str, path: &str) -> Result<(), String> {
    let out = Command::new("launchctl")
        .args(["bootout", domain, path])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("调用 launchctl 失败: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    // 未加载是幂等禁用的正常状态；其它错误必须反馈给前端，不能假报成功。
    let detail = String::from_utf8_lossy(&out.stderr).trim().to_ascii_lowercase();
    if detail.contains("could not find service")
        || detail.contains("no such process")
        || detail.contains("service could not be found")
    {
        Ok(())
    } else if detail.is_empty() {
        Err("launchctl 未能卸载开机自启服务".into())
    } else {
        Err(format!("launchctl 未能卸载开机自启服务: {detail}"))
    }
}

#[cfg(target_os = "macos")]
fn macos_set_autostart(enabled: bool) -> Result<bool, String> {
    let path = autostart_path().ok_or("无法确定 LaunchAgent 路径")?;
    let path_text = path.to_string_lossy().to_string();
    let domain = launchctl_domain()?;

    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("读取应用路径失败: {e}"))?;
        let escaped = xml_escape(&exe.to_string_lossy());
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{MACOS_AUTOSTART_LABEL}</string>
<key>ProgramArguments</key><array><string>{escaped}</string><string>--minimized</string></array>
<key>RunAtLoad</key><true/>
<key>ProcessType</key><string>Interactive</string>
</dict></plist>
"#
        );
        let parent = path.parent().ok_or("LaunchAgent 目录解析失败")?;
        std::fs::create_dir_all(parent).map_err(|e| format!("创建 LaunchAgent 目录失败: {e}"))?;
        let tmp = path.with_extension("plist.tmp");
        std::fs::write(&tmp, plist.as_bytes()).map_err(|e| format!("写入 LaunchAgent 失败: {e}"))?;
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("替换 LaunchAgent 文件失败: {e}"));
        }
        // 先卸载旧定义，兼容升级后 label 已存在的场景；服务未加载视为幂等成功，
        // 其它错误必须返回，避免文件写好了但系统实际仍运行旧定义。
        launchctl_bootout(&domain, &path_text)?;
        let out = Command::new("launchctl")
            .args(["bootstrap", &domain, &path_text])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("调用 launchctl 失败: {e}"))?;
        if !out.status.success() {
            let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(if detail.is_empty() {
                "launchctl 未能启用开机自启".into()
            } else {
                format!("launchctl 未能启用开机自启: {detail}")
            });
        }
    } else {
        launchctl_bootout(&domain, &path_text)?;
        if path.exists() {
            std::fs::remove_file(&path).map_err(|e| format!("删除 LaunchAgent 失败: {e}"))?;
        }
    }
    Ok(enabled)
}

#[cfg(target_os = "linux")]
fn desktop_exec_path(path: &Path) -> String {
    // Desktop Entry Exec 语法要求空格、反斜线和引号用反斜线转义。
    let path_text = path.to_string_lossy();
    let mut out = String::with_capacity(path_text.len() + 8);
    for ch in path_text.chars() {
        if matches!(ch, ' ' | '\t' | '\\' | '"' | '\'') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(target_os = "linux")]
fn linux_set_autostart(enabled: bool) -> Result<bool, String> {
    let path = autostart_path().ok_or("无法确定 XDG autostart 路径")?;
    if enabled {
        let exe = std::env::current_exe().map_err(|e| format!("读取应用路径失败: {e}"))?;
        let parent = path.parent().ok_or("XDG autostart 目录解析失败")?;
        std::fs::create_dir_all(parent).map_err(|e| format!("创建 XDG autostart 目录失败: {e}"))?;
        let desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Data Maskit\nComment=Local privacy gateway\nExec={} --minimized\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
            desktop_exec_path(&exe)
        );
        let tmp = path.with_extension("desktop.tmp");
        std::fs::write(&tmp, desktop.as_bytes()).map_err(|e| format!("写入 XDG autostart 文件失败: {e}"))?;
        if let Err(e) = std::fs::rename(&tmp, &path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("替换 XDG autostart 文件失败: {e}"));
        }
    } else if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("删除 XDG autostart 文件失败: {e}"))?;
    }
    Ok(enabled)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn unsupported_unix_autostart(_enabled: bool) -> Result<bool, String> {
    Err(format!("当前平台 {} 暂不支持开机自启", std::env::consts::OS))
}

#[cfg(not(target_os = "windows"))]
fn set_autostart_unix(enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        return macos_set_autostart(enabled);
    }
    #[cfg(target_os = "linux")]
    {
        return linux_set_autostart(enabled);
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
    {
        return unsupported_unix_autostart(enabled);
    }
    #[allow(unreachable_code)]
    Err(format!("当前平台 {} 暂不支持开机自启", std::env::consts::OS))
}

#[cfg(not(target_os = "windows"))]
fn heal_autostart() {
    // 配置开启时修复文件内容/应用路径；失败只记日志，不阻断主窗口和引擎启动。
    if config_autostart_enabled() {
        if let Err(e) = set_autostart_unix(true) {
            log::warn!("[autostart] 自启自愈失败: {e}");
        }
    }
}

/// 开机自启（winreg 写壳 exe 路径 + --minimized；绕开引擎侧 sys.executable 指向 sidecar 的坑）
#[tauri::command]
async fn set_autostart(enabled: bool) -> Result<bool, String> {
    #[cfg(target_os = "windows")]
    {
        let key = r#"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"#;
        // 无论开还是关，先清掉更名前的残留项（指向已卸载的旧 exe，开机必报错）
        let _ = no_window(&mut Command::new("reg"))
            .args(["delete", key, "/v", AUTOSTART_VALUE_LEGACY, "/f"])
            .output();
        if enabled {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let cmd = format!("\"{}\" --minimized", exe.display());
            let out = no_window(&mut Command::new("reg"))
                .args(["add", key, "/v", AUTOSTART_VALUE, "/t", "REG_SZ", "/d", &cmd, "/f"])
                .output()
                .map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).to_string());
            }
        } else {
            let _ = no_window(&mut Command::new("reg"))
                .args(["delete", key, "/v", AUTOSTART_VALUE, "/f"])
                .output();
        }
        Ok(enabled)
    }
    #[cfg(not(target_os = "windows"))]
    {
        set_autostart_unix(enabled)
    }
}

/// 重启引擎（手动触发：先停旧进程再拉起）
///
/// **异步执行并立即返回**：整条链路 = shutdown（最长 3s 等待收尾）+ sleep 500ms
/// + spawn + readiness_loop（最长 READY_TIMEOUT_SECS = 20s），同步返回会把 Tauri
/// IPC 线程阻塞二十多秒，前端 await 期间表现为「点了没反应」。进度改由
/// `engine_state` 的 ready / last_error 反馈（前端本来就在轮询它）。
#[tauri::command]
fn restart_engine(
    app: tauri::AppHandle,
    manager: tauri::State<'_, Arc<EngineManager>>,
) -> Result<(), String> {
    let mgr = Arc::clone(&manager);
    std::thread::spawn(move || {
        // CAS 抢占（与 watchdog 同款）：抢不到说明另一条重启路径正在跑，
        // 直接失败返回而不是排队叠加——两条路径并发 spawn 会拉起双引擎抢 5801。
        if mgr
            .restart_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            mgr.set_last_error("已有重启流程在进行中，请稍候");
            return;
        }
        let _in_flight = ResetInFlightOnDrop(&mgr.restart_in_flight);
        mgr.shutdown();
        std::thread::sleep(Duration::from_millis(500));
        match mgr.spawn(&app) {
            Ok(_) => mgr.readiness_loop(),
            // 拉起失败不能静默：否则前端只看到 ready 一直 false 而不知为何
            Err(e) => mgr.set_last_error(&e),
        }
    });
    Ok(())
}

/// 同步代理运行状态至系统托盘菜单（运行中显示「停止代理」，已停止显示「启动代理」）
#[tauri::command]
fn update_tray_proxy_status(running: bool) {
    update_tray_proxy_text(running);
}

/// 前端下发当前界面语言（zh / en），同步托盘菜单文案。
#[tauri::command]
fn set_tray_language(lang: String) {
    TRAY_LANG_EN.store(lang.starts_with("en"), Ordering::Relaxed);
    let labels = tray_labels();
    #[cfg(not(target_os = "linux"))]
    {
        if let Some(item) = TRAY_SHOW_ITEM.get() {
            let _ = item.set_text(labels[0]);
        }
        if let Some(item) = TRAY_QUIT_ITEM.get() {
            let _ = item.set_text(labels[3]);
        }
        if let Some(item) = TRAY_TOGGLE_ITEM.get() {
            // 要按最近一次真实的启停状态重算，否则「代理正在运行」会被写回
            // 「启动代理」—— 用户点它就会去启一个已经跑着的代理。
            let text = if TRAY_PROXY_RUNNING.load(Ordering::Relaxed) {
                labels[2]
            } else {
                labels[1]
            };
            let _ = item.set_text(text);
        }
    }
    #[cfg(target_os = "linux")]
    linux_tray::update_language();
}

/// 窗口装饰模式真值源：仅 Windows 使用 `tauri.windows.conf.json` 的无边框配置
/// （前端据此渲染自绘标题栏三键与拖拽区）；macOS / Linux 保持原生窗口装饰。
fn window_chrome_mode() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "custom"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "native"
    }
}

/// 返回当前桌面端的窗口标题栏模式（`"custom"` | `"native"`）。
#[tauri::command]
fn get_window_chrome_mode() -> &'static str {
    window_chrome_mode()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // 在任何插件注册与单实例回调之前，先在本线程（进程主线程）固定 main_thread_id，
    // 防止插件初始化期回调在非主线程抢先 get_or_init 污染主线程 ID。
    let _ = main_thread_id();
    #[cfg(target_os = "windows")]
    {
        if let Some(old_pid) = parse_replace_pid(std::env::args_os().skip(1)) {
            if old_pid != std::process::id() {
                wait_for_pid_exit(old_pid, Duration::from_secs(5));
            }
        }
        windows_single_instance_precheck();
    }
    let manager = Arc::new(EngineManager::new());

    tauri::Builder::default()
        .plugin(
            // tauri-plugin-http：前端 fetch 经 Rust reqwest 代发（方案 §4.3）
            // scope 限制在 capabilities 的 http:scope（仅 127.0.0.1:5801）
            tauri_plugin_http::init(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        // tauri-plugin-updater：公钥在 tauri.conf.json，私钥只在构建机
        // （~/.tauri/maskit-updater.key，永不入库）。没有正确签名的包装不上。
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(
            // 单实例：二次启动聚焦已有窗口（方案 §4.9）
            tauri_plugin_single_instance::init(|app, _args, _cwd| {
                ensure_main_window(app);
            }),
        )
        .manage(manager.clone())
        .invoke_handler(tauri::generate_handler![
            get_shield_token,
            engine_state,
            restart_engine,
            set_autostart,
            check_update,
            install_update,
            update_tray_proxy_status,
            set_tray_language,
            get_window_chrome_mode
        ])
        .setup(|app| {
            // 日志插件 release 也注册。此前只在 debug 注册，导致壳层所有
            // log::warn!/log::error!（自启自愈失败、更新后重启失败、系统代理地址解析失败）
            // 在生产环境全部丢失 —— 用户遇到问题没有任何可查线索。
            // 默认 target 是 stdout + 应用日志目录（全本地、不出网，不构成遥测）；
            // 显式设 max_file_size + KeepSome：插件默认只有 40KB 且 KeepOne，
            // 关键诊断信息会被立刻轮转掉。
            app.handle().plugin(
                tauri_plugin_log::Builder::default()
                    .level(log::LevelFilter::Info)
                    .max_file_size(2 * 1024 * 1024)
                    .rotation_strategy(tauri_plugin_log::RotationStrategy::KeepSome(2))
                    .build(),
            )?;
            let handle = app.handle().clone();
            let _ = APP_HANDLE.set(handle.clone());

            // 检查是否刚完成更新：更新后必须弹出并聚焦窗口，无视任何 --minimized 参数。
            // 解决根因：
            // 1. 本版本主动写入的 .just_updated 标记文件；
            // 2. NSIS 安装器更新启动时可能携带的 /UPDATE 或 /ARGS 标识。
            // 只要命中任一项，强制显示并聚焦窗口，绝不进入 hide 分支。
            let is_update_launch = {
                let has_flag = data_root()
                    .map(|r| r.join(".just_updated"))
                    .and_then(|flag| {
                        if flag.exists() {
                            let _ = std::fs::remove_file(&flag);
                            Some(true)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(false);
                let has_update_arg = std::env::args().any(|a| a == "/UPDATE" || a == "/ARGS" || a == "--updated");
                has_flag || has_update_arg
            };

            if is_update_launch {
                if let Some(w) = app.get_webview_window("main") {
                    show_and_focus(&w);
                    // 异步再次聚焦，确保 webview 渲染完全准备就绪后窗口依然在前台
                    let app_after_upd = app.handle().clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(200));
                        if let Some(cur) = app_after_upd.get_webview_window("main") {
                            dispatch_show_and_focus(&app_after_upd, &cur);
                        }
                    });
                }
            } else if std::env::args().any(|a| a == "--minimized") {
                // --minimized：配合 tauri.conf.json 的 visible: false，开机自启全程不闪窗，
                // 若已开启托盘闲置释放，直接销毁首帧未显示的 WebView2 避免白占 150~250MB 内存。
                let (idle_enabled, _) = read_ui_idle_prefs();
                if let Some(w) = app.get_webview_window("main") {
                    if idle_enabled {
                        log::info!("started with --minimized and ui_idle_release enabled; destroying initial WebView2 immediately");
                        let _ = w.destroy();
                    } else {
                        hide_to_tray(&w);
                    }
                }
            } else if let Some(w) = app.get_webview_window("main") {
                // 正常启动时再显式显示主窗口
                show_and_focus(&w);
            }

            // 自启项指向的路径可能已过期（改名/换目录/指向构建树），每次启动校正一次。
            // 放后台线程：要发 2-4 次 reg 子进程调用，没必要卡住窗口显示。
            std::thread::spawn(heal_autostart);

            // 系统托盘：显示窗口 / 启停代理（Rust 直连引擎 API）/ 退出
            #[cfg(target_os = "linux")]
            linux_tray::install(app.handle())?;
            #[cfg(not(target_os = "linux"))]
            {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::TrayIconBuilder;
                let labels = tray_labels();
                let show_i = MenuItem::with_id(app, "show", labels[0], true, None::<&str>)?;
                let toggle_i = MenuItem::with_id(app, "toggle", labels[1], true, None::<&str>)?;
                let _ = TRAY_TOGGLE_ITEM.set(toggle_i.clone());
                let _ = TRAY_SHOW_ITEM.set(show_i.clone());
                let quit_i = MenuItem::with_id(app, "quit", labels[3], true, None::<&str>)?;
                let _ = TRAY_QUIT_ITEM.set(quit_i.clone());
                let menu = Menu::with_items(app, &[&show_i, &toggle_i, &quit_i])?;
                let tray = TrayIconBuilder::new()
                    .icon(app.default_window_icon().unwrap().clone())
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_tray_icon_event(|tray, event| {
                        if let tauri::tray::TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            button_state: tauri::tray::MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            ensure_main_window(app);
                        }
                    })
                    .on_menu_event(|app, event| handle_tray_menu_event(app, event.id.as_ref()))
                    .build(app)?;
                let _ = tray;
            }
            // 预热并固定主线程 ThreadId（setup 必在主线程执行）
            let _ = *main_thread_id();
            // 托盘闲置释放 WebView2 守护线程（每 15s 读一次配置，开关/分钟数热生效）
            {
                let app_idle = handle.clone();
                let _ = std::thread::Builder::new()
                    .name("ui-idle-reaper".into())
                    .spawn(move || ui_idle_reaper_loop(app_idle));
            }
            let mgr = app.state::<Arc<EngineManager>>();
            match mgr.spawn(&handle) {
                Ok(_) => {
                    // 就绪轮询（不阻塞 setup）
                    let mgr_ready = mgr.inner().clone();
                    let _ = std::thread::Builder::new()
                        .name("engine-ready".into())
                        .spawn(move || mgr_ready.readiness_loop());
                    // 崩溃监控
                    let mgr_watch = mgr.inner().clone();
                    let _ = std::thread::Builder::new()
                        .name("engine-crash-watchdog".into())
                        .spawn(move || mgr_watch.crash_watchdog());
                }
                Err(e) => mgr.set_last_error(&e),
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // 点关闭按钮 → 最小化到托盘（Windows 同步隐藏 WebView2 停掉后台合成）
                if let Some(w) = window.app_handle().get_webview_window(window.label()) {
                    hide_to_tray(&w);
                } else {
                    let _ = window.hide();
                }
                api.prevent_close();
            }
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| match event {
            // 托盘常驻保护：最后一个窗口被闲置销毁（或被系统关闭）时 Tauri 默认会请求退出
            // 整个进程（code=None）。这里拦截被动退出，保证后台网关与托盘永不误退出；
            // 显式退出（托盘菜单 app.exit(0) → code=Some(0)、更新重启）照常放行。
            RunEvent::ExitRequested { code, api, .. } => {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
            // macOS Dock 点击重新打开（窗口若已被闲置释放则按需重建）
            #[cfg(target_os = "macos")]
            RunEvent::Reopen { .. } => {
                ensure_main_window(app);
            }
            // 三段式退出：Exit 前同步清理（引擎停 + 进程树）
            RunEvent::Exit => {
                #[cfg(target_os = "linux")]
                linux_tray::shutdown();
                let mgr = app.state::<Arc<EngineManager>>();
                mgr.shutdown();
            }
            _ => {}
        });
}

#[cfg(test)]
mod update_version_tests {
    use super::{is_prerelease_version, normalize_update_version, validate_update_manifest_url};

    #[test]
    fn strips_only_leading_tag_prefix() {
        assert_eq!(normalize_update_version("v0.23.0"), "0.23.0");
        assert_eq!(normalize_update_version("  V1.2.3 "), "1.2.3");
        assert_eq!(normalize_update_version("0.23.0-beta.1"), "0.23.0-beta.1");
        // 中间/尾部的 v 不属于 tag 前缀，不能被吃掉
        assert_eq!(normalize_update_version("0.23.0-beta.dev"), "0.23.0-beta.dev");
    }

    /// 与发版侧同口径：版本串里出现 `-` 即预发布（含 `-dev`、`-rc.1`）。
    #[test]
    fn prerelease_matches_release_pipeline_rule() {
        for v in ["0.23.0-beta.1", "0.23.0-dev", "1.0.0-rc.1", "2.0.0-x"] {
            assert!(is_prerelease_version(v), "{v} 应判为预发布");
        }
        for v in ["0.23.0", "1.2.3", "0.22.10"] {
            assert!(!is_prerelease_version(v), "{v} 应判为正式版");
        }
    }

    /// 清单地址白名单：只接受官方仓库 Release 下载路径，且文件名与 tag 通道自洽。
    /// 这是防止更新器被引向任意主机的唯一一道结构性防线（签名仍由 pubkey 校验，
    /// 但 endpoint 一旦放开，请求就会先打到别人的服务器上）。
    #[test]
    fn accepts_only_official_channel_manifests() {
        for ok in [
            // 预发布 → beta.json
            "https://github.com/xiaYuTian11/maskit/releases/download/v0.23.0-beta.1/beta.json",
            // Beta 通道选到更高正式版 → 该 tag 的 latest.json（契约边界，必须放行）
            "https://github.com/xiaYuTian11/maskit/releases/download/v0.23.0/latest.json",
        ] {
            assert!(validate_update_manifest_url(ok).is_ok(), "{ok} 应通过校验");
        }

        for bad in [
            // 非 https
            "http://github.com/xiaYuTian11/maskit/releases/download/v0.23.0-beta.1/beta.json",
            // 其他仓库 / 其他主机 / 仿冒子域
            "https://github.com/attacker/maskit/releases/download/v0.23.0/beta.json",
            "https://evil.example/xiaYuTian11/maskit/releases/download/v0.23.0/beta.json",
            "https://github.com.evil.example/xiaYuTian11/maskit/releases/download/v0.23.0/beta.json",
            // 内网地址
            "https://127.0.0.1/xiaYuTian11/maskit/releases/download/v0.23.0/beta.json",
            // 通道与文件名不自洽：预发布 tag 不得取 latest.json（会让预发布混入正式通道）
            "https://github.com/xiaYuTian11/maskit/releases/download/v0.23.0-beta.1/latest.json",
            // 正式 tag 不得取 beta.json（会绕过发版侧的通道隔离）
            "https://github.com/xiaYuTian11/maskit/releases/download/v0.23.0/beta.json",
            // 其他文件名一律拒绝
            "https://github.com/xiaYuTian11/maskit/releases/download/v0.23.0/manifest.json",
            // 路径穿越 / 多余层级 / 缺 tag
            "https://github.com/xiaYuTian11/maskit/releases/download/../beta.json",
            "https://github.com/xiaYuTian11/maskit/releases/download/v1.0.0/extra/beta.json",
            "https://github.com/xiaYuTian11/maskit/releases/download//beta.json",
            // 查询串
            "https://github.com/xiaYuTian11/maskit/releases/download/v1.0.0/beta.json?x=1",
        ] {
            assert!(
                validate_update_manifest_url(bad).is_err(),
                "{bad} 不应通过清单地址校验"
            );
        }
    }
}

#[cfg(all(test, target_os = "windows"))]
mod autostart_tests {
    use super::autostart_target;

    /// Run 值的形态不止一种：模板写的带引号、老版本/手工写的裸路径、
    /// 还有被人改坏的。解析错会让自愈做出错误判断——要么该修的不修，
    /// 要么把别人的自启抢过来。
    #[test]
    fn parses_quoted_path_with_args() {
        assert_eq!(
            autostart_target(r#""C:\Apps\Maskit\Maskit.exe" --minimized"#).as_deref(),
            Some(r"C:\Apps\Maskit\Maskit.exe")
        );
    }

    #[test]
    fn parses_bare_path_with_args() {
        assert_eq!(
            autostart_target(r"C:\Apps\Maskit.exe --minimized").as_deref(),
            Some(r"C:\Apps\Maskit.exe")
        );
    }

    #[test]
    fn parses_bare_path_without_args() {
        assert_eq!(
            autostart_target(r"C:\Apps\Maskit.exe").as_deref(),
            Some(r"C:\Apps\Maskit.exe")
        );
    }

    /// 中文安装路径：这正是不再用 `reg query` 拿 stdout 的原因
    /// （reg 在中文 Windows 输出 GBK，按 UTF-8 解会把路径解坏）。
    #[test]
    fn handles_non_ascii_path() {
        assert_eq!(
            autostart_target(r#""C:\示例\数据面具\Maskit.exe" --minimized"#).as_deref(),
            Some(r"C:\示例\数据面具\Maskit.exe")
        );
    }

    /// 路径里带空格必须靠引号界定，不能被 " --" 规则误截。
    #[test]
    fn handles_spaces_inside_quotes() {
        assert_eq!(
            autostart_target(r#""C:\Program Files\Maskit\Maskit.exe" --minimized"#).as_deref(),
            Some(r"C:\Program Files\Maskit\Maskit.exe")
        );
    }

    /// 解析不出路径时返回 None —— 调用方据此当成「已过期」重写，
    /// 而不是拿一个空串去和 current_exe 比对（那会永远不相等、永远不重写）。
    #[test]
    fn returns_none_for_unparsable() {
        assert_eq!(autostart_target(""), None);
        assert_eq!(autostart_target("   "), None);
        assert_eq!(autostart_target(r#""""#), None);
    }

    /// 更新标记文件（.just_updated）写入与消费生命周期测试
    #[test]
    fn test_just_updated_flag_lifecycle() {
        let tmp = std::env::temp_dir().join(format!("maskit-test-flag-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let flag = tmp.join(".just_updated");

        // 写入标记
        std::fs::write(&flag, b"1").unwrap();
        assert!(flag.exists());

        // 模拟 setup 消费标记
        let consumed = if flag.exists() {
            let _ = std::fs::remove_file(&flag);
            true
        } else {
            false
        };
        assert!(consumed);
        assert!(!flag.exists());

        // 再次检查应为 false
        let second_check = if flag.exists() {
            let _ = std::fs::remove_file(&flag);
            true
        } else {
            false
        };
        assert!(!second_check);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}

/// 引擎启动宽限的回归测试（issue #41）。
///
/// 修之前的故障链：`spawn` 之后 watchdog 立刻开始数假死，`HANG_STRIKES(6) × 2s ≈ 12s`
/// 就把**正在初始化**的引擎 taskkill 掉，而 `readiness_loop` 的预算是 20s ——
/// 慢机（PyInstaller 解压 + 杀软扫描）永远起不来，表现为「反复重启」。这些用例守死
/// 「宽限期必须覆盖整个 readiness 预算、且到点一定恢复判定」。
#[cfg(test)]
mod start_grace_tests {
    use super::{start_grace_active, READY_TIMEOUT_SECS};

    const T: u64 = 1_700_000_000;

    #[test]
    fn grace_covers_the_whole_readiness_window() {
        // 刚 spawn：宽限生效，watchdog 不得按假死计数（否则 12s 就把正在初始化的引擎杀了）
        assert!(start_grace_active(Some(T), T));
        assert!(start_grace_active(Some(T), T + 1));
        assert!(start_grace_active(Some(T), T + READY_TIMEOUT_SECS - 1));
    }

    #[test]
    fn grace_expires_exactly_at_readiness_deadline() {
        // 边界：宽限与 readiness 预算同值，20s 整交给 watchdog 接管判定
        assert!(!start_grace_active(Some(T), T + READY_TIMEOUT_SECS));
        assert!(!start_grace_active(Some(T), T + READY_TIMEOUT_SECS + 1));
    }

    #[test]
    fn missing_started_at_keeps_legacy_behaviour() {
        // 复用外部引擎/未记录启动时刻：没有宽限，保持旧行为（立即计数）
        assert!(!start_grace_active(None, T));
    }

    #[test]
    fn clock_going_backwards_does_not_disable_watchdog() {
        // 系统时间被改早（started_at 落在未来）：saturating_sub 归零 → 仍算宽限内，
        // 不能 panic；但也必须到点恢复判定，不能变成永久豁免。
        assert!(start_grace_active(Some(T + 100), T));
        assert!(!start_grace_active(Some(T + 100), T + 100 + READY_TIMEOUT_SECS));
    }
}

/// 崩溃重启限频的回归测试（审计 P0）。
///
/// 修之前的故障链：进程退出 → watchdog 先把 `*child = None` → 再判限频 → 命中则
/// `continue`。下一轮 `child` 已是 `None`，`exited` 与 `hung` 都是 false，于是永远
/// 停在 `!exited && !hung` 的 continue 上：**引擎崩溃后自愈永久失效**，而错误文案
/// 还写着「1 分钟后重试」。这些用例守死「限频必须给出一个未来的可重试时刻」。
#[cfg(test)]
mod watchdog_backoff_tests {
    use super::restart_backoff_until;

    const T: u64 = 1_700_000_000;

    #[test]
    fn allows_restart_when_window_has_room() {
        assert_eq!(restart_backoff_until(&[], T), None);
        assert_eq!(restart_backoff_until(&[T - 10], T), None);
        assert_eq!(restart_backoff_until(&[T - 10, T - 20], T), None);
    }

    #[test]
    fn blocks_at_limit_and_reports_retry_time() {
        // 1 分钟内已重启 3 次（上限）：最早一次 T-30 滑出窗口是在 T+30
        let ready = restart_backoff_until(&[T - 30, T - 20, T - 10], T);
        assert_eq!(ready, Some(T + 30));
    }

    #[test]
    fn ready_at_is_always_in_the_future() {
        // 时刻表刚好卡在窗口边界时也必须给出未来时刻，
        // 否则 pending_restart 永远不到点 = 又变回「永不重试」。
        for offsets in [[59u64, 40, 10], [59, 58, 57], [59, 59, 59], [1, 2, 3]] {
            let restarts: Vec<u64> = offsets.iter().map(|o| T - o).collect();
            let ready = restart_backoff_until(&restarts, T)
                .unwrap_or_else(|| panic!("{offsets:?} 应当被限频"));
            assert!(ready > T, "ready_at 必须是未来时刻: {ready} vs {T}");
        }
        // 三次都恰好满 60s（边界上不算窗口内）→ 视为可重启，不再无限退避
        assert_eq!(restart_backoff_until(&[T - 60, T - 60, T - 60], T), None);
    }

    #[test]
    fn window_slides_out_and_restart_resumes() {
        let restarts = [T - 30, T - 20, T - 10];
        assert!(restart_backoff_until(&restarts, T).is_some());
        // 30 秒后最早那次满 60s 滑出窗口 → 重新允许重启（「1 分钟后重试」成立）
        assert_eq!(restart_backoff_until(&restarts, T + 30), None);
        // 全部滑出后依然允许
        assert_eq!(restart_backoff_until(&restarts, T + 61), None);
    }
}

#[cfg(test)]
mod engine_identity_tests {
    use super::engine_process_identity;

    /// 测试进程自身（cargo test 的二进制）绝不该被认成引擎——孤儿清理只允许
    /// 杀引擎镜像，认错等于误杀用户进程。身份查询必须能给出确定结论。
    #[test]
    fn own_test_process_is_definitely_not_engine() {
        assert_eq!(engine_process_identity(std::process::id()), Some(false));
    }

    /// 不存在的 pid：进程已不存在 → 确认非本产品（Some(false)），
    /// 绝不能是 None（无法确认）——那会让清理逻辑永远悬而未决。
    #[test]
    fn missing_pid_is_definitely_not_engine() {
        // 4194303 是 Windows 允许的 PID 上限附近，几乎不可能存在
        assert_eq!(engine_process_identity(4194303), Some(false));
    }
}

#[cfg(test)]
mod process_tree_tests {
    use super::{session_is_shutting_down, terminate_process_tree};

    /// pid=0 与自身 pid 必须是安全 no-op：POSIX 上 kill(0, ...) 会波及整个进程组，
    /// Windows 上误杀自身等于测试进程自杀。两个平台都不允许真的执行终止。
    #[test]
    fn terminating_zero_or_self_is_safe_noop() {
        terminate_process_tree(0);
        terminate_process_tree(std::process::id());
        // 关机检测必须可无副作用调用（Windows 走 GetSystemMetrics，其他平台恒 false）。
        let _ = session_is_shutting_down();
    }
}

#[cfg(test)]
mod engine_log_rotation_tests {
    use super::{rotate_engine_log, ENGINE_LOG_MAX_BYTES};

    /// 每个用例一个独立目录（不用 tempfile：本项目没有这个 dev-dependency）。
    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "maskit-log-rotate-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn keeps_small_log_as_is() {
        let dir = scratch("small");
        let log = dir.join("engine-stdout.log");
        std::fs::write(&log, b"hello").unwrap();
        rotate_engine_log(&log);
        assert!(log.exists(), "没超阈值不该动文件");
        assert!(!dir.join("engine-stdout.log.1").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_oversized_log_and_keeps_exactly_one_history() {
        let dir = scratch("big");
        let log = dir.join("engine-stdout.log");
        let rotated = dir.join("engine-stdout.log.1");
        std::fs::write(&rotated, b"old").unwrap();
        std::fs::write(&log, vec![b'x'; ENGINE_LOG_MAX_BYTES as usize + 1]).unwrap();
        rotate_engine_log(&log);
        assert!(!log.exists(), "轮转后原文件必须被移走");
        assert_eq!(
            std::fs::metadata(&rotated).unwrap().len(),
            ENGINE_LOG_MAX_BYTES + 1,
            "旧的 .1 必须被本次覆盖，而不是保留更旧的内容"
        );
        // 只留一份历史，不能越轮越多
        assert!(!dir.join("engine-stdout.log.2").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_file_is_not_an_error() {
        let dir = scratch("missing");
        rotate_engine_log(&dir.join("nope.log")); // 首次启动时日志还不存在
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod panel_alive_tests {
    use super::{AtomicBool, EngineManager, Mutex, Ordering, ResetInFlightOnDrop};
    use std::net::TcpListener;

    /// 端口类用例必须**串行**执行。
    ///
    /// 它们都在 bind/drop 系统临时端口池里的地址，而 `cargo test` 默认多线程并行：
    /// 一个用例 `drop` 掉的端口会被另一个用例的 `bind(127.0.0.1:0)` 立刻复用，
    /// 于是「刚刚空闲的端口」瞬间又变成在监听。
    /// CI 实测（2026-09-28）：`free_port_is_not_alive` 在 macOS runner 上偶发失败
    /// （`assertion failed: !EngineManager::port_ready_on(port)`），同一 job 前四次全绿。
    static PORT_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// 占住一个空闲端口并保持监听：TCP 连得上，但永不 accept、永不回应 HTTP
    /// —— 正是「端口被别的进程占用」与「Flask 假死」的共同现场。
    fn hold_port() -> (TcpListener, u16) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口");
        let port = listener.local_addr().expect("local_addr").port();
        (listener, port)
    }

    /// 子进程探活失败时的分层诊断：reqwest 客户端构建 / 裸 TCP / 裸 HTTP 各自成败。
    ///
    /// 为什么需要它：2026-10-16 CI（windows-2025-vs2026 镜像 20261013.288 起）
    /// `local_http_probe_ignores_proxy_environment` 子进程探活瞬时失败（整测 0.01s，
    /// 无超时参与），而代码与依赖自 10-02 未变、旧镜像 20260925.250 全绿。
    /// `panel_alive_on` 内部把错误全部吞掉只回布尔，远端只剩一个 false 无法归因；
    /// 这里把三层各自的结果带进断言消息，一次 CI 迭代就能定位到底断在哪层。
    /// 只在失败路径调用（会消耗 server 线程的一个请求配额）。
    fn probe_failure_diagnostics(port: u16) -> String {
        use std::io::{Read, Write};
        let mut parts: Vec<String> = Vec::new();
        match reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_millis(800))
            .build()
        {
            Ok(_) => parts.push("reqwest_build=ok".to_string()),
            Err(e) => parts.push(format!("reqwest_build=ERR:{e}")),
        }
        match std::net::TcpStream::connect(("127.0.0.1", port)) {
            Ok(mut s) => {
                parts.push("tcp=ok".to_string());
                let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(800)));
                if s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").is_err() {
                    parts.push("http_write=ERR".to_string());
                } else {
                    let mut buf = [0u8; 256];
                    match s.read(&mut buf) {
                        Ok(n) => parts.push(format!(
                            "http_resp={}",
                            String::from_utf8_lossy(&buf[..n.min(96)])
                                .replace('\r', "")
                                .replace('\n', "|")
                        )),
                        Err(e) => parts.push(format!("http_read=ERR:{e}")),
                    }
                }
            }
            Err(e) => parts.push(format!("tcp=ERR:{e}")),
        }
        parts.join("; ")
    }

    /// 核心回归：端口在监听但无 HTTP 响应时，**不能**判定为就绪。
    ///
    /// 旧实现只做 TCP connect，本用例里 `port_ready_on` 会返回 true，于是
    /// 壳层把 ready 置为 true、托盘显示「引擎已就绪」，而前端所有 /api/* 请求超时。
    #[test]
    fn listening_but_silent_port_is_not_alive() {
        let _serial = PORT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_listener, port) = hold_port();
        assert!(
            EngineManager::port_ready_on(port),
            "前置条件：端口在监听，TCP connect 必须成功（这正是旧实现误判就绪的原因）"
        );
        assert!(
            !EngineManager::panel_alive_on(port),
            "端口在监听但 /healthz 无响应时，panel_alive 必须为 false"
        );
    }

    #[test]
    fn free_port_is_not_alive() {
        // Keep the TCP port bound but NOT listening. A dropped listener leaves a
        // TOCTOU window for unrelated processes (and TCP self-connect), even with
        // this module's mutex. A bound socket reserves the port for the assertion.
        let _serial = PORT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
            .expect("create bound-only socket");
        socket.bind(&"127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap().into())
            .expect("bind without listen");
        let port = socket.local_addr().unwrap().as_socket_ipv4().unwrap().port();
        assert!(!EngineManager::port_ready_on(port));
        assert!(!EngineManager::panel_alive_on(port));
    }

    #[test]
    fn local_http_probe_ignores_proxy_environment() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};
        const CHILD_PORT: &str = "MASKIT_TEST_LOCAL_HTTP_PORT";
        if let Ok(port) = std::env::var(CHILD_PORT) {
            let port: u16 = port.parse().unwrap();
            if !EngineManager::panel_alive_on(port) {
                // 瞬时失败可能是杀软对新编 exe 的首次网络拦截：诊断 + 短暂等待后
                // 重试一次，成功仍能证明 no_proxy 生效（本测试的唯一目的）；
                // 仍失败则断言消息里带上分层诊断（见 probe_failure_diagnostics）。
                let diag = probe_failure_diagnostics(port);
                std::thread::sleep(Duration::from_millis(200));
                assert!(
                    EngineManager::panel_alive_on(port),
                    "panel_alive_on=false（win25 镜像 20261013.288 起回归），diag: {diag}"
                );
            }
            return;
        }
        // Change proxy variables only in a child, never in the parallel test runner.
        // ⚠ Windows runner 上子进程 exe 启动可能被 Defender 实时扫描拖到 4s 以上，
        // 而 server 线程超时后会带着 listener 一起退出（端口关闭）→ 子进程探活必败
        //（2026-10-05 CI 实测 flaky）。窗口放宽到 30s：成功路径收到请求即返回不受影响，
        // 仅失败路径父进程 join 时需等满窗口。
        let (listener, port) = hold_port();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(30);
            // 单请求改为多请求（上限 8，首个请求后 1s 空闲即收尾）：探活失败后的
            // 诊断与重试还要再打这个端口，一次性 accept 会把后续请求顶成
            // connection refused，诊断读数自相矛盾。成功路径多等 1s 即退出，
            // 不拖慢 CI；失败路径本就要等满/接近窗口。
            let mut idle_deadline: Option<Instant> = None;
            let mut served: u32 = 0;
            while Instant::now() < end {
                if let Ok((mut stream, _)) = listener.accept() {
                    served += 1;
                    stream.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
                    if idle_deadline.is_none() {
                        idle_deadline = Some(Instant::now() + Duration::from_secs(1));
                    }
                    if served >= 8 {
                        return;
                    }
                }
                if idle_deadline.map_or(false, |d| Instant::now() > d) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child.args(["--exact", "panel_alive_tests::local_http_probe_ignores_proxy_environment"])
            .env(CHILD_PORT, port.to_string()).env("NO_PROXY", "").env("no_proxy", "");
        for key in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            child.env(key, "http://127.0.0.1:0");
        }
        let output = child.output().unwrap();
        // 成功路径 server 线程已 return，join 立即完成；仅失败路径最多等满窗口。
        server.join().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
    }

    #[test]
    fn reset_in_flight_guard_clears_flag_on_drop() {
        let flag = AtomicBool::new(true);
        {
            let _guard = ResetInFlightOnDrop(&flag);
            assert!(flag.load(Ordering::SeqCst), "guard 存活期间标志位应保持 true");
        }
        assert!(
            !flag.load(Ordering::SeqCst),
            "guard 释放后必须复位 restart_in_flight，否则 watchdog 会永久 continue、自愈能力静默失效"
        );
    }
}

#[cfg(test)]
mod engine_port_tests {
    use super::resolve_engine_port;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn port(pairs: &[(&str, &str)]) -> u16 {
        let map = env(pairs);
        resolve_engine_port(|key| map.get(key).cloned())
    }

    /// 回归：引擎侧改端口的变量是 `LLM_SHIELD_PANEL_PORT`，壳必须认同一个名字。
    /// 曾经壳只认 `SHIELD_ENGINE_PORT`，用户改端口后引擎换端口、壳仍探 5801。
    #[test]
    fn panel_port_variable_wins_over_legacy_alias() {
        assert_eq!(port(&[("LLM_SHIELD_PANEL_PORT", "6001"), ("SHIELD_ENGINE_PORT", "6002")]), 6001);
    }

    #[test]
    fn legacy_alias_still_works_alone() {
        assert_eq!(port(&[("SHIELD_ENGINE_PORT", "6002")]), 6002);
    }

    #[test]
    fn defaults_to_5801_when_unset_or_unparsable() {
        assert_eq!(port(&[]), 5801);
        // 非法值必须落到下一个来源，而不是 panic 或当成 0
        assert_eq!(port(&[("LLM_SHIELD_PANEL_PORT", "not-a-port"), ("SHIELD_ENGINE_PORT", "6002")]), 6002);
        assert_eq!(port(&[("LLM_SHIELD_PANEL_PORT", "70000")]), 5801, "越界端口不能被接受");
        assert_eq!(port(&[("LLM_SHIELD_PANEL_PORT", "  6003  ")]), 6003, "两端空白应被容忍");
    }

    /// 桌面端只支持 CSP/capability 覆盖的 5801-5805：范围外的端口仍然会解析
    /// （引擎侧照旧监听），但壳层必须在就绪判定里明确告知，而不是沉默地白屏。
    #[test]
    fn supported_panel_ports_are_the_csp_window() {
        for p in 5801..=5805 {
            assert!(super::panel_port_supported(p), "{p} 应当受支持");
        }
        for p in [5800u16, 5806, 6001, 9000] {
            assert!(!super::panel_port_supported(p), "{p} 超出 CSP 范围，不应被当作可用");
        }
    }

    #[test]
    fn window_chrome_mode_matches_target_os() {
        #[cfg(target_os = "windows")]
        assert_eq!(super::window_chrome_mode(), "custom");
        #[cfg(not(target_os = "windows"))]
        assert_eq!(super::window_chrome_mode(), "native");
    }

    /// Tauri v2 合并 `tauri.windows.conf.json` 走 RFC 7396 JSON Merge Patch，
    /// `app.windows` 数组是整段替换而非按字段合并——缺任何基础字段都会把
    /// Windows 窗口打回默认值（例如 `visible: false` 丢失导致开机自启闪窗）。
    #[test]
    fn windows_config_preserves_base_window_fields() {
        let base: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).expect("parse tauri.conf.json");
        let win: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.windows.conf.json"))
                .expect("parse tauri.windows.conf.json");
        let base_w = base["app"]["windows"][0]
            .as_object()
            .expect("base windows[0] must be object");
        let win_w = win["app"]["windows"][0]
            .as_object()
            .expect("windows windows[0] must be object");
        for (k, v) in base_w {
            assert_eq!(
                win_w.get(k),
                Some(v),
                "tauri.windows.conf.json 遗漏或偏离基础窗口字段 `{k}`"
            );
        }
        assert_eq!(
            win_w.get("decorations").and_then(|v| v.as_bool()),
            Some(false),
            "Windows 窗口配置必须显式关闭原生边框"
        );
    }

    #[test]
    fn restart_args_strip_minimized_and_replace_old_pid() {
        let out = super::build_restart_args(
            ["--minimized", "--foo", "--replace-pid", "123", "--bar"],
            9876,
        );
        let strs: Vec<String> = out.into_iter().map(|s| s.to_string_lossy().into_owned()).collect();
        assert_eq!(strs, vec!["--foo", "--bar", "--replace-pid", "9876"]);
        assert_eq!(super::parse_replace_pid(&strs), Some(9876));
        assert_eq!(super::parse_replace_pid(["--foo", "123"]), None);
    }
}

#[cfg(test)]
mod ui_idle_release_tests {
    #[test]
    fn default_prefs_enabled_10_minutes() {
        let (enabled, mins) = super::parse_ui_idle_prefs(&serde_json::json!({}));
        assert!(enabled);
        assert_eq!(mins, 10);
    }

    #[test]
    fn prefs_clamp_and_bad_types_fall_back() {
        let (enabled, mins) = super::parse_ui_idle_prefs(&serde_json::json!({
            "ui_idle_release": false,
            "ui_idle_release_minutes": 0
        }));
        assert!(!enabled);
        assert_eq!(mins, 1);

        let (_, m2) = super::parse_ui_idle_prefs(&serde_json::json!({"ui_idle_release_minutes": 9999}));
        assert_eq!(m2, 120);

        // 非布尔/非整数类型不 panic，安全回落默认
        let (enabled3, m3) = super::parse_ui_idle_prefs(&serde_json::json!({
            "ui_idle_release": "no",
            "ui_idle_release_minutes": "abc"
        }));
        assert!(enabled3);
        assert_eq!(m3, 10);
    }

    #[test]
    fn release_only_when_enabled_hidden_and_expired() {
        let now = std::time::Instant::now();
        let ten_min_ago = now - std::time::Duration::from_secs(10 * 60);

        // 开关关闭：永不释放
        assert!(!super::should_release_hidden_window(false, false, Some(ten_min_ago), now, 10));
        // 窗口可见：永不释放（哪怕时间超了）
        assert!(!super::should_release_hidden_window(true, true, Some(ten_min_ago), now, 10));
        // 刚隐藏 / 没有计时记录：不释放
        assert!(!super::should_release_hidden_window(true, false, None, now, 10));
        assert!(!super::should_release_hidden_window(
            true, false, Some(now), now, 10
        ));
        // 隐藏刚满 10 分钟：允许释放
        assert!(super::should_release_hidden_window(true, false, Some(ten_min_ago), now, 10));
    }
}

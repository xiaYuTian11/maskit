/**
 * Tauri 壳层 IPC 封装（方案 §4.2）
 * - get_shield_token：从 Rust 读引擎 proxy_token（内存态，不进 HTML）
 * - engine_state：引擎就绪/崩溃状态（§4.7）
 */
import { invoke } from '@tauri-apps/api/core'
import { isTauri, shieldFetch, ShieldApiError } from './shield-fetch'
import { compareSemver, normalizeVersion } from './utils'
import { pickUserNotes } from './releaseNotes'

export interface EngineState {
  ready: boolean
  port: number
  /** 引擎启动时刻（epoch 秒，Rust 侧是 Option<u64>）——格式化必须走 dayjs.unix */
  started_at: number | null
  pid: number | null
  last_error: string | null
}

export async function getShieldToken(): Promise<string> {
  const token = await invoke<string>('get_shield_token')
  return token || ''
}

/**
 * 把当前界面语言下发给 Rust 壳，用于托盘菜单文案（zh / en）。
 *
 * 语言只存在浏览器 `localStorage('dm-lang')`，壳层自己读不到 —— 不主动下发的话，
 * 界面切英文后托盘会一直是中文。失败不抛：托盘停在上一套文案远比阻塞启动好。
 */
export async function setTrayLanguage(lang: string): Promise<void> {
  await invoke('set_tray_language', { lang })
}

export async function getEngineState(): Promise<EngineState> {
  return await invoke<EngineState>('engine_state')
}

/** 客户端（壳）版本；非 Tauri 环境（浏览器 / Docker WebUI）返回空串。
 *
 * 用途只有一个：**面板不可达时的版本兜底**。引擎版本（/api/status.version）是
 * 唯一真相来源，但面板连不上时它必然取不到，而“报障先问对方是什么版本”恰恰
 * 最需要这个数字（502 这类故障现场连侧栏版本徽标都是空的）。
 *
 * 壳版本与引擎版本由 `scripts/check-version.py` 钉住同源（tauri.conf.json /
 * panel.py / Cargo.toml / package.json 四处必须一致），因此可作兜底；但本地
 * dev 部署只替换引擎目录时两者可能不同，调用方**必须标注来源**，不得冒充引擎版本。
 * 单次进程生命周期内版本不变，取一次即缓存。 */
let shellVersionPromise: Promise<string> | null = null

export function getShellVersion(): Promise<string> {
  if (!isTauri()) return Promise.resolve('')
  if (!shellVersionPromise) {
    shellVersionPromise = import('@tauri-apps/api/app')
      .then((m) => m.getVersion())
      .catch(() => '')
  }
  return shellVersionPromise
}

/** 开机自启（Rust 写 winreg 指向壳 exe；再调 panel /api/autostart 同步 config） */
export async function setAutostartTauri(enabled: boolean): Promise<boolean> {
  const ok = await invoke<boolean>('set_autostart', { enabled })
  // 同步 panel config（panel 在引擎 sidecar 模式下只更新 config.json，不覆盖 reg）
  try {
    await shieldFetch('/api/autostart', { method: 'POST', body: JSON.stringify({ enabled }) })
  } catch (e) {
    // panel 不可用时 reg 已写，config 下次面板启动会从 reg 读回
    console.warn('[tauri] 同步 autostart 到 panel 失败(忽略):', e)
  }
  return ok
}

/** 检查更新：Rust 侧 check_update 命令在开源配签名密钥后启用，
 *  当前不注册（避免 invoke 报 Command not found），UI 入口提示『开源后启用』。 */

// ========== 在线更新 ==========

export interface UpdateCheck {
  ok: boolean
  has_update: boolean
  version?: string
  current_version?: string
  notes?: string
  pub_date?: string
  /** 该版本是否为预发布（Beta 通道才可能为 true）。来自引擎与 Rust 侧同口径判据。 */
  prerelease?: boolean
  /** Beta 清单地址（`releases/download/<tag>/beta.json`），安装时原样回传给 Rust。 */
  manifest_url?: string
  error?: string
}

export interface UpdateProgress {
  event: 'started' | 'progress' | 'finished'
  version?: string
  downloaded?: number
  total?: number | null
}

/** 浏览器直连 GitHub API 探测最新版本（超时 8s）。
 *
 * 为什么保留浏览器直连：出网能力到底属于谁，取决于部署环境——
 *  - 浏览器能上 GitHub、服务器不能（国内服务器 + 用户本地有代理）→ 必须走这条；
 *  - 浏览器不能、服务器能（内网/离线终端 + 服务器有出口）→ 由下面的服务端代理兜底。
 * 两种环境都存在，所以两条路都要留着，用「先直连、失败再问服务器」的顺序覆盖。
 *
 * 注意：这条 fetch 需要面板 CSP 的 `connect-src` 放行 api.github.com
 * （见 engine/panel.py `security_headers`）。CSP 拦截在 Firefox 里抛的正是
 * `TypeError: NetworkError when attempting to fetch resource.`，
 * 与真的网络不通表现一致，排查时容易误判成「网络问题」。
 *
 * 报错文案只说「更新服务」不写 GitHub：这条路径失败后还会退到服务端探测，
 * 两个源都可能失败。写死 "GitHub API HTTP xxx" 会在服务端失败时把人引向
 * 错误方向——实测踩过这个坑（请求压根没到 GitHub，文案却说是 GitHub 的问题）。
 */
async function fetchLatestFromGitHub(): Promise<{ version?: string; notes?: string; pub_date?: string }> {
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 8000)
  try {
    const resp = await fetch('https://api.github.com/repos/xiaYuTian11/maskit/releases/latest', {
      headers: { Accept: 'application/vnd.github.v3+json' },
      signal: controller.signal,
    })
    if (!resp.ok) throw new Error(`更新服务返回 HTTP ${resp.status}`)
    const d = (await resp.json()) as { tag_name?: string; body?: string; published_at?: string }
    // body 是整章 CHANGELOG（含 `### 修复` 双语条目与原样 Markdown），只取「更新摘要」
    // 那一段再交给弹窗 —— 否则用户在更新卡片里读到的是带 `###` 的技术日志（issue #40）。
    return { version: d.tag_name, notes: pickUserNotes(d.body || ''), pub_date: d.published_at }
  } finally {
    clearTimeout(timeout)
  }
}

/** 引擎 `/api/update/check` 的响应（服务端归一化后的形态） */
interface EngineUpdatePayload {
  version?: string
  notes?: string
  pub_date?: string
  prerelease?: boolean
  manifest_url?: string
}

/**
 * 检查更新。
 *
 * 通道语义（`includeBeta` 必须由调用方显式传入，默认 false）：
 *  - 稳定通道：只用 `releases/latest/download/latest.json`（`releases/latest`
 *    永远只指向正式版），预发布版本一律拒绝——这是「默认关闭 Beta」的落点；
 *  - Beta 通道：先问引擎 `/api/update/check?include_beta=1`，由服务端拉
 *    `releases?per_page=30`、排除 draft / 无 `beta.json` 资产 / OCR 预发布，
 *    再用完整 SemVer 取最大版本，并把该版本对应的清单地址下发；
 *    桌面端把清单地址交给 Rust Updater（签名仍由 tauri.conf.json 的 pubkey 校验）。
 *
 * 桌面端（Tauri）走 Rust Updater 插件并校验签名；Web / Docker 容器端先由浏览器
 * 直连 GitHub API（仅稳定通道），失败再问本机引擎，覆盖「浏览器能通/服务器能通」
 * 两种部署环境。
 * 约定：网络/服务端异常返回 ok=false 而不是抛异常——检查更新失败不该弹错误框打断用户。
 */
export async function checkUpdate(currentVersion?: string, includeBeta = false): Promise<UpdateCheck> {
  if (isTauri()) {
    try {
      // Beta 通道的版本选择在引擎侧完成（它能看到整个 releases 列表并做 SemVer 排序）。
      // Beta 检查失败要如实显示失败，不能悄悄用稳定源的结果冒充已检查 Beta。
      let manifestUrl: string | undefined
      let engineInfo: EngineUpdatePayload | undefined
      if (includeBeta) {
        engineInfo = await shieldFetch<EngineUpdatePayload>('/api/update/check?include_beta=1', {
          timeoutMs: 20000,
        })
        manifestUrl = engineInfo.manifest_url
        if (!manifestUrl) throw new Error('Beta update manifest unavailable')
      }
      const r = manifestUrl
        ? await invoke<UpdateCheck>('check_update', { manifestUrl })
        : await invoke<UpdateCheck>('check_update')
      // 归一化版本形态：Rust 侧来自清单（纯 semver），但显示模板统一写 `v{v}`，
      // 统一成不带 v 才能保证渲染出「更新到 v0.11.0」而不是「vv0.11.0」。
      const merged: UpdateCheck = {
        ...r,
        version: normalizeVersion(r.version),
        current_version: normalizeVersion(r.current_version),
      }
      // 清单地址必须**无条件回填**：Beta 通道选出的可能是更高的正式版
      // （清单是 `/<tag>/latest.json`），若只在 prerelease 时回填，安装阶段就会
      // 丢掉清单地址、回落到 `releases/latest`，与用户看到的版本不一致
      // （Rust 侧会因此拒绝安装，表现为「检查有更新但装不上」）。
      merged.manifest_url = manifestUrl
      // 预发布标记以引擎为准（Rust 只看清单 version 串，两者口径一致，这里只是
      // 让 UI 在清单缺 `prerelease` 字段时也有值）。
      if (engineInfo?.prerelease) merged.prerelease = true
      return merged
    } catch (e) {
      return { ok: false, has_update: false, error: String(e) }
    }
  }

  try {
    let curVer = currentVersion
    if (!curVer) {
      try {
        const st = await shieldFetch<{ version: string }>('/api/status', { noToken: false })
        curVer = st.version
      } catch {
        curVer = ''
      }
    }

    // 先试浏览器直连（用户的浏览器能上 GitHub 时最直接、不占服务器出口），
    // 失败再退到服务端代理（服务器能上 GitHub、浏览器不能时兜底）。
    // Beta 通道**不能**走浏览器直连：`releases/latest` 永远只指向正式版，
    // 而且浏览器的匿名 API 配额与筛选逻辑无法与引擎保持一致。
    const engineUrl = includeBeta ? '/api/update/check?include_beta=1' : '/api/update/check'
    let data: EngineUpdatePayload
    let browserErr = ''
    try {
      if (includeBeta) throw new Error('beta 通道需由引擎选择版本')
      data = await fetchLatestFromGitHub()
    } catch (e) {
      browserErr = e instanceof Error ? e.message : String(e)
      try {
        data = await shieldFetch<EngineUpdatePayload>(
          engineUrl,
          { timeoutMs: 20000 }, // 比服务端 15s 探测超时略宽，让服务端先给出可读错误
        )
      } catch (e2) {
        // 两边都失败。若浏览器侧拿到的是明确 HTTP 状态（如 403 限流），那比
        // 「连不上」更有诊断价值——GitHub 其实是通的，只是限流了——优先报它。
        // 否则报服务端那句可读原因（shieldFetch 对非 2xx 抛 ShieldApiError，
        // 取 body 里的 error 字段，避免把整段 JSON 丢给用户）。
        let serverErr = String(e2)
        if (e2 instanceof ShieldApiError && e2.body) {
          try {
            const parsed = JSON.parse(e2.body)
            if (parsed && typeof parsed.error === 'string' && parsed.error) serverErr = parsed.error
          } catch {
            serverErr = e2.message || serverErr
          }
        }
        return {
          ok: false,
          has_update: false,
          error: /HTTP \d{3}/.test(browserErr) ? browserErr : serverErr,
        }
      }
    }

    const latestTag = String(data.version || '').trim()
    const cleanLatest = normalizeVersion(latestTag)
    const cleanCur = normalizeVersion(curVer)
    // 完整 SemVer：`0.22.0-beta.1` 与 `0.22.0` 不再判为相等，关掉 Beta 后
    // 稳定源上的低版本不会被当成「有新版」（否则会提示用户降级）。
    const hasUpdate = Boolean(
      cleanLatest && cleanCur && compareSemver(cleanLatest, cleanCur) > 0,
    )

    return {
      ok: true,
      has_update: hasUpdate,
      version: cleanLatest,
      current_version: cleanCur,
      notes: pickUserNotes(data.notes || ''),
      pub_date: data.pub_date,
      prerelease: Boolean(data.prerelease),
      manifest_url: data.manifest_url,
    }
  } catch (e) {
    return { ok: false, has_update: false, error: String(e) }
  }
}

/**
 * 下载并安装更新，完成后应用自动重启（调用后本进程即将退出，不要期待返回值）。
 *
 * `expectedVersion` / `manifestUrl` 由上一次 `checkUpdate` 的结果原样回传：
 * Rust 侧会核对清单里的版本与用户确认的版本是否一致，不一致直接拒绝并要求
 * 重新检查——避免「用户点的是 Beta，装上去的却是另一个版本」。
 */
export async function installUpdate(expectedVersion?: string, manifestUrl?: string): Promise<void> {
  const args: Record<string, string> = {}
  if (expectedVersion) args.expectedVersion = expectedVersion
  if (manifestUrl) args.manifestUrl = manifestUrl
  await invoke('install_update', args)
}

/** 订阅下载进度。返回取消订阅函数。 */
export async function onUpdateProgress(cb: (p: UpdateProgress) => void): Promise<() => void> {
  const { listen } = await import('@tauri-apps/api/event')
  const un = await listen<UpdateProgress>('update://progress', (e) => cb(e.payload))
  return un
}

/** 同步代理运行状态到系统托盘菜单（运行中显示「停止代理」，已停止显示「启动代理」） */
export async function updateTrayProxyStatus(running: boolean): Promise<void> {
  try {
    await invoke('update_tray_proxy_status', { running })
  } catch {
    // 浏览器调试或非 Tauri 环境静默忽略
  }
}

// ========== 桌面窗口样式与控制（非 Tauri / Docker Web 端全部静默跳过） ==========

export type WindowChromeMode = 'custom' | 'native'

export interface DesktopWindowState {
  maximized: boolean
  focused: boolean
}

let chromeModePromise: Promise<WindowChromeMode> | null = null

/** 同步首帧提示值，避免桌面自定义标题栏在 IPC 返回前发生顶栏布局跳动。
 *  权威真值仍以 Rust `get_window_chrome_mode` 为准，非 Tauri 恒为 `'native'`。 */
export function getInitialWindowChromeMode(): WindowChromeMode {
  if (!isTauri() || typeof navigator === 'undefined') return 'native'
  return /Windows/i.test(navigator.userAgent) ? 'custom' : 'native'
}

/** 从 Rust 壳层读取窗口装饰模式真值；Web / Docker 环境固定返回 `'native'`。 */
export function getWindowChromeMode(): Promise<WindowChromeMode> {
  if (!isTauri()) return Promise.resolve('native')
  if (!chromeModePromise) {
    chromeModePromise = invoke<string>('get_window_chrome_mode')
      .then((m): WindowChromeMode => (m === 'custom' ? 'custom' : 'native'))
      .catch(() => getInitialWindowChromeMode())
  }
  return chromeModePromise
}

/** 同步桌面原生窗口深/浅色主题（WebView2 滚动条、菜单与原生边框）。 */
export async function syncWindowTheme(theme: 'dark' | 'light'): Promise<void> {
  if (!isTauri()) return
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    await getCurrentWindow().setTheme(theme)
  } catch {
    // 浏览器调试或不支持 setTheme 的环境静默忽略
  }
}

export async function windowMinimize(): Promise<void> {
  if (!isTauri()) return
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    await getCurrentWindow().minimize()
  } catch {}
}

export async function windowToggleMaximize(): Promise<void> {
  if (!isTauri()) return
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    await getCurrentWindow().toggleMaximize()
  } catch {}
}

export async function windowClose(): Promise<void> {
  if (!isTauri()) return
  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    await getCurrentWindow().close()
  } catch {}
}

/** 订阅窗口最大化与失焦状态（对高频 onResized 做 100ms 防抖合并）。 */
export async function subscribeWindowState(
  cb: (state: DesktopWindowState) => void,
): Promise<() => void> {
  if (!isTauri()) return () => {}
  let disposed = false
  let timer: ReturnType<typeof setTimeout> | null = null
  const current: DesktopWindowState = {
    maximized: false,
    focused: typeof document !== 'undefined' ? document.hasFocus() : true,
  }
  const emit = () => {
    if (!disposed) cb({ ...current })
  }

  let unlistenResize: (() => void) | null = null
  let unlistenFocus: (() => void) | null = null
  const onWinFocus = () => {
    if (!current.focused) {
      current.focused = true
      emit()
    }
  }
  const onWinBlur = () => {
    if (current.focused) {
      current.focused = false
      emit()
    }
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('focus', onWinFocus)
    window.addEventListener('blur', onWinBlur)
  }

  try {
    const { getCurrentWindow } = await import('@tauri-apps/api/window')
    const win = getCurrentWindow()
    try {
      current.maximized = await win.isMaximized()
    } catch {}
    emit()

    unlistenResize = await win.onResized(() => {
      if (timer) clearTimeout(timer)
      timer = setTimeout(async () => {
        if (disposed) return
        try {
          const nextMax = await win.isMaximized()
          if (nextMax !== current.maximized) {
            current.maximized = nextMax
            emit()
          }
        } catch {}
      }, 100)
    })

    try {
      unlistenFocus = await win.onFocusChanged(({ payload }) => {
        if (payload !== current.focused) {
          current.focused = payload
          emit()
        }
      })
    } catch {
      // 权限或平台不支持时回退上面的 DOM focus/blur
    }
  } catch {}

  return () => {
    disposed = true
    if (timer) clearTimeout(timer)
    unlistenResize?.()
    unlistenFocus?.()
    if (typeof window !== 'undefined') {
      window.removeEventListener('focus', onWinFocus)
      window.removeEventListener('blur', onWinBlur)
    }
  }
}



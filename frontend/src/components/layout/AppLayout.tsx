/**
 * 主布局：左侧导航（可收起）+ 顶部状态栏 + 内容区
 * 视觉：shadcn/ui token + Tailwind，暗色优先（data-theme 切换）
 */
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { NavLink } from 'react-router-dom'
import { useVisibility } from '@/lib/useVisibility'
import {
  LayoutDashboard,
  FileText,
  BarChart3,
  ShieldCheck,
  Settings,
  PanelLeft,
  Square,
  ScanSearch,
  Network,
  Brain,
  RefreshCw,
  Loader2,
  ArrowUpCircle,
  Check,
  AlertTriangle,
  X,
  Globe,
  KeyRound,
  Heart,
  FileLock2,
  CircleHelp,
  Sparkles,
  MoreHorizontal,
} from 'lucide-react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { getStatus, startProxy, stopProxy } from '@/api/proxy'
import { emergencyDisableOriginCheck } from '@/api/settings'
import { useAuthStore } from '@/stores/authStore'
import { Button } from '@/components/ui/button'
import { Alert } from '@/components/ui/alert'
import { AppearancePopover } from '@/components/layout/AppearancePopover'
import { ErrorBoundary } from '@/components/common/ErrorBoundary'
import { Logo } from '@/components/brand/Logo'
import { cn } from '@/lib/utils'
import { toast } from '@/lib/toast'
import { shieldFetch } from '@/lib/shield-fetch'
import { HelpCenter } from '@/components/help/HelpCenter'
import { OnboardingWizard, ONBOARDING_STORAGE_KEY } from '@/components/onboarding/OnboardingWizard'
import { FeatureSpotlight, WhatsNewDialog } from '@/components/onboarding/WhatsNewDialog'
import {
  countUnseenFeatures,
  hasUnseenNavFeature,
  isFirstInstallRun,
  markFeatureSeen,
  readSeenFeatures,
  reconcileUiHints,
} from '@/lib/whatsNew'
import { saveUiHints } from '@/api/onboarding'
import { SponsorDialog } from '@/components/common/SponsorDialog'
import { SponsorNudge } from '@/components/common/SponsorNudge'

function GithubIcon({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" className={className} aria-hidden="true">
      <path fillRule="evenodd" clipRule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z" />
    </svg>
  )
}
import { useI18n } from '@/lib/i18n'
import { isTauri } from '@/lib/shield-fetch'
import {
  checkUpdate,
  getInitialWindowChromeMode,
  getShellVersion,
  getWindowChromeMode,
  subscribeWindowState,
  syncWindowTheme,
  updateTrayProxyStatus,
  type DesktopWindowState,
  type WindowChromeMode,
} from '@/lib/tauri'
import { WindowControls } from '@/components/layout/WindowControls'
import { useNavigate, useLocation } from 'react-router-dom'
import { getStoredWallpaperConfig, pairPresetForTheme, writeWallpaperPatch } from '@/lib/wallpaper'
import { rememberLastRoute } from '@/lib/draft'

// 导航项：label 用 i18n key（t('nav.' + key)），随语言切换
const NAV_ITEMS = [
  { to: '/', key: 'dashboard', icon: LayoutDashboard },
  { to: '/logs', key: 'logs', icon: FileText },
  { to: '/stats', key: 'stats', icon: BarChart3 },
  { to: '/clients', key: 'clients', icon: Network },
  { to: '/extension', key: 'extension', icon: Globe },
  { to: '/subscription', key: 'subscription', icon: KeyRound },
  { to: '/files', key: 'files', icon: FileLock2 },
  { to: '/words', key: 'words', icon: ScanSearch },
  { to: '/audit', key: 'audit', icon: ShieldCheck },
  { to: '/ner', key: 'ner', icon: Brain },
  { to: '/settings', key: 'settings', icon: Settings },
]

// 侧栏语义分组：3 组高频工作区（监控 / 接入 / 防护）+ 底部固定「设置」
const NAV_GROUPS: Array<{ labelKey: string; itemKeys: string[] }> = [
  { labelKey: 'navGroup.overview', itemKeys: ['dashboard', 'logs', 'stats'] },
  { labelKey: 'navGroup.access', itemKeys: ['clients', 'subscription', 'extension', 'files'] },
  { labelKey: 'navGroup.rules', itemKeys: ['words', 'ner', 'audit'] },
]

/** 主题：暗色优先，data-theme 属性切换（Tailwind darkMode selector 对齐）。
 *  切换明暗时自动为内置壁纸配对孪生预设（自定义上传图与纯实底保持原样）。 */
function useTheme() {
  // 初始值直接读 html 属性（main.tsx 已同步初始化）
  const [dark, setDark] = useState(() => {
    return document.documentElement.getAttribute('data-theme') === 'dark'
  })

  useEffect(() => {
    const theme: 'dark' | 'light' = dark ? 'dark' : 'light'
    document.documentElement.setAttribute('data-theme', theme)
    const themeMeta = document.querySelector('meta[name="theme-color"]')
    if (themeMeta) {
      themeMeta.setAttribute('content', dark ? '#0d111a' : '#eef2f7')
    }
    try {
      localStorage.setItem('shield_theme', theme)
    } catch {
      // localStorage 不可用时仅内存态
    }
    void syncWindowTheme(theme)
  }, [dark])

  const setTheme = (nextDark: boolean) => {
    setDark(nextDark)
    const cur = getStoredWallpaperConfig()
    const paired = pairPresetForTheme(cur.bgImage, nextDark ? 'dark' : 'light')
    if (paired) {
      writeWallpaperPatch({ bgImage: paired })
    }
  }
  const toggle = () => setTheme(!dark)
  return { dark, setTheme, toggle }
}

export function AppLayout({ children }: { children: ReactNode }) {
  const [sponsorOpen, setSponsorOpen] = useState(false)
  // 顶栏赞助图标的「呼吸光」：只对「新用户 + 还没点开过」生效（首次启动起 14 天内），
  // 点开一次或满 14 天就退化成静态玫瑰色（hover 仍会亮）。
  // 为什么不常驻：这是一个每天要盯好几小时的顶栏，永久呼吸等于永久抢注意力，
  // 与「不打扰」的产品口径冲突；有生命周期的动画既能被看见，也不变成噪音。
  const [sponsorGlow, setSponsorGlow] = useState(() => {
    try {
      if (localStorage.getItem('maskit_sponsor_seen')) return false
      const first = Number(localStorage.getItem('maskit_first_seen_at')) || 0
      return !first || Date.now() - first < 14 * 24 * 60 * 60 * 1000
    } catch {
      return false
    }
  })

  const [collapsed, setCollapsed] = useState(() => {
    if (typeof window !== 'undefined' && window.innerWidth < 1024) {
      return true
    }
    try {
      return localStorage.getItem('maskit_sidebar_collapsed') === '1'
    } catch {
      return false
    }
  })
  const { dark, setTheme } = useTheme()
  const [moreOpen, setMoreOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const moreMenuRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (!moreOpen) return
    const onPointerDown = (e: PointerEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setMoreOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        setMoreOpen(false)
      }
    }
    document.addEventListener('pointerdown', onPointerDown)
    document.addEventListener('keydown', onKeyDown, true)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown, true)
    }
  }, [moreOpen])
  const [chromeMode, setChromeMode] = useState<WindowChromeMode>(() => getInitialWindowChromeMode())
  const [winState, setWinState] = useState<DesktopWindowState>({
    maximized: false,
    focused: typeof document !== 'undefined' ? document.hasFocus() : true,
  })
  const isCustomChrome = chromeMode === 'custom'

  useEffect(() => {
    let active = true
    void getWindowChromeMode().then((mode) => {
      if (active) setChromeMode(mode)
    })
    return () => {
      active = false
    }
  }, [])

  useEffect(() => {
    document.documentElement.dataset.windowChrome = isCustomChrome ? 'custom' : 'native'
    if (!isCustomChrome) return
    let unlisten: (() => void) | undefined
    let disposed = false
    void subscribeWindowState((next) => {
      if (!disposed) setWinState(next)
    }).then((fn) => {
      if (disposed) {
        fn()
      } else {
        unlisten = fn
      }
    })
    return () => {
      disposed = true
      unlisten?.()
    }
  }, [isCustomChrome])

  const queryClient = useQueryClient()
  const { engineReady, engineError } = useAuthStore()
  // 页面隐藏时停止所有轮询（WebView2 后台不再渲染/请求），可见时自动刷新
  const { hidden } = useVisibility()

  // 个性化背景：统一由 getStoredWallpaperConfig 获取（默认不启用壁纸，支持跨窗口即时响应）
  const [wallpaperConfig, setWallpaperConfig] = useState(() => getStoredWallpaperConfig())
  const { bgImage, bgOpacity, bgBlur, cardOpacity } = wallpaperConfig

  // 跨窗口/跨标签同步：设置页改了背景，其他打开的页面即时刷新
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (
        e.key === 'shield_bg_image' ||
        e.key === 'shield_bg_opacity' ||
        e.key === 'shield_bg_blur' ||
        e.key === 'shield_card_opacity'
      ) {
        setWallpaperConfig(getStoredWallpaperConfig())
      }
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  const hasCustomBg = Boolean(bgImage && bgOpacity > 0)

  const [checkingUpdate, setCheckingUpdate] = useState(false)
  // 启停请求在飞时置 true（仍用于禁用按钮 / 转圈）。
  // ⚠️ 它**不能**再用来推断方向：见 pendingAction。
  const [proxyBusy, setProxyBusy] = useState(false)
  // 本次启停请求的方向。为什么必须有它：旧实现用 `proxyBusy && !isRunning` 反推
  // 「正在启动」，但停代理时引擎会先置 proxy_running=false（panel 的 _stop_proxy_locked
  // 杀掉进程树之后就置），再花几秒释放端口/挂兜底监听——这个窗口里「请求在飞 + 没在跑」
  // 与「正在启动」完全同形，顶栏就把「停止中」显示成「启动中」（issue #51）。
  // 方向是点击那一刻就确定的，不该事后从状态里猜。
  const [pendingAction, setPendingAction] = useState<'start' | 'stop' | null>(null)
  const [originBlocked, setOriginBlocked] = useState(false)
  const [rescuingOrigin, setRescuingOrigin] = useState(false)
  // 首次引导的显式开关：undefined = 交给组件按「是否首次运行」自己决定，true = 用户手动要求重看
  const [onboardingOpen, setOnboardingOpen] = useState<boolean | undefined>(undefined)
  const [whatsNewOpen, setWhatsNewOpen] = useState<boolean | undefined>(undefined)
  const [seenFeatures, setSeenFeatures] = useState<Set<string>>(() => readSeenFeatures())

  // 客户端（壳）版本兜底：/api/status 拿不到时（面板不可达）引擎版本必然为空，
  // 而报障恰恰最需要版本号。来源由 title 标注，不冒充引擎版本。
  const [shellVersion, setShellVersion] = useState('')
  useEffect(() => {
    getShellVersion().then(setShellVersion)
  }, [])

  useEffect(() => {
    const onOriginRejected = () => setOriginBlocked(true)
    window.addEventListener('shield:origin_rejected', onOriginRejected)
    return () => window.removeEventListener('shield:origin_rejected', onOriginRejected)
  }, [])

  const handleRescueOrigin = async () => {
    setRescuingOrigin(true)
    try {
      await emergencyDisableOriginCheck()
      setOriginBlocked(false)
      toast(t('settings.toast.saved'))
      queryClient.invalidateQueries()
    } catch (e) {
      toast(String(e), 'error')
    } finally {
      setRescuingOrigin(false)
    }
  }

  // 代理状态轮询（方案 §5：TanStack Query refetchInterval 替代 setInterval）
  // 页面隐藏时停止轮询，正常 5s 轮询。
  // 在刚启动（status 未返回/starting）或操作中时，以 1000ms 快速探活，消除状态滞后！
  const { data: status, error: statusError } = useQuery({
    queryKey: ['proxyStatus'],
    queryFn: getStatus,
    refetchInterval: (query) => {
      if (hidden) return false
      const s = query.state.data
      if (s === undefined || s.proxy_starting || s.proxy_stopping) return 1000
      return 5000
    },
    retry: 3,
  })

  const isRunning = status?.proxy_running ?? false
  const isStarting =
    (status === undefined && !statusError) || !!status?.proxy_starting || pendingAction === 'start'
  const isStopping = pendingAction === 'stop' || !!status?.proxy_stopping

  // 实时同步代理运行状态至桌面端系统托盘菜单（运行中显示「停止代理」，已停止显示「启动代理」）
  useEffect(() => {
    if (typeof status?.proxy_running === 'boolean') {
      updateTrayProxyStatus(status.proxy_running)
    }
  }, [status])

  // 引擎可用兜底：engineReady 来自 Rust IPC 快照/轮询，可能有几百 ms 延迟；
  // 而 /api/status 能成功返回本身就是「面板可达」的硬信号；重取失败时，
  // TanStack Query 可能暂留上一份 data，因此还要排除 statusError，避免用旧状态启用按钮。
  // 只有 IPC 或本轮 status 都确认可达时才启用，请求失败不会误启用。
  const statusReached = !!status && !statusError
  const engineAvailable = engineReady || statusReached
  const { t, tf } = useI18n()
  const navigate = useNavigate()
  const routeLocation = useLocation()
  // 记录桌面端当前页面（含子 Tab 参数），窗口被闲置释放后重建时可恢复
  useEffect(() => {
    rememberLastRoute(routeLocation.pathname, routeLocation.search)
  }, [routeLocation.pathname, routeLocation.search])
  useEffect(() => {
    const syncSeen = () => setSeenFeatures(readSeenFeatures())
    window.addEventListener('maskit:feature_seen', syncSeen)
    return () => window.removeEventListener('maskit:feature_seen', syncSeen)
  }, [])
  const hintsSyncedOnceRef = useRef(false)
  useEffect(() => {
    if (!status) return
    const firstSync = !hintsSyncedOnceRef.current
    const res = reconcileUiHints(status.ui_hints, ONBOARDING_STORAGE_KEY, {
      syncOnboarding: firstSync,
    })
    setSeenFeatures(res.seenFeatures)
    if (firstSync) {
      hintsSyncedOnceRef.current = true
      if (res.backendPatch) {
        void saveUiHints(res.backendPatch).catch(() => {})
      }
    }
  }, [status])
  useEffect(() => {
    if (routeLocation.pathname === '/files') {
      setSeenFeatures(markFeatureSeen('files-workbench'))
    }
    if (routeLocation.pathname === '/subscription') {
      setSeenFeatures(markFeatureSeen('subscription-channel'))
    }
  }, [routeLocation.pathname])
  // 后台自动检查发现的新版本号。null = 没有新版/还没查。
  // 更新入口原本只在「设置 → 工具」里，且必须用户主动点「检查更新」才知道有新版——
  // 等于绝大多数人永远停在旧版本，安全修复发出去也到不了用户手上。
  // 这里在启动后静默查一次，有新版就在顶栏常驻一个显眼入口。
  const [updateVersion, setUpdateVersion] = useState<string | null>(null)
  // 手动检查完成后如果已是最新，按钮就地展示 2.5 秒「已是最新版本」绿色反馈，
  // 避免用户只看右上角按钮没注意右上/右下角提示而以为没反应
  const [upToDateNotice, setUpToDateNotice] = useState(false)
  // Beta 通道偏好取自**已落盘配置**（/api/status.update_include_beta），
  // 不用本地临时状态：顶栏与设置页必须看到同一个通道，否则会出现
  // 「设置页已关 Beta，顶栏仍提示 Beta 版本」。
  const includeBeta = Boolean(status?.update_include_beta)
  const checkForUpdate = async () => {
    setCheckingUpdate(true)
    setUpToDateNotice(false)
    try {
      const r = await checkUpdate(status?.version, includeBeta)
      if (!r.ok) {
        toast(r.error || t('layout.checkFail'), 'error')
      } else if (r.has_update) {
        setUpdateVersion(r.version ?? null)
        toast(tf('layout.newVersionToast', { v: r.version ?? '' }))
        // 带 install=1：桌面版跳进关于页自动检查+下载；非桌面版（Docker/Web）跳转至关于页查看镜像拉取与持久化更新指引
        navigate(isTauri() ? '/settings?tab=about&install=1' : '/settings?tab=about')
      } else {
        setUpdateVersion(null)
        setUpToDateNotice(true)
        setTimeout(() => setUpToDateNotice(false), 2500)
        toast(t('layout.upToDate'))
      }
    } catch (e) {
      toast(tf('layout.checkFailWith', { e: String(e) }), 'error')
    } finally {
      setCheckingUpdate(false)
    }
  }

  // 启动后延迟静默检查，之后每 6 小时复查一次。
  //
  // 常驻托盘可能连续运行数天；定期复查避免顶栏版本号停留在启动时的旧快照。
  //
  // 延迟 8 秒首查是为了不和启动时的引擎拉起抢资源；6 小时的周期与
  // 客户端策略拉取同频，不额外增加服务器压力。
  // includeBeta 放 ref：定时器不能因为偏好变化被反复重建（会重置 6 小时周期），
  // 但每次探测必须用**当前**通道，否则关掉 Beta 后顶栏仍按 Beta 源查询。
  const includeBetaRef = useRef(includeBeta)
  includeBetaRef.current = includeBeta
  const probeSeqRef = useRef(0)
  useEffect(() => {
    let cancelled = false
    const probe = async () => {
      const seq = ++probeSeqRef.current
      try {
        const r = await checkUpdate(status?.version, includeBetaRef.current)
        if (cancelled || seq !== probeSeqRef.current || !r.ok) return
        // 没有更新时要**清掉**旧值，否则用户手动装完新版，
        // 顶栏还挂着上一次查到的版本号不消失
        setUpdateVersion(r.has_update ? (r.version ?? null) : null)
      } catch {
        /* 静默：自动检查失败不打扰用户 */
      }
    }
    const first = setTimeout(probe, 8000)
    const timer = setInterval(probe, 6 * 3600 * 1000)
    return () => {
      cancelled = true
      clearTimeout(first)
      clearInterval(timer)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // 通道切换（设置页保存 Beta 偏好）后立即作废旧探测结果并按新通道重查。
  //
  // 不这么做会留下一个互相矛盾的顶栏：用户关掉 Beta 后，顶栏仍挂着上一次
  // 查到的预发布版本号，点进去还会走到 Beta 的安装流程。这里先清空再重查，
  // 并用 probeSeqRef 让在途的旧通道结果作废（不能只靠 cancelled——那是卸载标志）。
  const betaChannelPrimed = useRef(false)
  useEffect(() => {
    if (!betaChannelPrimed.current) {
      betaChannelPrimed.current = true
      return
    }
    probeSeqRef.current += 1
    setUpdateVersion(null)
    const t = setTimeout(() => {
      void (async () => {
        const seq = ++probeSeqRef.current
        try {
          const r = await checkUpdate(status?.version, includeBetaRef.current)
          if (seq !== probeSeqRef.current || !r.ok) return
          setUpdateVersion(r.has_update ? (r.version ?? null) : null)
        } catch {
          /* 静默 */
        }
      })()
    }, 300)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [includeBeta])

  // 页面标题（从路由映射，i18n）
  // 必须用 useLocation() 而不是全局 window.location：应用跑在 HashRouter 下，
  // window.location.pathname 恒为 "/"，导致顶栏标题在任何页面都显示「控制台」
  // useLocation 还能在路由变化时触发重渲染。
  const pageTitle = (() => {
    const p = routeLocation.pathname
    if (p === '/') return t('nav.dashboard')
    if (p === '/logs') return t('nav.logs')
    if (p === '/stats') return t('nav.stats')
    if (p === '/words') return t('nav.words')
    if (p === '/clients') return t('nav.clients')
    if (p === '/extension') return t('nav.extension')
    if (p === '/subscription') return t('nav.subscription')
    if (p === '/files') return t('nav.files')
    if (p === '/audit') return t('nav.audit')
    if (p === '/ner') return t('nav.ner')
    if (p === '/settings') return t('nav.settings')
    return t('layout.appName')
  })()


  const isLogsPage = routeLocation.pathname === '/logs'
  // 数据密集型页面：在大屏下放宽版心到 1536px，让表格和趋势图自然舒展；表单类页面保持 1200px
  const isWidePage = ['/', '/logs', '/stats', '/audit'].includes(routeLocation.pathname)

  const toggleProxy = async () => {
    if (proxyBusy) return
    setProxyBusy(true)
    setPendingAction(isRunning ? 'stop' : 'start')
    try {
      if (isRunning) {
        await stopProxy()
        toast(t('layout.proxyStoppedToast'))
      } else {
        const r = await startProxy()
        if (!r.ok) {
          toast(r.message || r.error || t('layout.proxyStartFail'), 'error')
          return
        }
        toast(t('layout.proxyStartedToast'))
      }
      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
      queryClient.invalidateQueries({ queryKey: ['subscriptionStatus'] })
    } catch (e) {
      toast(tf('layout.opFail', { e: String(e) }), 'error')
    } finally {
      setProxyBusy(false)
      setPendingAction(null)
    }
  }

  // 真正引擎异常判定：若代理正在运行（isRunning 为 true）或状态接口能正常返回，
  // 说明引擎与代理真实存活可用，此时启动初期的瞬态 last_error 不应误报「引擎异常」红灯。
  const showEngineError = Boolean(engineError && !isRunning && !status?.proxy_running)
  const unmaskedPassthrough = isRunning && status?.filter_enabled === false

  return (
    <div
      className={cn('isolate flex h-screen overflow-hidden bg-background text-foreground', hasCustomBg && 'has-custom-bg')}
      style={hasCustomBg ? ({ '--card-opacity': (cardOpacity / 100).toString() } as React.CSSProperties) : undefined}
    >
      {/* 个性化背景层：必须 -z-10 沉到内容之下。旧版写的是 z-0 —— 定位元素(z-index:0)
              绘制在静态内容之上，于是这张图实际是「蒙在界面上面的一层彩色膜」，
              标题、搜索框、筛选 chip 全被它盖住（实测白字压在浅蓝绿上几乎不可读）。 */}
      {bgImage && bgOpacity > 0 && (
        <div
          className="pointer-events-none fixed inset-0 -z-10 bg-cover bg-center bg-no-repeat transition-[filter,transform,opacity] duration-300"
          style={{
            backgroundImage: `url("${bgImage}")`,
            opacity: bgOpacity / 100,
            filter: bgBlur > 0 ? `blur(${bgBlur}px)` : undefined,
            transform: bgBlur > 0 ? 'scale(1.04)' : undefined,
          }}
        />
      )}
      {/* ===== 侧边栏 ===== */}
      <aside
        className={cn(
          'vibrancy relative flex shrink-0 flex-col border-r border-border/70 transition-all duration-300',
          collapsed ? 'w-[64px]' : 'w-[224px]',
        )}
      >
        {/* Logo 区（Windows 自定义无边框模式下整个区域可拖拽窗口） */}
        <div
          data-tauri-drag-region={isCustomChrome || undefined}
          className={cn(
            'flex h-12 shrink-0 items-center gap-2.5 border-b border-border/60 px-3 transition-opacity duration-150',
            collapsed && 'justify-center px-0',
            isCustomChrome && 'select-none',
            isCustomChrome && !winState.focused && 'opacity-75',
          )}
        >
          <div className={cn('shrink-0', isCustomChrome && 'pointer-events-none')}>
            <Logo className="h-7 w-7 shrink-0" />
          </div>
          {!collapsed && (
            <div className={cn('min-w-0', isCustomChrome && 'pointer-events-none')}>
              <div className="flex items-center gap-1.5">
                <span className="truncate text-[13px] font-semibold leading-tight tracking-[-0.01em]">Data Maskit</span>
                {(status?.version || shellVersion) && (
                  <span
                    data-tauri-drag-region={isCustomChrome || undefined}
                    className={cn(
                      'shrink-0 rounded bg-muted px-1 py-px font-mono text-[9.5px] leading-none text-muted-foreground',
                      isCustomChrome && 'pointer-events-auto',
                    )}
                    title={status?.version ? undefined : t('common.versionFromShell')}
                  >
                    v{status?.version || shellVersion}
                  </span>
                )}
              </div>
              <div className="truncate text-2xs font-medium leading-tight text-muted-foreground">
                {t('layout.slogan')}
              </div>
            </div>
          )}
        </div>

        {/* 分组导航 */}
        <nav className="flex-1 overflow-y-auto px-2.5 pb-3 pt-2">
          {NAV_GROUPS.map((group, gi) => {
            const items = group.itemKeys
              .map((k) => NAV_ITEMS.find((n) => n.key === k))
              .filter((n): n is (typeof NAV_ITEMS)[number] => Boolean(n))
            return (
              <div
                key={group.labelKey}
                className={cn(gi > 0 && (collapsed ? 'mt-2 border-t border-border/60 pt-2' : 'mt-1'))}
              >
                {!collapsed && (
                  <div className="px-2.5 pb-1 pt-2 text-2xs font-semibold tracking-wider text-muted-foreground/80">
                    {t(group.labelKey)}
                  </div>
                )}
                <div className="space-y-0.5">
                  {items.map((item) => {
                    const label = t(`nav.${item.key}`)
                    const showNew = hasUnseenNavFeature(item.key, seenFeatures)
                    return (
                      <NavLink
                        key={item.to}
                        to={item.to}
                        title={label}
                        className={({ isActive }) =>
                          cn(
                            'group relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-all duration-150',
                            isActive
                              ? 'bg-primary/12 text-primary-ink shadow-[inset_0_0_0_1px_hsl(var(--primary)/0.18)]'
                              : 'text-muted-foreground hover:bg-foreground/[0.05] hover:text-foreground',
                            collapsed && 'justify-center px-0',
                          )
                        }
                      >
                        {({ isActive }) => (
                          <>
                            {isActive && (
                              <span
                                aria-hidden="true"
                                className="absolute bottom-1.5 left-0 top-1.5 w-[2.5px] rounded-full bg-primary"
                              />
                            )}
                            <item.icon className="h-4 w-4 shrink-0" />
                            {!collapsed && <span className="min-w-0 flex-1 truncate">{label}</span>}
                            {showNew && !collapsed && (
                              <span className="shrink-0 rounded-full bg-primary/15 px-1.5 py-px text-[9.5px] font-semibold uppercase tracking-wide text-primary-ink">
                                {t('whatsNew.badge')}
                              </span>
                            )}
                            {showNew && collapsed && (
                              <span className="absolute right-2.5 top-1.5 h-1.5 w-1.5 rounded-full bg-primary" />
                            )}
                          </>
                        )}
                      </NavLink>
                    )
                  })}
                </div>
              </div>
            )
          })}
        </nav>

        {/* 底部固定「设置」入口 + 收起按钮 */}
        <div className="shrink-0 border-t border-border/60 p-2">
          {(() => {
            const settingsItem = NAV_ITEMS.find((n) => n.key === 'settings')!
            const label = t('nav.settings')
            const showNew = hasUnseenNavFeature('settings', seenFeatures)
            return (
              <NavLink
                to={settingsItem.to}
                title={label}
                className={({ isActive }) =>
                  cn(
                    'group relative flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-[13px] font-medium transition-all duration-150',
                    isActive
                      ? 'bg-primary/12 text-primary-ink shadow-[inset_0_0_0_1px_hsl(var(--primary)/0.18)]'
                      : 'text-muted-foreground hover:bg-foreground/[0.05] hover:text-foreground',
                    collapsed && 'justify-center px-0',
                  )
                }
              >
                {({ isActive }) => (
                  <>
                    {isActive && (
                      <span
                        aria-hidden="true"
                        className="absolute bottom-1.5 left-0 top-1.5 w-[2.5px] rounded-full bg-primary"
                      />
                    )}
                    <settingsItem.icon className="h-4 w-4 shrink-0" />
                    {!collapsed && <span className="min-w-0 flex-1 truncate">{label}</span>}
                    {showNew && !collapsed && (
                      <span className="shrink-0 rounded-full bg-primary/15 px-1.5 py-px text-[9.5px] font-semibold uppercase tracking-wide text-primary-ink">
                        {t('whatsNew.badge')}
                      </span>
                    )}
                    {showNew && collapsed && (
                      <span className="absolute right-2.5 top-1.5 h-1.5 w-1.5 rounded-full bg-primary" />
                    )}
                  </>
                )}
              </NavLink>
            )
          })()}
        </div>

        {/* 收起按钮 */}
        <button
          onClick={() => {
            setCollapsed((c) => {
              const next = !c
              try { localStorage.setItem('maskit_sidebar_collapsed', next ? '1' : '0') } catch {}
              return next
            })
          }}
          className={cn(
            'flex h-8 shrink-0 items-center justify-center border-t border-border/60 text-muted-foreground transition-colors hover:bg-muted/60 hover:text-foreground',
          )}
          title={collapsed ? t('layout.expandSidebar') : t('layout.collapseSidebar')}
        >
          <PanelLeft className={cn('h-3.5 w-3.5 transition-transform duration-300', collapsed && 'rotate-180')} />
        </button>
      </aside>

      {/* ===== 主区 ===== */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* 顶栏（48px 精简 4 组）：唯一主标题 + 宽敞拖拽留白 + 状态/启停融合胶囊 + 外观/更多浮层 + 窗口三键 */}
        <header
          className={cn(
            'vibrancy relative z-30 flex h-12 shrink-0 items-center border-b border-border/70',
            isCustomChrome ? 'gap-2 pl-5 pr-3' : 'gap-3 px-5',
          )}
        >
          {/* 1) 页面标题（全站唯一主标题，消除顶栏与页内双标题） */}
          <div
            data-tauri-drag-region={isCustomChrome || undefined}
            className={cn(
              'flex min-w-0 items-center gap-2 transition-opacity duration-150',
              isCustomChrome && 'select-none',
              isCustomChrome && !winState.focused && 'opacity-75',
            )}
          >
            <h1 className={cn('truncate text-[14px] font-semibold tracking-tight text-foreground', isCustomChrome && 'pointer-events-none')}>
              {pageTitle}
            </h1>
            {status && !isRunning && status.fallback_mode && (
              <span
                className={cn(
                  'hidden shrink-0 rounded-full border border-warning/30 bg-warning/10 px-2 py-0.5 text-micro font-medium text-warning-ink sm:inline-flex',
                  isCustomChrome && 'max-w-[140px] truncate lg:max-w-none',
                )}
                title={`${t('layout.fallbackPrefix')}${
                  status.fallback_mode === 'passthrough'
                    ? t('layout.fallbackPass')
                    : status.fallback_mode === 'error'
                      ? t('layout.fallback503')
                      : t('layout.fallbackBlock')
                }`}
              >
                {t('layout.fallbackPrefix')}
                {status.fallback_mode === 'passthrough'
                  ? t('layout.fallbackPass')
                  : status.fallback_mode === 'error'
                    ? t('layout.fallback503')
                    : t('layout.fallbackBlock')}
              </span>
            )}
          </div>

          {/* 2) 中间宽敞弹性拖拽区 */}
          <div
            data-tauri-drag-region={isCustomChrome || undefined}
            className={cn('h-full min-w-6 flex-1', isCustomChrome && 'select-none')}
          />

          {/* 3) 右侧精简控件组 */}
          <div className={cn('flex shrink-0 items-center', isCustomChrome ? 'gap-1.5' : 'gap-2')}>
            {/* // @guard G201 融合状态与启停胶囊：直通未脱敏为琥珀警示可点击，运行态微绿/悬浮危险红停止，停止态主色启动 */}
            {unmaskedPassthrough ? (
              <div className="flex shrink-0 items-center overflow-hidden rounded-full border border-warning/40 bg-warning/12">
                <button
                  type="button"
                  onClick={() => navigate('/settings?tab=advanced')}
                  title={t('layout.passthroughBadgeHint')}
                  className="flex h-7 items-center gap-1.5 px-2.5 text-xs font-semibold text-warning-ink transition-colors hover:bg-warning/20"
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-warning" />
                  <span>{t('layout.passthroughUnprotected')}</span>
                </button>
                <button
                  type="button"
                  onClick={toggleProxy}
                  disabled={!engineAvailable || isStarting || isStopping}
                  title={t('layout.stopProxy')}
                  aria-label={t('layout.stopProxy')}
                  className="flex h-7 w-7 items-center justify-center border-l border-warning/30 text-warning-ink transition-colors hover:bg-destructive/15 hover:text-destructive-ink disabled:opacity-50"
                >
                  {proxyBusy || isStopping ? <Loader2 className="h-3 w-3 animate-spin" /> : <Square className="h-2.5 w-2.5 fill-current" />}
                </button>
              </div>
            ) : (
              <Button
                size="sm"
                variant={isRunning ? 'outline' : 'default'}
                onClick={toggleProxy}
                disabled={!engineAvailable || isStarting || isStopping}
                loading={proxyBusy || isStarting || isStopping}
                title={isRunning ? t('layout.stopProxy') : t('layout.startProxy')}
                className={cn(
                  'group h-7 gap-1.5 rounded-full px-3 text-xs font-semibold transition-all duration-200',
                  showEngineError
                    ? 'border-destructive/40 bg-destructive/10 text-destructive-ink hover:bg-destructive/15'
                    : isStarting || isStopping
                      ? 'border-warning/35 bg-warning/10 text-warning-ink'
                      : isRunning
                        ? 'border-success/40 bg-success/10 text-success-ink shadow-sm hover:border-destructive/50 hover:bg-destructive/15 hover:text-destructive-ink hover:shadow-[0_0_12px_rgba(239,68,68,0.18)]'
                        : 'bg-primary text-primary-foreground shadow-[0_0_14px_rgba(10,132,255,0.32)] hover:bg-primary/90',
                )}
              >
                {!(proxyBusy || isStarting || isStopping) && (
                  <span
                    className={cn(
                      'h-1.5 w-1.5 rounded-full transition-colors',
                      showEngineError
                        ? 'bg-destructive animate-pulse'
                        : isRunning
                          ? 'bg-success group-hover:bg-destructive'
                          : 'bg-primary-foreground/85',
                    )}
                  />
                )}
                <span className={cn(isRunning && !showEngineError && !isStarting && !isStopping && 'group-hover:hidden')}>
                  {showEngineError
                    ? t('layout.engineErr')
                    : isStarting
                      ? t('layout.startingProxy')
                      : isStopping
                        ? t('layout.stoppingProxy')
                        : isRunning
                          ? t('layout.protectedRunning')
                          : t('layout.startProxy')}
                </span>
                {isRunning && !showEngineError && !isStarting && !isStopping && (
                  <span className="hidden items-center gap-1 group-hover:inline-flex">
                    <Square className="h-2.5 w-2.5 fill-current" />
                    {t('layout.stopProxy')}
                  </span>
                )}
              </Button>
            )}

            {/* 外观与偏好合一浮层（主题 + 语言 + 6 套壁纸预设 + 统一滑块） */}
            <AppearancePopover dark={dark} onToggleTheme={setTheme} />

            {/* 合并「更多与帮助」下拉菜单（帮助中心 / 新功能 / 检查更新 / GitHub / 赞助） */}
            {(() => {
              const unseenCount = countUnseenFeatures(seenFeatures, status?.version || shellVersion)
              const hasBadge = Boolean(updateVersion) || unseenCount > 0
              return (
                <div ref={moreMenuRef} className="relative">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => setMoreOpen((v) => !v)}
                    title={t('layout.moreMenu')}
                    aria-label={t('layout.moreMenu')}
                    aria-expanded={moreOpen}
                    className={cn(
                      'relative h-8 w-8 rounded-full px-0 text-muted-foreground hover:text-foreground',
                      moreOpen && 'bg-accent text-foreground',
                    )}
                  >
                    <MoreHorizontal className="h-4 w-4" />
                    {hasBadge && (
                      <span
                        aria-hidden="true"
                        className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-primary"
                      />
                    )}
                  </Button>
                  {moreOpen && (
                    <div
                      role="menu"
                      aria-label={t('layout.moreMenu')}
                      className="glass-overlay anim-popover-in absolute right-0 top-[calc(100%+8px)] z-[70] w-56 rounded-2xl border border-border/70 p-1.5 shadow-popover"
                    >
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setMoreOpen(false)
                          setHelpOpen(true)
                        }}
                        className="flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-[13px] font-medium text-foreground transition-colors hover:bg-foreground/[0.06]"
                      >
                        <CircleHelp className="h-4 w-4 shrink-0 text-muted-foreground" />
                        <span className="min-w-0 flex-1 truncate">{t('help.open')}</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setMoreOpen(false)
                          setWhatsNewOpen(true)
                        }}
                        className="flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-[13px] font-medium text-foreground transition-colors hover:bg-foreground/[0.06]"
                      >
                        <Sparkles className="h-4 w-4 shrink-0 text-primary-ink" />
                        <span className="min-w-0 flex-1 truncate">{t('whatsNew.title')}</span>
                        {unseenCount > 0 && (
                          <span className="shrink-0 rounded-full bg-primary/15 px-1.5 py-px text-micro font-semibold text-primary-ink">
                            {unseenCount}
                          </span>
                        )}
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        disabled={checkingUpdate}
                        onClick={() => {
                          if (updateVersion) {
                            setMoreOpen(false)
                            navigate(isTauri() ? '/settings?tab=about&install=1' : '/settings?tab=about')
                          } else {
                            void checkForUpdate()
                          }
                        }}
                        className="flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-[13px] font-medium text-foreground transition-colors hover:bg-foreground/[0.06] disabled:opacity-60"
                      >
                        {updateVersion ? (
                          <ArrowUpCircle className="h-4 w-4 shrink-0 text-primary-ink" />
                        ) : checkingUpdate ? (
                          <Loader2 className="h-4 w-4 shrink-0 animate-spin text-muted-foreground" />
                        ) : upToDateNotice ? (
                          <Check className="h-4 w-4 shrink-0 text-success-ink" />
                        ) : (
                          <RefreshCw className="h-4 w-4 shrink-0 text-muted-foreground" />
                        )}
                        <span className={cn('min-w-0 flex-1 truncate', updateVersion && 'text-primary-ink', upToDateNotice && 'text-success-ink')}>
                          {updateVersion
                            ? tf('layout.updateTo', { v: updateVersion })
                            : upToDateNotice
                              ? t('layout.upToDate')
                              : t('common.checkUpdate')}
                        </span>
                        {updateVersion && <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" />}
                      </button>
                      <div className="my-1 border-t border-border/50" />
                      <button
                        type="button"
                        role="menuitem"
                        onClick={async () => {
                          setMoreOpen(false)
                          const url = 'https://github.com/xiaYuTian11/maskit'
                          try {
                            const r = await shieldFetch('/api/open-url', {
                              method: 'POST',
                              body: JSON.stringify({ url }),
                            })
                            if (!(r as { ok?: boolean })?.ok) {
                              window.open(url, '_blank')
                            }
                          } catch {
                            window.open(url, '_blank')
                          }
                        }}
                        className="flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-[13px] font-medium text-foreground transition-colors hover:bg-foreground/[0.06]"
                      >
                        <GithubIcon className="h-4 w-4 shrink-0 text-muted-foreground" />
                        <span className="min-w-0 flex-1 truncate">GitHub</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          setMoreOpen(false)
                          try { localStorage.setItem('maskit_sponsor_seen', '1') } catch {}
                          setSponsorGlow(false)
                          setSponsorOpen(true)
                        }}
                        className="flex w-full items-center gap-2.5 rounded-xl px-2.5 py-2 text-left text-[13px] font-medium text-foreground transition-colors hover:bg-foreground/[0.06]"
                      >
                        <Heart className={cn('h-4 w-4 shrink-0 text-rose-500', sponsorGlow && 'sponsor-heart is-pulsing')} />
                        <span className="min-w-0 flex-1 truncate">{t('sponsor.title')}</span>
                      </button>
                    </div>
                  )}
                </div>
              )
            })()}

            <HelpCenter
              hideTrigger
              externalOpen={helpOpen}
              onExternalOpenChange={setHelpOpen}
              onRestartTour={() => {
                try { localStorage.removeItem(ONBOARDING_STORAGE_KEY) } catch {}
                void saveUiHints({ onboarding_completed: false })
                  .then(() => queryClient.invalidateQueries({ queryKey: ['proxyStatus'] }))
                  .catch(() => {})
                setOnboardingOpen(true)
              }}
              onOpenWhatsNew={() => setWhatsNewOpen(true)}
              unseenWhatsNewCount={countUnseenFeatures(seenFeatures, status?.version || shellVersion)}
            />

            {isCustomChrome && (
              <>
                <div className="mx-0.5 h-4 w-px shrink-0 bg-border/60" aria-hidden="true" />
                {/* 4) 与底部脱离 .vibrancy stacking context 的 fixed WindowControls 精确等宽占位 */}
                <div className="w-[104px] shrink-0" aria-hidden="true" />
              </>
            )}
          </div>
        </header>

        {originBlocked && (
          <div className="flex items-center justify-between border-b border-warning/40 bg-warning/15 px-4 py-2 text-xs text-warning-ink">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 shrink-0 text-warning-ink" />
              <span>{t('layout.originRejectedBanner')}</span>
            </div>
            <div className="flex items-center gap-2">
              <Button
                size="2xs"
                variant="outline"
                className="border-warning/50 hover:bg-warning/20"
                onClick={handleRescueOrigin}
                disabled={rescuingOrigin}
              >
                {rescuingOrigin ? t('common.loading') : t('layout.disableOriginCheckNow')}
              </Button>
              <button
                type="button"
                onClick={() => setOriginBlocked(false)}
                className="text-muted-foreground hover:text-foreground"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}

        {/* 内容区：Logs 页由自身定高容器进行虚拟滚动，其余页面由全宽 main 提供贴边自然滚动 */}
        <main
          className={cn(
            'min-h-0 flex-1',
            isLogsPage ? 'overflow-hidden' : 'overflow-y-auto'
          )}
        >
          <div
            key={routeLocation.pathname}
            className={cn(
              'animate-page-enter mx-auto w-full p-5 lg:p-8',
              isWidePage ? 'max-w-[1536px]' : 'max-w-6xl',
              isLogsPage ? 'h-full overflow-hidden flex flex-col' : 'min-h-full'
            )}
          >
            {statusError && (
              <Alert variant="destructive" className="mb-4 py-2.5">
                {tf('layout.connFail', { err: String(statusError).slice(0, 120) })}
              </Alert>
            )}
            <ErrorBoundary>
              {children}
            </ErrorBoundary>
          </div>
        </main>
      </div>
      <SponsorDialog open={sponsorOpen} onOpenChange={setSponsorOpen} />
      <SponsorNudge suppressed={Boolean(onboardingOpen || whatsNewOpen)} onSponsor={() => setSponsorOpen(true)} />

      <OnboardingWizard
        open={onboardingOpen}
        onOpenChange={setOnboardingOpen}
        firstRun={status ? isFirstInstallRun(status, ONBOARDING_STORAGE_KEY) : undefined}
        backendCompleted={status?.ui_hints?.onboarding_completed}
      />
      <WhatsNewDialog
        open={whatsNewOpen}
        onOpenChange={setWhatsNewOpen}
        currentVersion={status?.version || shellVersion}
        firstRun={status ? isFirstInstallRun(status, ONBOARDING_STORAGE_KEY) : undefined}
        uiHints={status?.ui_hints}
      />
      <FeatureSpotlight suppressed={Boolean(onboardingOpen || whatsNewOpen)} onOpenList={() => setWhatsNewOpen(true)} />
      {/* 必须 Portal 到 document.body：外层根节点带 isolate 会锁死层叠上下文，
          不跳出的话 DialogPortal(z-50) 与拖拽拦截层(z-[55]) 会盖住三键导致弹窗期无法点击。 */}
      {isCustomChrome && typeof document !== 'undefined' &&
        createPortal(
          <>
            <div className="pointer-events-auto fixed right-3 top-2 z-[60] flex items-center gap-1">
              <WindowControls maximized={winState.maximized} focused={winState.focused} />
            </div>
            {!winState.maximized && (
              <div
                aria-hidden="true"
                className={cn(
                  'pointer-events-none fixed inset-0 z-[70] ring-1 ring-inset',
                  dark ? 'ring-white/10' : 'ring-black/10',
                )}
              />
            )}
          </>,
          document.body,
        )}
    </div>
  )
}

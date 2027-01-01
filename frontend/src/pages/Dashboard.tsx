/**
 * 控制台（对标旧版概览仪表盘）：
 * - 大状态横幅：过滤状态 + 捕获模式 + 运行时长
 * - 6 张统计卡：今日请求 / 已脱敏 / 已还原回复 / 告警(4子项) / Token(输入输出) / 今日费用估算
 * - 前缀保真度卡：零改写透传率 / 占位符复用率 / 平均首个差异字节（MASK 事件诊断字段）
 * - 网关管理快捷操作：启停 / CA证书 / 健康检查 / 紧急恢复
 * - 核心安全防护策略：failClosed / responseScan / SSE / 流式排除 / 自启 / 自启代理
 * - 最近事件 7 列表格
 * - 向导横幅 / 自动恢复横幅 / 引擎错误横幅
 */
import { useEffect, useMemo, useRef, useState } from 'react'
import { useVisibility } from '@/lib/useVisibility'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from 'react-router-dom'
import {
  ShieldCheck,
  ShieldOff,
  Activity,
  Shield,
  Zap,
  Coins,
  AlertCircle,
  Globe,
  Clock,
  ArrowRight,
  ChevronRight,
  Loader2,
  LockKeyhole,
  Heart,
} from 'lucide-react'
import { getStatus, dismissAutoRecover } from '@/api/proxy'
import { getTodayStats, getRestoreItems, getConfig, saveConfig, getHealth, getStatsModels, getStatsHistory, type StatsHistoryPoint } from '@/api/settings'
import { getLogs } from '@/api/logs'
import { mergeMaskRestore, type MergedEvent } from '@/lib/log-events'
import { EventTypeIcon, EVENT_TYPE_META } from '@/components/events/EventTypeIcon'
import { OutcomeBadge } from '@/components/events/OutcomeBadge'
import { deriveOutcome, describeTerminal } from '@/lib/log-outcome'
import { EventDetailDialog } from '@/components/events/EventDetailDialog'
import { DiagnosticPreviewButton } from '@/components/settings/DiagnosticPreviewButton'
import { SponsorDialog } from '@/components/common/SponsorDialog'
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Card, CardContent } from '@/components/ui/card'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Alert, AlertTitle, AlertDescription } from '@/components/ui/alert'
import { RiskToggleConfirmDialog, type PendingRiskToggle } from '@/components/common/RiskToggleConfirmDialog'
import { riskConfirmDescKey } from '@/lib/risk-toggle'
import { Switch } from '@/components/ui/switch'
import { SegmentedControl } from '@/components/ui/segmented-control'
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table'
import { cn, formatCompactNumber, formatTokensShort } from '@/lib/utils'
import { isCredentialLabel, maskWord } from '@/lib/sensitive-word'
import { groupWordsByIngress, ingressQuery } from '@/lib/ingress-groups'
import { Hint } from '@/components/common/Hint'
import { StatCard } from '@/components/patterns/StatCard'
import { PageHeader } from '@/components/patterns/PageHeader'
import { SettingGroup, SettingRow } from '@/components/ui/setting-group'
import { toast } from '@/lib/toast'
import { useI18n } from '@/lib/i18n'
import { isTauri } from '@/lib/shield-fetch'
import { setAutostartTauri } from '@/lib/tauri'
import dayjs from 'dayjs'


/** 将引擎原始报错归类为人话标题（原始串折叠在技术详情里，不再 truncate 一整行让人看不懂） */
function classifyEngineErrorKey(raw: string): string {
  const s = String(raw || '').toLowerCase()
  if (/timeout|timed out|超时/.test(s)) return 'dash.errCategoryTimeout'
  if (/401|403|unauthorized|forbidden|api[_ -]?key|token|auth/.test(s)) return 'dash.errCategoryAuth'
  if (/eaddrinuse|address already in use|10048|port|端口/.test(s)) return 'dash.errCategoryPort'
  if (/econnrefused|connection refused|econnreset|network|unreachable|socket|getaddrinfo|ssl|tls|网络/.test(s)) return 'dash.errCategoryNetwork'
  return 'dash.errCategoryGeneric'
}

/** 运行时长格式化：秒 → HH:MM:SS */
function formatUptime(sec: number): string {
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  return [h, m, s].map((n) => String(n).padStart(2, '0')).join(':')
}

/** 耗时格式统一：<1s 毫秒；<60s 秒(1 位小数)；≥60s 分:秒（与 Logs 页完全对齐） */
const fmtMs = (ms?: number | null) => {
  if (ms == null) return '—'
  if (ms < 1000) return `${Math.round(ms)}ms`
  const s = ms / 1000
  if (s < 60) return `${s.toFixed(1)}s`
  const m = Math.floor(s / 60)
  return `${m}m${Math.round(s % 60)}s`
}

function renderStatValue(v?: string | null) {
  if (typeof v === 'string' && v.startsWith('$')) {
    return (
      <>
        <span className="mr-0.5 text-heading font-normal text-muted-foreground">$</span>
        <span>{v.slice(1)}</span>
      </>
    )
  }
  return v ?? '—'
}

/**
 * 自适应像素坐标趋势图 + 悬停读数。
 * viewBox 宽度取容器实测像素宽度、高度固定与 CSS 高度一致（h-36 = 144px），
 * 保证 SVG 视口宽高比恒等于实际像素宽高比：曲线始终铺满全宽、圆点恒为正圆不拉伸。
 * 严禁只靠 aspect-* + max-h 而不写 h-*：max-h 截断高度后会被等比缩放挤成中间一小段。
 */
/**
 * 今日小时曲线：后端 hour 粒度是「最近 N 小时滚动窗口」（非自然日 0 点起）且空小时不出桶，
 * 这里过滤到本地今日 0 点起，并补齐 0..当前小时的空桶（requests=0），
 * 避免把昨天同时段的量算进今日，或把稀疏小时直接连成一条误导斜线。
 */
function buildTodayHourlyPoints(raw: StatsHistoryPoint[], now: Date = new Date()): StatsHistoryPoint[] {
  const dayStart = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() / 1000
  const byHourStart = new Map<number, StatsHistoryPoint>()
  for (const p of raw) {
    const d = new Date(p.ts * 1000)
    if (d.getTime() / 1000 < dayStart) continue
    const hourStart = new Date(d.getFullYear(), d.getMonth(), d.getDate(), d.getHours()).getTime() / 1000
    byHourStart.set(hourStart, p)
  }
  const curHour = now.getHours()
  const out: StatsHistoryPoint[] = []
  for (let h = 0; h <= curHour; h++) {
    // 按本地日历小时构造，兼容存在夏令时的时区
    const ts = new Date(now.getFullYear(), now.getMonth(), now.getDate(), h).getTime() / 1000
    const hit = byHourStart.get(ts)
    const label = `${String(h).padStart(2, '0')}:00`
    out.push(
      hit
        ? { ...hit, ts, label }
        : { ts, label, requests: 0, mask_events: 0, restored: 0, alerts: 0 },
    )
  }
  return out
}

function Sparkline({ points }: { points: StatsHistoryPoint[] }) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const [W, setW] = useState(800)
  const H = 144
  const pad = { t: 12, r: 8, b: 8, l: 8 }

  useEffect(() => {
    const el = wrapRef.current
    if (!el) return
    const updateWidth = () => {
      const w = Math.round(el.getBoundingClientRect().width)
      if (w > 0) setW(w)
    }
    updateWidth()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(updateWidth)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const vals = points.map((p) => p.requests ?? 0)
  const max = Math.max(1, ...vals)
  const n = Math.max(1, vals.length - 1)
  const x = (i: number) => pad.l + (vals.length === 1 ? (W - pad.l - pad.r) / 2 : (i / n) * (W - pad.l - pad.r))
  const y = (v: number) => pad.t + (1 - v / max) * (H - pad.t - pad.b)

  let path = ''
  if (vals.length > 1) {
    path = `M ${x(0)} ${y(vals[0])}`
    for (let i = 0; i < vals.length - 1; i++) {
      const p0 = { x: x(Math.max(0, i - 1)), y: y(vals[Math.max(0, i - 1)]) }
      const p1 = { x: x(i), y: y(vals[i]) }
      const p2 = { x: x(i + 1), y: y(vals[i + 1]) }
      const p3 = { x: x(Math.min(vals.length - 1, i + 2)), y: y(vals[Math.min(vals.length - 1, i + 2)]) }
      const c1 = { x: p1.x + (p2.x - p0.x) / 6, y: p1.y + (p2.y - p0.y) / 6 }
      const c2 = { x: p2.x - (p3.x - p1.x) / 6, y: p2.y - (p3.y - p1.y) / 6 }
      path += ` C ${c1.x} ${c1.y}, ${c2.x} ${c2.y}, ${p2.x} ${p2.y}`
    }
  }
  const area = vals.length > 1 ? `${path} L ${x(vals.length - 1)} ${H - pad.b} L ${x(0)} ${H - pad.b} Z` : ''
  const last = vals.length - 1
  const activeIdx = hoverIdx !== null && hoverIdx >= 0 && hoverIdx < points.length ? hoverIdx : last
  const firstLabel = points[0]?.label ?? ''
  const lastLabel = points[last]?.label ?? ''

  return (
    <div ref={wrapRef} className="relative mt-2 w-full">
      {points.length > 0 && activeIdx >= 0 && (
        <div className="mb-1 flex items-center justify-end gap-2 text-2xs text-muted-foreground tabular-nums">
          <span>{points[activeIdx]?.label}</span>
          <span className="font-semibold text-foreground">{(points[activeIdx]?.requests ?? 0).toLocaleString()}</span>
        </div>
      )}
      <svg
        viewBox={`0 0 ${W} ${H}`}
        className="block h-36 w-full"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="spark-fill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="hsl(var(--primary))" stopOpacity="0.28" />
            <stop offset="100%" stopColor="hsl(var(--primary))" stopOpacity="0" />
          </linearGradient>
        </defs>
        <line x1={pad.l} y1={H - pad.b} x2={W - pad.r} y2={H - pad.b} stroke="hsl(var(--border))" strokeOpacity="0.5" strokeWidth="1" />
        {area && <path d={area} fill="url(#spark-fill)" />}
        {path && (
          <path
            d={path}
            fill="none"
            stroke="hsl(var(--primary))"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )}
        {activeIdx >= 0 && points.length > 0 && (
          <>
            {hoverIdx !== null && (
              <line
                x1={x(activeIdx)}
                y1={pad.t}
                x2={x(activeIdx)}
                y2={H - pad.b}
                stroke="hsl(var(--primary))"
                strokeOpacity="0.35"
                strokeDasharray="3 3"
              />
            )}
            <circle
              cx={x(activeIdx)}
              cy={y(vals[activeIdx])}
              r="4.5"
              fill="hsl(var(--primary))"
              stroke="hsl(var(--card))"
              strokeWidth="2"
            />
          </>
        )}
        {points.map((p, i) => {
          const sliceW = vals.length > 1 ? (W - pad.l - pad.r) / (vals.length - 1) : W
          return (
            <rect
              key={p.label + i}
              x={Math.max(0, x(i) - sliceW / 2)}
              y={0}
              width={sliceW}
              height={H}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
            />
          )
        })}
      </svg>
      {points.length > 0 && (
        <div className="mt-1 flex items-center justify-between text-2xs text-muted-foreground">
          <span>{firstLabel}</span>
          {vals.length > 1 && <span>{lastLabel}</span>}
        </div>
      )}
    </div>
  )
}

export default function Dashboard() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { t, tf, lang } = useI18n()
  // 页面隐藏时停止轮询；可见时自动刷新
  const { hidden } = useVisibility()

  const { data: status } = useQuery({
    queryKey: ['proxyStatus'],
    queryFn: getStatus,
    refetchInterval: (query) => {
      if (hidden) return false
      const s = query.state.data
      if (s === undefined || s.proxy_starting || s.proxy_stopping) return 1000
      return 5000
    },
  })

  const isStarting = (status === undefined) || !!status?.proxy_starting
  const isStopping = !!status?.proxy_stopping
  const [statsRange, setStatsRange] = useState<'today' | '7d' | '30d'>('today')
  const [sponsorOpen, setSponsorOpen] = useState(false)
  const { data: stats } = useQuery({
    queryKey: ['todayStats', statsRange],
    queryFn: () => getTodayStats(statsRange === 'today' ? undefined : statsRange),
    refetchInterval: hidden ? false : 10000,
  })
  // 「今日 Token 用量」固定显示今日口径：stats 在 7d/30d 下是区间汇总，
  // 不能直接当今日 Token；仅在非今日区间补拉今日值（复用同一缓存键，今日区间下不启用、不重复发请求）。
  const { data: todayOnlyStats } = useQuery({
    queryKey: ['todayStats', 'today'],
    queryFn: () => getTodayStats(undefined),
    enabled: statsRange !== 'today',
    refetchInterval: hidden ? false : 10000,
  })
  const effectiveTodayStats = statsRange === 'today' ? stats : todayOnlyStats
  const { data: cfg } = useQuery({ queryKey: ['config'], queryFn: getConfig, refetchInterval: hidden ? false : 120000 })
  // 用户显式标记为「凭据类」的自定义分类：展示层必须与引擎同一口径打码，
  // 否则命中这类词的记录会在「显示明文」开关下被展开。
  const credCats = cfg?.credential_categories ?? []

  // 写队列健康（drops/dead_letters/restarts > 0 时显示告警横幅）
  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: getHealth,
    refetchInterval: hidden ? false : 60000,
  })
  const ws = health?.writer_stats
  const hasWriterIssues = ws && (
    (ws.event_writer?.drops ?? 0) > 0 ||
    (ws.audit_writer?.drops ?? 0) > 0 ||
    (ws.event_writer?.dead_letters ?? 0) > 0 ||
    (ws.audit_writer?.dead_letters ?? 0) > 0 ||
    (ws.event_writer?.restarts ?? 0) > 0 ||
    (ws.audit_writer?.restarts ?? 0) > 0
  )

  const running = status?.proxy_running ?? false
  const filterOn = status?.filter_enabled ?? true

  const { data: recentLogs } = useQuery({
    queryKey: ['recentLogs'],
    // 需拉足量原始事件再合并 MASK/RESTORE：若只拉 limit=10 条原始事件，
    // 合并成「一次请求一行」后可能只剩 5 行。拉 40 条再合并取最新 10 行，
    // 与 Logs 页口径一致（同 sid 链路合成一行、最新 ts 在前）。
    queryFn: () => getLogs({ limit: 40, slim: true }),
    refetchInterval: hidden ? false : 5000,
  })

  // 今日费用估算（数据源 /api/stats/models?days=1，价格估算非真实账单）
  const { data: costData } = useQuery({
    queryKey: ['statsModels', '1'],
    queryFn: () => getStatsModels(1),
    refetchInterval: hidden ? false : 60000,
  })

  const [maskedOpen, setMaskedOpen] = useState(false)
  const [restoredOpen, setRestoredOpen] = useState(false)
  // 明文显示开关：默认打码，普通 PII 可切换；凭据类恒打码（安全红线）
  const [maskedPlain, setMaskedPlain] = useState(false)
  const [restoredPlain, setRestoredPlain] = useState(false)
  // 行点击详情弹窗（复用 Logs 页的 EventDetailDialog）
  const [detailSeq, setDetailSeq] = useState<number | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const { data: restoreItems } = useQuery({
    queryKey: ['restoreItems'],
    queryFn: () => getRestoreItems(200),
    enabled: restoredOpen,
  })


  const dismiss = async () => {
    try {
      await dismissAutoRecover()
      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
    } catch {
      // 忽略
    }
  }

  const [pendingRisk, setPendingRisk] = useState<PendingRiskToggle | null>(null)
  const [errDetailOpen, setErrDetailOpen] = useState(false)
  const [alertsExpanded, setAlertsExpanded] = useState(false)

  const performToggle = async (key: string, v: boolean) => {
    if (!cfg) return
    try {
      // 自启走 Tauri IPC
      if (key === 'autostart' && isTauri()) {
        await setAutostartTauri(v)
      }
      const r = await saveConfig({ [key]: v })
      if (!r.ok) toast(r.error || t('common.saveFail'), 'error')
      else toast(t('common.saved'))
      queryClient.invalidateQueries({ queryKey: ['config'] })
      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
    } catch (e) {
      toast(tf('common.saveFailWith', { e: String(e) }), 'error')
    }
  }

  const toggle = (key: string, v: boolean) => {
    const labelMap: Record<string, string> = {
      fail_closed: t('dash.failClosed'),
      response_scan: t('dash.respScan'),
    }
    if (riskConfirmDescKey(key, v)) {
      setPendingRisk({
        key,
        label: labelMap[key] || key,
        value: v,
        onConfirm: () => {
          void performToggle(key, v)
        },
      })
      return
    }
    void performToggle(key, v)
  }

  const dismissWizard = async () => {
    if (!cfg) return
    try {
      await saveConfig({ wizard_done: true })
      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
    } catch {
      // 忽略
    }
  }

  const tokensTotal = (effectiveTodayStats?.tokens.prompt ?? 0) + (effectiveTodayStats?.tokens.completion ?? 0)

  // 最近事件：合并 MASK/RESTORE 成「一次请求一行」并取最新 10 行（与 Logs 页同口径）。
  // nowSec 与行一起返回：结论里的「进行中 / 未完成」需要它，且必须与筛选用同一个值。
  const { rows: recentMerged, nowSec } = useMemo(() => {
    const now = Date.now() / 1000
    return { rows: mergeMaskRestore(recentLogs?.events ?? [], { nowSec: now }).slice(0, 10), nowSec: now }
  }, [recentLogs?.events])

  /**
   * 状态列文案（无 HTTP 码时的回退）：终态归因 → 原始 status 语义。
   * 与 Logs 页同一口径：CANCEL/ERR 显示「客户端断开 / 上游静默 106s / 域名解析失败」，
   * 而不是旧实现那句 `String(status).slice(0, 6)`（把 restored 截成 restor）。
   */
  const statusText = (e: MergedEvent): string | null => {
    const term = describeTerminal(e)
    if (term) return term.vars ? tf(term.key, term.vars) : t(term.key)
    if (e.status) {
      return e.status === 'no_placeholder_in_response'
        ? t('logs.statusNoRestore')
        : e.status === 'no_sensitive_data'
          ? t('logs.statusNoSensitive')
          : String(e.status)
    }
    return null
  }

  // 今日费用估算：读 /api/stats/models?days=1（today 自然日），只计已定价模型
  const todayCostModels = costData?.models ?? []
  const todayCost = todayCostModels.reduce((s, m) => s + (m.priced ? (m.cost_usd ?? 0) : 0), 0)
  const todayPricedCount = todayCostModels.filter((m) => m.priced).length
  // 有请求但一个模型都没定价 → 费用估算不可用（不展示假 0 账单）
  const todayCostUnavailable =
    todayCostModels.length > 0 && todayPricedCount === 0
  const todayCostReady = Boolean(costData)

  const unitSystem = t('stats.unitSystem') === 'si' ? 'si' : 'cjk'
  const reqNum = formatCompactNumber(stats?.requests ?? 0, unitSystem)
  const maskNum = formatCompactNumber(stats?.mask_events ?? 0, unitSystem)
  const restoreNum = formatCompactNumber(stats?.restored ?? 0, unitSystem)
  const alertNum = formatCompactNumber(stats?.alerts ?? 0, unitSystem)
  // 趋势卡与下方 KPI 卡共用一个区间控件：「今日」画今日 0 点到当前小时的小时曲线，
  // 不再退化成近 7 天（否则「今日」与「近7天」大数字、副标题、曲线完全一样）。
  const trendDays: 7 | 30 = statsRange === '30d' ? 30 : 7
  const trendGranularity: 'day' | 'hour' = statsRange === 'today' ? 'hour' : 'day'
  // hour 粒度下 days 参数表示小时数：24h 滚动窗口必然覆盖本地今日 0 点至今，过滤在下方 useMemo 完成
  const trendWindow = trendGranularity === 'hour' ? 24 : trendDays
  const { data: trendData } = useQuery({
    queryKey: ['statsHistory', trendGranularity, trendWindow],
    queryFn: () => getStatsHistory(trendWindow, trendGranularity),
    refetchInterval: hidden ? false : 60000,
  })
  const rawTrendPoints = useMemo(() => trendData?.data ?? [], [trendData])
  const trendPoints = useMemo(
    () => (trendGranularity === 'hour' ? buildTodayHourlyPoints(rawTrendPoints) : rawTrendPoints),
    [trendGranularity, rawTrendPoints],
  )
  // 副指标必须与曲线同口径：它们原先取自 stats（跟随下方 6 卡的区间），
  // 于是「近 7 天 7,990」下面挂着「已脱敏 1,284」，两个数说的不是同一件事。
  const trendTotals = useMemo(
    () =>
      trendPoints.reduce(
        (acc, p) => ({
          requests: acc.requests + (p.requests ?? 0),
          masks: acc.masks + (p.mask_events ?? 0),
          restored: acc.restored + (p.restored ?? 0),
          alerts: acc.alerts + (p.alerts ?? 0),
        }),
        { requests: 0, masks: 0, restored: 0, alerts: 0 },
      ),
    [trendPoints],
  )
  // 「今日」大数字直接取 today_stats.requests，与下方「今日请求」卡严格一致。
  const heroRequests = statsRange === 'today' ? (stats?.requests ?? 0) : trendTotals.requests
  // 环比：日粒度下最后一点 vs 前一点。没有前一日样本就不显示 —— 不拿 0 当分母，
  // 也不在没有数据时编一个趋势出来。「今日」是小时粒度且当前小时未走完，
  // 不显示环比（避免凌晨拿刚过去几十秒比昨天全天、恒显 ↓100%）。
  const trendDelta = useMemo(() => {
    if (statsRange === 'today') return null
    if (trendPoints.length < 2) return null
    const prev = trendPoints[trendPoints.length - 2]?.requests ?? 0
    const cur = trendPoints[trendPoints.length - 1]?.requests ?? 0
    if (prev <= 0) return null
    return Math.round(((cur - prev) / prev) * 100)
  }, [statsRange, trendPoints])

  const tokenNum = formatCompactNumber(tokensTotal, unitSystem)

  // 6 张统计卡（i18n）。字段即 <StatCard> 的入参，样式一律由组件决定，
  // 这里只描述数据——旧版每个元素还带 icon/iconBg/num（渲染类名），
  // 一处视觉结果散在数组里，改版时最容易漏。
  interface DashStatCard {
    label: string
    icon?: React.ComponentType<{ className?: string }>
    iconTone?: 'primary' | 'success' | 'warning' | 'muted'
    value: string
    fullValue?: string
    isCompact?: boolean
    hint?: string
    hintTitle?: string
    sub?: { label: string; value: number | string; title?: string }[]
    tone?: 'warning' | 'danger'
    to?: string
    onClick?: () => void
  }
  const hasAlert = (stats?.alerts ?? 0) > 0
  const alertSubAll = [
    { label: t('dash.blocked'), value: Number(stats?.blocked ?? ((stats as Record<string, unknown> | undefined)?.by_type as Record<string, {events:number}> | undefined)?.BLOCK?.events ?? 0) },
    { label: t('dash.restoreFail'), value: Number(stats?.restore_failed ?? 0), title: t('logs.unresolvedHint') },
    { label: t('dash.errors'), value: Number(((stats as Record<string, unknown> | undefined)?.by_type as Record<string, {events:number}> | undefined)?.ERR?.events ?? 0) },
    { label: t('dash.respWarn'), value: Number(((stats as Record<string, unknown> | undefined)?.by_type as Record<string, {events:number}> | undefined)?.SCAN_WARN?.events ?? 0) },
    { label: t('dash.egressNote'), value: Number(stats?.flagged ?? ((stats as Record<string, unknown> | undefined)?.by_type as Record<string, {events:number}> | undefined)?.EGRESS_NOTE?.events ?? 0), title: t('dash.egressNoteHint') },
    { label: t('dash.foreignTokens'), value: Number(stats?.restore_by_status?.foreign ?? 0), title: t('dash.foreignTokensHint') },
  ]
  const alertSubVisible = alertSubAll.filter((item) => item.value > 0).slice(0, 3)

  const statCards: DashStatCard[] = [
    {
      label: statsRange === 'today' ? t('dash.reqToday') : statsRange === '7d' ? t('dash.req7d') : t('dash.req30d'),
      icon: Activity,
      value: reqNum.compact,
      fullValue: reqNum.full,
      isCompact: reqNum.isCompact,
      hint: t('dash.reqHint'),
      to: '/logs',
    },
    {
      label: t('dash.maskedReq'),
      icon: Shield,
      iconTone: 'primary',
      value: maskNum.compact,
      fullValue: maskNum.full,
      isCompact: maskNum.isCompact,
      hint: `${t('dash.maskedHint')} ${formatTokensShort(stats?.masked_items ?? 0, unitSystem)}`,
      hintTitle: `${t('dash.maskedHint')} ${(stats?.masked_items ?? 0).toLocaleString()}`,
      onClick: () => setMaskedOpen(true),
    },
    {
      label: t('dash.restored'),
      icon: ShieldCheck,
      iconTone: 'success',
      value: restoreNum.compact,
      fullValue: restoreNum.full,
      isCompact: restoreNum.isCompact,
      hint: t('dash.restoredHint'),
      onClick: () => setRestoredOpen(true),
    },
    {
      label: t('dash.alerts'),
      icon: AlertCircle,
      iconTone: hasAlert ? 'warning' : 'muted',
      value: alertNum.compact,
      fullValue: alertNum.full,
      isCompact: alertNum.isCompact,
      ...(alertSubVisible.length > 0 ? { sub: alertSubVisible } : { hint: t('dash.noAlertHint') }),
      tone: hasAlert ? 'warning' : undefined,
      to: '/logs',
    },
  ]

  // 聚合顶部横幅：首屏最多展示 1 条，其余折叠到 +N 展开列表
  type BannerItem = { id: string; node: React.ReactNode }
  const banners: BannerItem[] = []
  if (status?.last_error && !status.auto_recover_fail) {
    banners.push({
      id: 'engine-error',
      node: (
        <Alert
          variant="destructive"
          action={
            <div className="flex flex-wrap items-center gap-2">
              <Button size="xs" variant="ghost" className="h-7 text-xs text-destructive-ink" onClick={() => setErrDetailOpen((v) => !v)}>
                <ChevronRight className={cn('mr-0.5 h-3.5 w-3.5 transition-transform', errDetailOpen && 'rotate-90')} />
                {t('dash.errDetailToggle')}
              </Button>
              <Button asChild size="xs" variant="outline" className="h-7 border-destructive/30 bg-card/80">
                <Link to="/logs">{t('dash.errViewLogs')}</Link>
              </Button>
              <DiagnosticPreviewButton />
            </div>
          }
        >
          <AlertTitle>{t(classifyEngineErrorKey(status.last_error))}</AlertTitle>
          <AlertDescription className="text-foreground/85">{t('dash.engineErrorHint')}</AlertDescription>
          {errDetailOpen && (
            <pre className="mt-2 max-h-36 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-destructive/20 bg-background/70 p-2.5 font-mono text-2xs text-foreground/90">
              {status.last_error}
            </pre>
          )}
        </Alert>
      ),
    })
  }
  if (status?.auto_recover_fail) {
    banners.push({
      id: 'auto-recover-fail',
      node: (
        <Alert
          variant="destructive"
          onClose={() => void dismiss()}
          closeLabel={t('common.close')}
          action={
            <Button asChild size="xs" variant="outline" className="h-7 border-destructive/30 bg-card/80">
              <Link to="/logs">{t('dash.errViewLogs')}</Link>
            </Button>
          }
        >
          <AlertTitle>{t('dash.autoRecoverFailTitle')}</AlertTitle>
          <AlertDescription className="whitespace-pre-wrap break-words text-foreground/85">
            {status.auto_recover_fail}
          </AlertDescription>
        </Alert>
      ),
    })
  }
  if (status?.ext_token_reject_active) {
    banners.push({
      id: 'ext-token-reject',
      node: (
        <Alert
          variant="warning"
          action={
            <Button asChild size="xs" variant="outline" className="border-warning/40 bg-card/80">
              <Link to="/settings?tab=extension">{t('extAuth.goSettings')}</Link>
            </Button>
          }
        >
          <AlertTitle>{t('extAuth.title')}</AlertTitle>
          <AlertDescription className="text-foreground/85">{t('extAuth.bannerDesc')}</AlertDescription>
        </Alert>
      ),
    })
  }
  if (status?.panel_token_env_rejected) {
    banners.push({ id: 'panel-token', node: <Alert variant="warning">{t('dash.panelTokenRejected')}</Alert> })
  }
  if (hasWriterIssues) {
    banners.push({
      id: 'writer-issue',
      node: (
        <Alert variant="warning">
          <AlertDescription className="text-foreground/90">
            {t('dash.writerIssue')}
            {ws.event_writer?.drops ? tf('dash.writerDropped', { n: ws.event_writer.drops }) : ''}
            {ws.audit_writer?.drops ? ` / ${tf('dash.writerAuditDropped', { n: ws.audit_writer.drops })}` : ''}
            {ws.event_writer?.dead_letters ? ` / ${tf('dash.writerDead', { n: ws.event_writer.dead_letters })}` : ''}
            {ws.event_writer?.restarts ? ` / ${tf('dash.writerRestarts', { n: ws.event_writer.restarts })}` : ''}
            {t('dash.writerLost')}
          </AlertDescription>
        </Alert>
      ),
    })
  }
  if (Boolean(status?.egress_proxy?.enabled) && (status?.egress_proxy_users ?? []).length === 0) {
    banners.push({
      id: 'egress-no-user',
      node: (
        <Alert
          variant="warning"
          action={
            <Button asChild size="xs" variant="outline" className="border-warning/40 bg-card/80">
              <Link to="/settings">{t('settings.clients.goToEgressSetting')}</Link>
            </Button>
          }
        >
          {t('dash.egressNoUserNotice')}
        </Alert>
      ),
    })
  }
  if (!status?.egress_proxy?.enabled && (status?.egress_proxy_users ?? []).length > 0) {
    banners.push({
      id: 'egress-unconfigured',
      node: (
        <Alert
          variant="warning"
          action={
            <Button asChild size="xs" variant="outline" className="border-warning/40 bg-card/80">
              <Link to="/settings">{t('settings.clients.goToEgressSetting')}</Link>
            </Button>
          }
        >
          {tf('dash.egressNotConfiguredNotice', { list: status!.egress_proxy_users.join(lang === 'en' ? ', ' : '、') })}
        </Alert>
      ),
    })
  }
  if (status?.auto_recovered_at && !status.auto_recover_fail) {
    banners.push({
      id: 'auto-recovered',
      node: (
        <Alert variant="success" onClose={() => void dismiss()} closeLabel={t('common.close')}>
          {tf('dash.autoRecovered', { time: status.auto_recovered_at ? dayjs.unix(status.auto_recovered_at).format('HH:mm:ss') : '—' })}
        </Alert>
      ),
    })
  }
  if (status?.wizard_recommended) {
    banners.push({
      id: 'wizard',
      node: (
        <Alert
          variant="info"
          icon={<span className="flex h-5 w-5 items-center justify-center rounded-full bg-primary text-xs font-bold text-primary-foreground">1</span>}
          onClose={dismissWizard}
          closeLabel={t('common.close')}
          action={
            <Button asChild size="xs" variant="outline" className="border-primary/30 bg-card/80">
              <Link to="/clients">{t('dash.goConfig')}</Link>
            </Button>
          }
        >
          <AlertTitle>{t('dash.wizardTitle')}</AlertTitle>
          <AlertDescription className="text-foreground/80">{t('dash.wizardSteps')}</AlertDescription>
        </Alert>
      ),
    })
  }

  return (
    <div className="space-y-4">
      <PageHeader title={t('nav.dashboard')} subtitle={t('dash.subtitle')} />

      {/* ===== 聚合顶部提示：最多展示 1 条，其余折叠为 +N ===== */}
      {banners.length > 0 && (
        <div className="space-y-2">
          {banners[0].node}
          {banners.length > 1 && (
            <div>
              <button
                type="button"
                onClick={() => setAlertsExpanded((v) => !v)}
                className="inline-flex items-center gap-1 rounded-full border border-border/70 bg-card/70 px-2.5 py-0.5 text-2xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <ChevronRight className={cn('h-3 w-3 transition-transform', alertsExpanded && 'rotate-90')} />
                {alertsExpanded ? t('dash.collapseAlerts') : tf('dash.moreAlerts', { n: banners.length - 1 })}
              </button>
              {alertsExpanded && (
                <div className="mt-2 space-y-2">
                  {banners.slice(1).map((b) => (
                    <div key={b.id}>{b.node}</div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ===== Hero 态势焦点卡（唯一 .hero-glass）：融合状态 + 统一时间切换 + 等比 Sparkline ===== */}
      <Card className="hero-glass overflow-hidden border bg-card shadow-card">
        <CardContent className="p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            {/* 左侧：状态与趋势主读数 */}
            <div className="min-w-0 flex-1 space-y-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <div
                  className={cn(
                    'flex h-8 w-8 shrink-0 items-center justify-center rounded-lg',
                    isStarting || isStopping
                      ? 'bg-warning/12 text-warning-ink'
                      : running && filterOn
                        ? 'bg-primary/12 text-primary-ink'
                        : running
                          ? 'bg-warning/12 text-warning-ink'
                          : 'bg-muted text-muted-foreground',
                  )}
                >
                  {isStarting || isStopping ? (
                    <Loader2 className="h-4 w-4 animate-spin" />
                  ) : running && filterOn ? (
                    <ShieldCheck className="h-4 w-4" />
                  ) : (
                    <ShieldOff className="h-4 w-4" />
                  )}
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-title font-semibold tracking-tight text-foreground">
                      {isStarting
                        ? t('dash.startingTitle')
                        : isStopping
                          ? t('layout.stoppingProxy')
                          : !running
                            ? t('dash.proxyStoppedTitle')
                            : filterOn
                              ? t('dash.filterOn')
                              : t('dash.filterOff')}
                    </span>
                    {running && !isStarting && (
                      <span className="rounded-md border border-border/70 bg-inset px-1.5 py-px text-micro font-medium text-muted-foreground">
                        {t(`dash.captureMode.${status?.capture_mode ?? 'reverse'}`)}
                      </span>
                    )}
                    <span className="inline-flex items-center gap-1 text-2xs tabular-nums text-muted-foreground">
                      <Clock className="h-3 w-3" />
                      {isStarting ? t('dash.starting') : running ? formatUptime(status?.uptime ?? 0) : '—'}
                    </span>
                  </div>
                </div>
              </div>

              <div>
                <div className="flex flex-wrap items-baseline gap-3">
                  <div
                    className="text-4xl font-bold leading-none tabular-nums tracking-tighter text-foreground sm:text-[42px]"
                    title={String(heroRequests)}
                  >
                    {formatCompactNumber(heroRequests, unitSystem).compact}
                  </div>
                  {trendDelta !== null && (
                    <span
                      className={cn(
                        'text-xs font-semibold tabular-nums',
                        trendDelta > 0
                          ? 'text-success-ink'
                          : trendDelta < 0
                            ? 'text-destructive-ink'
                            : 'text-muted-foreground',
                      )}
                    >
                      {trendDelta > 0 ? '↑' : trendDelta < 0 ? '↓' : '·'} {Math.abs(trendDelta)}%
                    </span>
                  )}
                  <span className="text-2xs font-medium text-muted-foreground">
                    {statsRange === 'today' ? t('dash.statsToday') : statsRange === '7d' ? t('dash.stats7d') : t('dash.stats30d')}
                  </span>
                </div>
                <div className="mt-2.5 flex flex-wrap items-center gap-x-5 gap-y-1.5 text-xs text-muted-foreground">
                  <span className="inline-flex items-center gap-1.5">
                    <Zap className="h-3 w-3 text-muted-foreground" />
                    {t('dash.tokenToday')}{' '}
                    <b className="font-semibold tabular-nums text-foreground" title={`${tokensTotal.toLocaleString()}`}>
                      {tokenNum.compact}
                    </b>
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <Coins className="h-3 w-3 text-muted-foreground" />
                    {t('dash.costToday')}{' '}
                    <b className="font-semibold tabular-nums text-foreground">
                      {!todayCostReady || todayCostUnavailable ? '—' : `$${Number(todayCost || 0).toFixed(4)}`}
                    </b>
                  </span>
                  {Boolean(status?.egress_proxy?.enabled) && (status?.egress_proxy_users ?? []).length > 0 && (
                    <span className="inline-flex items-center gap-1.5 text-warning-ink">
                      <Globe className="h-3 w-3" />
                      {t('dash.egressOn')}{status!.egress_proxy_users.join(lang === 'en' ? ', ' : '、')}
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* 右侧：全页唯一时间区间切换 */}
            <SegmentedControl
              size="sm"
              ariaLabel={t('dash.statsToday')}
              value={statsRange}
              onChange={(v) => setStatsRange(v)}
              options={[
                { value: 'today', label: t('dash.today') },
                { value: '7d', label: t('dash.7d') },
                { value: '30d', label: t('dash.30d') },
              ]}
            />
          </div>

          <Sparkline points={trendPoints} />
        </CardContent>
      </Card>

      {/* ===== 4 张等高核心 KPI 卡 ===== */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {statCards.map((c) => {
          const interactive = !!(c.to || c.onClick)
          const card = (
            <StatCard
              label={c.label}
              {...(c.icon ? { icon: c.icon } : {})}
              {...(c.iconTone ? { iconTone: c.iconTone } : {})}
              value={c.isCompact ? renderStatValue(c.value) : c.value}
              {...(c.isCompact && c.fullValue ? { fullValue: c.fullValue } : {})}
              {...(c.sub ? { sub: c.sub } : {})}
              {...(c.hint ? { hint: c.hint } : {})}
              {...(c.hintTitle ? { hintTitle: c.hintTitle } : {})}
              {...(c.tone ? { tone: c.tone } : {})}
              interactive={interactive}
              {...(c.onClick ? { onClick: c.onClick } : {})}
            />
          )
          return c.to
            ? <Link key={c.label} to={c.to} className="block h-full">{card}</Link>
            : <div key={c.label} className="h-full">{card}</div>
        })}
      </div>

      {/* 赞助软文案 */}
      {(stats?.masked_items ?? 0) >= 100 && (
        <div className="flex flex-wrap items-center gap-2 px-1 text-2xs text-muted-foreground">
          <Heart className="h-3.5 w-3.5 shrink-0 text-rose-500" />
          <span>
            {tf('dash.sponsorThanks', {
              n: formatCompactNumber(stats?.masked_items ?? 0, unitSystem).compact,
            })}
          </span>
          <button
            type="button"
            onClick={() => setSponsorOpen(true)}
            className="font-medium text-primary-ink underline-offset-2 hover:underline"
          >
            {t('sponsor.nudgeCta')}
          </button>
          <span>{t('dash.sponsorVoluntary')}</span>
        </div>
      )}
      <SponsorDialog open={sponsorOpen} onOpenChange={setSponsorOpen} />
      <RiskToggleConfirmDialog pending={pendingRisk} onClose={() => setPendingRisk(null)} />

      {/* ===== 8:4 非对称双栏：左最近事件 6 列 / 右快捷策略 + 活跃客户端 ===== */}
      <div className="grid gap-4 lg:grid-cols-12">
        <Card className="overflow-hidden border bg-card shadow-card lg:col-span-8">
          <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
            <div className="flex items-center gap-2.5">
              <h2 className="text-title font-semibold text-foreground">{t('dash.recentLogs')}</h2>
              <span className="rounded-full border border-border/60 bg-inset px-2 py-px font-mono text-micro text-muted-foreground">{t('dash.livePush')}</span>
            </div>
            <Link to="/logs" className="flex items-center gap-1 text-xs font-semibold text-primary-ink hover:underline">
              {t('dash.viewAll')} <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          <div className="overflow-x-auto">
            <Table className="w-full text-sm">
              <TableHeader>
                <TableRow className="border-b border-border/60 bg-inset">
                  <TableHead className="w-[70px] px-3 py-2 text-left text-2xs font-medium text-muted-foreground">{t('logs.colTime')}</TableHead>
                  <TableHead className="w-[88px] px-3 py-2 text-left text-2xs font-medium text-muted-foreground">{t('logs.colResult')}</TableHead>
                  <TableHead className="w-[90px] px-3 py-2 text-left text-2xs font-medium text-muted-foreground">{t('logs.colUpstream')}</TableHead>
                  <TableHead className="min-w-[140px] px-3 py-2 text-left text-2xs font-medium text-muted-foreground">{t('logs.colModel')}</TableHead>
                  <TableHead className="w-[120px] px-3 py-2 text-left text-2xs font-medium text-muted-foreground">{t('logs.colSummary')}</TableHead>
                  <TableHead className="w-[78px] px-3 py-2 text-right text-2xs font-medium text-muted-foreground">{t('logs.colDuration')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {recentMerged.map((e) => (
                  <TableRow
                    key={e.seq}
                    className="cursor-pointer border-b border-border/40 text-body transition-colors hover:bg-foreground/[0.04]"
                    onClick={() => { setDetailSeq(e._detailSeq ?? e.seq); setDetailOpen(true) }}
                  >
                    <TableCell className="whitespace-nowrap px-3 py-2 tabular-nums text-2xs text-muted-foreground">
                      <div className="flex flex-col leading-tight">
                        <span>{e.ts ? dayjs(e.ts * 1000).format('HH:mm:ss') : '—'}</span>
                        <span className="opacity-65">{e.ts ? dayjs(e.ts * 1000).format('MM-DD') : ''}</span>
                      </div>
                    </TableCell>
                    <TableCell className="px-3 py-2">
                      <span className="flex items-center gap-1.5">
                        <span className="shrink-0" title={t(EVENT_TYPE_META[e.type]?.labelKey ?? e.type)}>
                          <EventTypeIcon type={e.type} className="h-3 w-3 opacity-60" />
                        </span>
                        <OutcomeBadge outcome={deriveOutcome(e, nowSec)} />
                      </span>
                    </TableCell>
                    <TableCell className="max-w-[110px] truncate px-3 py-2 text-xs text-muted-foreground" title={String(e.upstream || e.client_app || '')}>
                      <span className="flex items-center gap-1">
                        {e.ingress === 'ext' && <Globe className="h-3 w-3 shrink-0 text-primary-ink" />}
                        <span className="min-w-0 truncate">{String(e.upstream || e.client_app || '—')}</span>
                      </span>
                    </TableCell>
                    <TableCell className="max-w-[180px] px-3 py-2 font-mono text-2xs" title={`${e.host ?? ''}${e.path ?? ''}${e.model ? `\n${tf('logs.modelIn', { m: e.model })}` : ''}`}>
                      <div className="flex items-center gap-1.5 truncate">
                        <span className="truncate">{e.model || (e.upstream ? '—' : e.host) || '—'}</span>
                        {e.http_status && (
                          <Badge
                            variant="outline"
                            className={cn(
                              'shrink-0 px-1 py-0 font-mono text-micro',
                              e.http_status >= 400
                                ? 'border-destructive/30 bg-destructive/10 text-destructive-ink'
                                : e.http_status >= 200 && e.http_status < 300
                                  ? 'border-success/30 bg-success/10 text-success-ink'
                                  : 'border-warning/30 bg-warning/10 text-warning-ink',
                            )}
                          >
                            {e.http_status}
                          </Badge>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="px-3 py-2 text-xs">
                      {((e.count ?? 0) > 0 || (e.restored ?? 0) > 0 || (e.unresolved ?? 0) > 0 || (e.degraded ?? 0) > 0) ? (
                        <span className="flex flex-wrap items-center gap-1.5">
                          {(e.count ?? 0) > 0 && <span className="text-primary-ink">{t('logs.colMasked')} {e.count}</span>}
                          {(e.restored ?? 0) > 0 && <span className="text-success-ink">{t('logs.colRestored')} {e.restored}</span>}
                          {(e.unresolved ?? 0) > 0 && <span className="text-warning-ink" title={t('logs.unresolvedHint')}>{t('logs.colUnresolved')} {e.unresolved}</span>}
                          {(e.degraded ?? 0) > 0 && <span className="text-muted-foreground" title={t('logs.degradedHint')}>{t('logs.colDegraded')} {e.degraded}</span>}
                        </span>
                      ) : statusText(e) ? (
                        <span className="truncate text-2xs text-muted-foreground" title={statusText(e) ?? ''}>{statusText(e)}</span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </TableCell>
                    <TableCell className="px-3 py-2 text-right tabular-nums text-2xs text-muted-foreground">
                      <div className="flex flex-col items-end leading-tight">
                        <span>
                          {(e.total_ms ?? e.upstream_ms) != null
                            ? fmtMs(e.total_ms ?? e.upstream_ms)
                            : e.mask_ms != null
                              ? tf('logs.durMask', { v: fmtMs(e.mask_ms) })
                              : '—'}
                        </span>
                        {e.cost_usd != null && e.cost_usd > 0 && (
                          <span className="text-success-ink">${e.cost_usd.toFixed(4)}</span>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
                {recentMerged.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={6} className="py-10 text-center text-sm text-muted-foreground">
                      {t('dash.noEvents')}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
        </Card>

        <div className="space-y-4 lg:col-span-4">
          {/* 快捷防护策略：统一走 SettingGroup/SettingRow（与设置页同一种 inset 分组），
              不再手写一套 border-t + hover 的行样式。行内文本用 <label htmlFor> 关联开关，
              保留「点文字也能切」的习惯；Hint 是 button，点它不会误触开关（HTML 规范里
              label 不会向交互式后代转发激活行为）。 */}
          <SettingGroup
            title={
              <span className="flex items-center gap-1.5">
                <ShieldCheck className="h-3.5 w-3.5 text-primary-ink" />
                {t('dash.security')}
              </span>
            }
            action={
              <span className="flex items-center gap-1.5 rounded-full border border-border/60 bg-inset px-2 py-px text-micro font-medium text-muted-foreground">
                <span className="h-1.5 w-1.5 rounded-full bg-success" />
                {t('dash.live')}
              </span>
            }
          >
            {([
              ['fail_closed', t('dash.failClosed'), t('dash.failClosedDesc')],
              ['response_scan', t('dash.respScan'), t('dash.respScanDesc')],
              ['autostart', t('dash.autostart'), t('dash.autostartDesc')],
              ['auto_start_proxy', t('dash.autoStartProxy'), t('dash.autoStartProxyDesc')],
            ] as [string, string, string][]).map(([k, title, desc]) => {
              const on = Boolean((status as Record<string, unknown> | undefined)?.[k])
              const inputId = `dash-sec-${k}`
              return (
                <SettingRow
                  key={k}
                  label={
                    <label htmlFor={inputId} className="flex min-w-0 cursor-pointer items-center gap-1.5">
                      <span className="truncate">{title}</span>
                      <Hint text={desc} />
                    </label>
                  }
                  control={
                    <Switch
                      id={inputId}
                      size="sm"
                      checked={on}
                      onCheckedChange={(v) => toggle(k, v)}
                      className="shrink-0"
                    />
                  }
                />
              )
            })}
          </SettingGroup>

          {/* 活跃客户端简表 */}
          <Card className="overflow-hidden border bg-card shadow-card">
            <div className="flex items-center justify-between border-b border-border/60 px-4 py-3">
              <h2 className="text-title font-semibold">{t('dash.clientsTitle')}</h2>
              <Link to="/clients" className="text-xs font-medium text-primary-ink hover:underline">
                {t('dash.viewAll')}
              </Link>
            </div>
            <CardContent className="p-2">
              {(status?.upstream_ports ?? []).length > 0 ? (
                <div className="space-y-1">
                  {(status?.upstream_ports ?? []).map((u) => (
                    <div
                      key={u.port}
                      className="flex items-center justify-between gap-2 rounded-lg bg-inset px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-medium text-foreground">{u.name || `:${u.port}`}</div>
                        <div className="truncate font-mono text-micro text-muted-foreground">:{u.port}</div>
                      </div>
                      <span
                        className={cn(
                          'flex shrink-0 items-center gap-1 rounded-full border px-2 py-px text-micro font-medium',
                          u.listening
                            ? 'border-success/30 bg-success/10 text-success-ink'
                            : 'border-border/60 text-muted-foreground',
                        )}
                      >
                        <span className={cn('h-1.5 w-1.5 rounded-full', u.listening ? 'bg-success' : 'bg-muted-foreground')} />
                        {u.listening ? t('common.running') : t('common.stopped')}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="py-6 text-center text-xs text-muted-foreground">{t('dash.noClients')}</p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>

      {/* logMode 必须传：最小记录模式下详情弹窗要说明「明细未落盘」，
          不传的话那一排只剩类别名的卡片看起来就是坏了 */}
      <EventDetailDialog open={detailOpen} onOpenChange={setDetailOpen} seq={detailSeq}
        logMode={(cfg?.log_mode as 'summary' | 'detailed' | undefined) ?? undefined} />

      {/* 今日脱敏词明细弹窗（开关移出 DialogHeader 避开关闭按钮） */}
      <Dialog open={maskedOpen} onOpenChange={(v) => { setMaskedOpen(v); if (!v) setMaskedPlain(false) }}>
        <DialogContent className="max-h-[80vh] max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('dash.maskedDetail')}</DialogTitle>
          </DialogHeader>
          <div className="flex items-center justify-end">
            <label className="flex cursor-pointer select-none items-center gap-2 rounded-full bg-inset px-3 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground">
              <Switch size="sm" checked={maskedPlain} onCheckedChange={setMaskedPlain} className="shrink-0" />
              <span className="select-none">{t('stats.showPlain')}</span>
            </label>
          </div>
          <div className="space-y-2">
            {/* 按入口分组同屏（代理链路 / 浏览器扩展），各组各取 Top N。
                组头计数让「×N 与日志条数一致」可核对，跳转恒带 &ingress=。 */}
            {groupWordsByIngress(stats, 20)
              .filter((g) => g.ingress === 'proxy' || !!cfg?.ext_bridge_enabled)
              .map((g) => (
                <div key={g.ingress} className="space-y-2">
                  <div className="flex items-center gap-2 pt-1 text-2xs font-semibold text-muted-foreground">
                    <span>
                      {g.ingress === 'ext'
                        ? tf('logs.ingress.groupExt', { n: g.total.toLocaleString() })
                        : tf('logs.ingress.groupProxy', { n: g.total.toLocaleString() })}
                    </span>
                    <span className="h-px flex-1 bg-border" />
                  </div>
                  {/* ext 组为空但开关是开的 → 恰是「扩展装了但一条都没走通」的信号，
                      保留组头并提示，不静默藏掉 */}
                  {g.items.length === 0 && (
                    <p className="py-3 text-center text-xs text-muted-foreground">
                      {t('logs.ingress.emptyGroup')}
                    </p>
                  )}
                  {g.items.map((w) => {
                    const cred = isCredentialLabel(w.label, credCats)
                    const display = cred || !maskedPlain ? maskWord(w.word, cred) : w.word
                    const searchTerm = cred ? w.label : (w.word.startsWith('<') ? w.label : w.word)
                    return (
                      <div
                        key={`${g.ingress}:${w.label}:${w.word}`}
                        onClick={() => {
                          setMaskedOpen(false)
                          // 跳转必须带 ingress：否则词条按入口分组、日志列表却不认这个参数，
                          // 又回到「数字对不上」
                          navigate(`/logs?q=${encodeURIComponent(searchTerm)}&fulltext=1${ingressQuery(g.ingress)}`)
                        }}
                        className="group flex cursor-pointer items-center justify-between gap-3 rounded-lg border bg-muted/30 px-3 py-2 text-sm transition-colors hover:border-primary/40 hover:bg-muted/60"
                        title={t('dash.clickToFilterLogs')}
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="shrink-0 rounded border px-1.5 py-0.5 text-2xs text-muted-foreground">{w.label}</span>
                          <span className="truncate font-mono text-xs" title={display}>{display}</span>
                          {cred && <LockKeyhole className="h-3 w-3 shrink-0 text-muted-foreground" aria-label={t('stats.credHint')} />}
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="shrink-0 tabular-nums text-xs text-muted-foreground">×{w.count.toLocaleString()}</span>
                          <ArrowRight className="h-3.5 w-3.5 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
                        </div>
                      </div>
                    )
                  })}
                </div>
              ))}
            {(stats?.top_words ?? []).length === 0 && (
              <p className="py-8 text-center text-sm text-muted-foreground">{t('dash.noMaskedToday')}</p>
            )}
          </div>
        </DialogContent>
      </Dialog>

      {/* 今日还原明细弹窗（开关移出 DialogHeader 避开关闭按钮） */}
      <Dialog open={restoredOpen} onOpenChange={(v) => { setRestoredOpen(v); if (!v) setRestoredPlain(false) }}>
        <DialogContent className="max-h-[80vh] max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('dash.restoredDetail')}</DialogTitle>
          </DialogHeader>
          <div className="flex items-center justify-end">
            <label className="flex cursor-pointer select-none items-center gap-2 rounded-full bg-inset px-3 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground">
              <Switch size="sm" checked={restoredPlain} onCheckedChange={setRestoredPlain} className="shrink-0" />
              <span className="select-none">{t('stats.showPlain')}</span>
            </label>
          </div>
          <div className="space-y-2">
            {(restoreItems?.items ?? []).map((it, i) => {
              const display = it.cred || !restoredPlain ? it.preview : (it.original ?? it.preview)
              const searchTerm = it.cred ? it.label : (it.original ?? it.preview)
              return (
                <div
                  key={it.label + i}
                  onClick={() => {
                    setRestoredOpen(false)
                    navigate(`/logs?q=${encodeURIComponent(searchTerm)}&fulltext=1`)
                  }}
                  className="group flex cursor-pointer items-center justify-between gap-3 rounded-lg border bg-muted/30 px-3 py-2 text-sm transition-colors hover:border-primary/40 hover:bg-muted/60"
                  title={t('dash.clickToFilterLogs')}
                >
                  <div className="flex min-w-0 items-center gap-2">
                    <span className="shrink-0 rounded border px-1.5 py-0.5 text-2xs text-muted-foreground">{it.label}</span>
                    <span className="truncate font-mono text-xs" title={display}>{display}</span>
                    {it.cred && <LockKeyhole className="h-3 w-3 shrink-0 text-muted-foreground" aria-label={t('stats.credHint')} />}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="shrink-0 tabular-nums text-xs text-muted-foreground">×{it.events}</span>
                    <ArrowRight className="h-3.5 w-3.5 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
                  </div>
                </div>
              )
            })}
            {(restoreItems?.items ?? []).length === 0 && (
              <p className="py-8 text-center text-sm text-muted-foreground">{t('dash.noRestoreToday')}</p>
            )}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  )
}

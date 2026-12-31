/**
 * 高级设置页（对标旧版：客户端管理 / 敏感词库 / 高级设置 / 系统安全）
 * - 客户端：upstreams CRUD + 连通性测试
 * - 敏感词库：分类词表 + 内置规则开关 + secret 前缀
 * - 高级：捕获模式/stop_mode/流式/出口代理/自启/保留天数等
 * - 系统安全：证书安装 / 数据目录 / 审计配置
 * 保存走 POST /api/config 全量提交，warnings 必须展示（端口变化自动重启提示）
 */
import { PageHeader } from '@/components/patterns/PageHeader'
import { Section } from '@/components/patterns/Section'
import { useEffect, useMemo, useRef, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useVisibility } from '@/lib/useVisibility'
import { pickUserNotes } from '@/lib/releaseNotes'
import { useDraftState } from '@/lib/draft'
import {
  Plus,
  Pencil,
  Trash2,
  AlertTriangle,
  Plug,
  FolderOpen,
  Loader2,
  Copy,
  X,
  FileText,
  Radar,
  Coins,
  RefreshCw,
  List,
  Send,
  ExternalLink,
  Check,
  CheckCircle2,
  AlertCircle,
  Search,
  ChevronRight,
  Globe,
  KeyRound,
  Download,
  Upload,
} from 'lucide-react'
import { getConfig, saveConfig, saveBuiltinRules, patchConfig, testUpstream, openDataDir, restoreNetwork, getHealth, getConfigBackups, restoreConfigBackup, getPriceSyncStatus, syncPricesNow, getPriceList, getMappingStats, clearMappings, type ConfigBackup, type ConfigPatch, type SaveConfigResponse } from '@/api/settings'
import { getStatus } from '@/api/proxy'
import { useMutation } from '@tanstack/react-query'
import type { ShieldConfig, UpstreamConfig, TransportCapabilities } from '@/types/api'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card'
import { RiskToggleConfirmDialog, type PendingRiskToggle } from '@/components/common/RiskToggleConfirmDialog'
import { riskConfirmDescKey } from '@/lib/risk-toggle'
import { runSelfCheck, type SelfCheckResult } from '@/api/diagnostics'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Badge } from '@/components/ui/badge'
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/dialog'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { toast } from '@/lib/toast'
import { isTauri, shieldFetch } from '@/lib/shield-fetch'
import { setAutostartTauri } from '@/lib/tauri'
import { SkillBundleCard } from '@/components/settings/SkillBundleCard'
import { LabCard } from '@/components/settings/LabCard'
import { VerificationCard } from '@/components/settings/VerificationCard'
import { DiagnosticPreviewButton } from '@/components/settings/DiagnosticPreviewButton'
import { cn, copyText } from '@/lib/utils'
import { Hint } from '@/components/common/Hint'
import dayjs from 'dayjs'
import { useI18n } from '@/lib/i18n'
import { AboutUpdateCard } from '@/components/settings/AboutUpdateCard'
import { EnvImportDialog } from '@/components/settings/EnvImportDialog'
import { WordsImportDialog } from '@/components/settings/WordsImportDialog'

import { BackgroundCard } from '@/components/settings/BackgroundCard'
import { ExtBridgeCard } from '@/components/settings/ExtBridgeCard'
import { VisualMaskingCard } from '@/components/settings/VisualMaskingCard'
import { hasUnseenSettingsTabFeature, readSeenFeatures } from '@/lib/whatsNew'

// 内置规则分组（将 19 项规则按场景归类，降低视觉负荷与误伤风险）
const BUILTIN_RULE_GROUPS: { key: string; labelKey: string; rules: string[] }[] = [
  {
    key: 'core',
    labelKey: 'settings.words.groupCore',
    rules: ['PHONE', 'EMAIL', 'IDCARD', 'LANDLINE', 'CARD', 'API_KEY', 'CONNSTR'],
  },
  {
    key: 'credentials',
    labelKey: 'settings.words.groupCredentials',
    rules: ['ACCESS_KEY', 'PRIVATE_KEY', 'SECRET', 'TOKEN', 'JWT'],
  },
  {
    key: 'network',
    labelKey: 'settings.words.groupNetwork',
    rules: ['IP_PRIVATE', 'IP_INTERNAL', 'IP_PUBLIC', 'IPV6_PRIVATE', 'MAC'],
  },
  {
    key: 'entities',
    labelKey: 'settings.words.groupEntities',
    rules: ['PLATE', 'USCC', 'HKID', 'IBAN'],
  },
]

// ========== 上游表单 ==========
// 客户端类型 / 协议模板预设
// 默认通用聚合（/v1），一键通配全部协议；同时保留按需微调与单协议模板
const CLIENT_TYPE_PRESETS: Record<string, { labelKey: string; paths: string[] }> = {
  general: {
    labelKey: 'settings.clientType.general',
    paths: ['/v1'],
  },
  openai: {
    labelKey: 'settings.clientType.openai',
    paths: ['/v1/chat/completions', '/v1/completions', '/v1/responses', '/v1/threads', '/v1/assistants', '/v1/embeddings', '/v1/rerank', '/rerank', '/v1/models'],
  },
  anthropic: {
    labelKey: 'settings.clientType.anthropic',
    paths: ['/v1/messages', '/v1/messages/count_tokens', '/v1/complete'],
  },
  gemini: {
    labelKey: 'settings.clientType.gemini',
    paths: ['/v1/models', '/v1beta/models', '/v1beta/openai'],
  },
  custom: { labelKey: 'settings.clientType.custom', paths: [] },
}

// 供应商模板：只填官方 base URL / 常用路径 / 默认本地端口，用户仍可逐项改。
// 目的不是替用户决定路由，而是把「国内 OpenAI 兼容厂商也要手填 host」这一步
// 从猜端点变成点一下；不把它们的域名塞进默认上游，避免无谓地多开监听端口。
type ProviderPreset = {
  id: string
  labelKey: string
  name: string
  target: string
  port: number
  basePath: string
  paths: string[]
  clientType: string
}

const PROVIDER_PRESETS: ProviderPreset[] = [
  { id: 'openai', labelKey: 'settings.provider.openai', name: 'OpenAI', target: 'https://api.openai.com', port: 18701, basePath: '/openai', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/completions', '/v1/responses', '/v1/threads', '/v1/assistants'] },
  { id: 'anthropic', labelKey: 'settings.provider.anthropic', name: 'Anthropic', target: 'https://api.anthropic.com', port: 18703, basePath: '/anthropic', clientType: 'anthropic', paths: ['/v1/messages', '/v1/messages/count_tokens'] },
  { id: 'gemini', labelKey: 'settings.provider.gemini', name: 'Google Gemini', target: 'https://generativelanguage.googleapis.com', port: 18704, basePath: '/gemini', clientType: 'gemini', paths: ['/v1beta/models', '/v1beta/openai', '/v1/models'] },
  { id: 'deepseek', labelKey: 'settings.provider.deepseek', name: 'DeepSeek', target: 'https://api.deepseek.com', port: 18702, basePath: '/deepseek', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/completions'] },
  { id: 'qwen', labelKey: 'settings.provider.qwen', name: '阿里云百炼', target: 'https://dashscope.aliyuncs.com/compatible-mode', port: 18705, basePath: '/qwen', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/completions', '/v1/embeddings', '/v1/models'] },
  { id: 'kimi', labelKey: 'settings.provider.kimi', name: '月之暗面 Kimi', target: 'https://api.moonshot.cn', port: 18706, basePath: '/kimi', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/models'] },
  { id: 'glm', labelKey: 'settings.provider.glm', name: '智谱 GLM', target: 'https://open.bigmodel.cn/api/paas', port: 18707, basePath: '/glm', clientType: 'openai', paths: ['/v4/chat/completions', '/v4/models'] },
  { id: 'ark', labelKey: 'settings.provider.ark', name: '火山方舟', target: 'https://ark.cn-beijing.volces.com/api', port: 18708, basePath: '/ark', clientType: 'openai', paths: ['/v3/chat/completions', '/v3/models'] },
  { id: 'hunyuan', labelKey: 'settings.provider.hunyuan', name: '腾讯混元', target: 'https://api.hunyuan.cloud.tencent.com', port: 18709, basePath: '/hunyuan', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/models'] },
  { id: 'qianfan', labelKey: 'settings.provider.qianfan', name: '百度千帆', target: 'https://qianfan.baidubce.com', port: 18710, basePath: '/qianfan', clientType: 'openai', paths: ['/v2/chat/completions'] },
  { id: 'siliconflow', labelKey: 'settings.provider.siliconflow', name: '硅基流动', target: 'https://api.siliconflow.cn', port: 18711, basePath: '/siliconflow', clientType: 'openai', paths: ['/v1/chat/completions', '/v1/models'] },
]

// 跨协议常用端点推荐池：确保用户无论选什么模板，都能随手一点自由组合，轻松支持多协议聚合网关
const QUICK_SUGGESTED_PATHS = [
  '/v1',
  '/v1/chat/completions',
  '/v1/messages',
  '/v1/responses',
  '/v1/models',
  '/v1/embeddings',
  '/v1beta/models',
]

// 凭据类请求头：语义就是「承载身份凭据」，禁止通过「注入请求头」配置。
// Maskit 只配 URL、只做透明转发，凭据归客户端（Claude Code / Cursor 等自带）。
// 在这里填凭据只会覆盖客户端自带的真 key，换回一个必然 401，而上游只报「无效的令牌」，
// 用户完全看不出是自己配置造成的（实测 anyrouter 中转站报障即此因）。
// 必须与引擎侧 engine/transparent.py 的 _CREDENTIAL_HEADER_NAMES 保持一致。
const CREDENTIAL_HEADER_NAMES = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'x-api-key',
  'api-key',
  'apikey',
  'x-goog-api-key',
  'x-auth-token',
  'x-access-token',
  'x-token',
  'x-session-token',
  'private-token',
  'x-gitlab-token',
  'x-github-token',
  'x-amz-security-token',
  'x-amz-credential',
  'x-client-secret',
  'client-secret',
])

const isCredentialHeader = (k: string) => CREDENTIAL_HEADER_NAMES.has(k.trim().toLowerCase())

function detectClientType(u: UpstreamConfig): string {
  // 按现有 paths 智能回显（/v1 或同时包含两家协议回显为通用聚合；老配置原样尊重）
  const paths = (u.paths ?? []).map((p) => p.toLowerCase())
  if (paths.includes('/v1')) return 'general'
  const hasAnthropic = paths.some((p) => p.includes('/v1/messages') || p.includes('/v1/complete'))
  const hasOpenAI = paths.some((p) => p.includes('/v1/chat/completions') || p.includes('/v1/completions'))
  if (hasAnthropic && hasOpenAI) return 'general'
  if (hasAnthropic) return 'anthropic'
  if (paths.some((p) => p.includes('/v1beta'))) return 'gemini'
  if (hasOpenAI) return 'openai'
  return paths.length > 0 ? 'custom' : 'general'
}

function UpstreamForm({
  initial,
  onSave,
  onClose,
  captureMode,
  egressProxy,
  onGoToEgress,
  http2,
  transportCapabilities,
  usedPorts,
}: {
  initial: UpstreamConfig
  onSave: (u: UpstreamConfig) => void
  onClose: () => void
  captureMode: string
  egressProxy?: { enabled?: boolean; url?: string }
  onGoToEgress?: () => void
  http2: boolean
  transportCapabilities?: TransportCapabilities
  usedPorts?: Set<number>
}) {
  const [form, setForm] = useState<UpstreamConfig>({ ...initial })
  const set = (k: keyof UpstreamConfig, v: unknown) => setForm((f) => ({ ...f, [k]: v }))
  const [clientType, setClientType] = useState<string>(detectClientType(initial))
  const [presetId, setPresetId] = useState<string>('')
  const [newPath, setNewPath] = useState('')
  const [newHeaderKey, setNewHeaderKey] = useState('')
  const [newHeaderVal, setNewHeaderVal] = useState('')
  const { t, tf } = useI18n()
  const extraHeaders = form.extra_headers ?? {}
  const policy = form.connection_policy ?? { reuse: 'default', idle_ttl_s: null, connect_timeout_s: 15, tls_handshake_timeout_s: 20 }
  const deadlinesAvailable = transportCapabilities?.deadlines === true
  const reuseAvailable = transportCapabilities?.http1_reuse_policy === true && !http2
  const setPolicy = (patch: Partial<typeof policy>) => set('connection_policy', { ...policy, ...patch })
  // 「注入请求头」是可选的高级覆盖入口，默认收起——请求头本来就原样透传，不需要用户做任何事。
  // 但已有配置（含历史遗留的占位符行）必须默认展开，否则用户看不到问题行、也删不掉。
  // 受控 + onToggle 回写：初始值由 lazy initializer 一次性算出（不依赖 effect 时机，弹窗在
  // Radix portal 里挂载时 effect 里改 DOM 不生效），用户手动开合时把 DOM 真实状态同步回 state，
  // 于是重渲染永远写回正确值，不会把用户展开的状态弹回去。
  const [advOpen, setAdvOpen] = useState(() => Object.keys(initial.extra_headers ?? {}).length > 0)

  const presets = CLIENT_TYPE_PRESETS[clientType] ?? CLIENT_TYPE_PRESETS.general
  const allCandidatePaths = Array.from(new Set([...presets.paths, ...QUICK_SUGGESTED_PATHS]))
  const presetPaths = allCandidatePaths.filter((p) => !(form.paths ?? []).includes(p))

  const applyType = (t: string) => {
    setClientType(t)
    if (t === 'custom') return
    // 切换模板只更新推荐路径，绝不篡改用户的注入请求头
    const p = CLIENT_TYPE_PRESETS[t]
    if (p && p.paths.length > 0) {
      set('paths', [...p.paths])
    }
  }

  const applyProviderPreset = (id: string) => {
    setPresetId(id)
    const p = PROVIDER_PRESETS.find((x) => x.id === id)
    if (!p) return
    setForm((f) => ({
      ...f,
      name: p.name,
      target: p.target,
      // 避开已被其它客户端占用的端口（保留当前空闲端口 f.port），避免新增国内供应商模板时撞端口。
      port: usedPorts?.has(p.port) ? f.port : p.port,
      base_path: p.basePath,
      paths: [...p.paths],
    }))
    setClientType(p.clientType)
  }

  const togglePath = (p: string) => {
    const cur = form.paths ?? []
    set('paths', cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p])
  }

  const setHeader = (k: string, v: string) => {
    const h = { ...extraHeaders }
    if (!k.trim()) return
    h[k.trim()] = v
    set('extra_headers', h)
  }
  const removeHeader = (k: string) => {
    const h = { ...extraHeaders }
    delete h[k]
    set('extra_headers', h)
  }

  // 保存前双重拦截「会覆盖客户端凭据」的配置：
  //   1) 凭据类头名（Authorization / x-api-key / cookie …）——凭据归客户端，不该配在这里；
  //   2) 占位符值（<YOUR_API_KEY>，可带 Bearer 前缀）——假 key 顶掉真 key，必然 401。
  // 两者都会让上游只回「无效的令牌」，用户完全看不出是自己的配置造成的。
  // 预设已不再预填凭据头，这里兜住手输与历史配置。
  const PLACEHOLDER_HEADER_VAL = /^\s*(?:Bearer\s+)?<[^<>]{1,64}>\s*$/i
  const saveChecked = () => {
    const trimmedName = String(form.name ?? '').trim()
    if (!trimmedName) {
      toast(t('settings.upstream.nameRequired'), 'error')
      return
    }
    if (!/^[A-Za-z0-9_\-\u4e00-\u9fff ]{1,40}$/.test(trimmedName)) {
      toast(t('settings.upstream.nameInvalid'), 'error')
      return
    }
    const trimmedTarget = String(form.target ?? '').trim()
    if (!trimmedTarget) {
      toast(t('settings.upstream.targetRequired'), 'error')
      return
    }
    // 空值的行不算违规：onSaveUpstream 会把它整行丢掉，效果等同「删行」，
    // 否则用户清空值（而不是点删除）时会被永久卡在弹窗里，改不动也退不出。
    const cred = Object.keys(extraHeaders).find(
      (k) => isCredentialHeader(k) && String(extraHeaders[k] ?? '').trim() !== '',
    )
    if (cred) {
      toast(tf('settings.upstream.headerCredential', { k: cred }), 'error')
      return
    }
    const bad = Object.entries(extraHeaders).find(([, v]) => PLACEHOLDER_HEADER_VAL.test(String(v ?? '')))
    if (bad) {
      toast(tf('settings.upstream.headerPlaceholder', { k: bad[0], v: bad[1] }), 'error')
      return
    }
    onSave({
      ...form,
      name: trimmedName,
      target: trimmedTarget,
    })
  }

  return (
    <Dialog open onOpenChange={(v) => !v && onClose()}>
      <DialogContent className="max-w-xl max-h-[85vh]">
        <DialogHeader>
          <DialogTitle>{initial.name ? t('settings.upstream.titleEdit') : t('settings.upstream.titleAdd')}</DialogTitle>
        </DialogHeader>
        <div className="grid gap-3">
          {/* 基础信息 */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="min-w-0">
              <Label className="text-xs">{t('settings.upstream.name')}</Label>
              <Input className="mt-1 h-8 text-xs" value={form.name} onChange={(e) => set('name', e.target.value)} placeholder={t('settings.upstream.namePh')} />
            </div>
            <div className="min-w-0">
              <Label className="text-xs">{t('settings.upstream.port')}</Label>
              <Input className="mt-1 h-8 text-xs" type="number" value={form.port || ''} onChange={(e) => set('port', Number(e.target.value))} placeholder={t('settings.upstream.portAuto')} />
            </div>
          </div>
          <div className="min-w-0">
            <Label className="text-xs">{t('settings.upstream.clientType')}</Label>
            <Select value={clientType} onValueChange={applyType}>
              <SelectTrigger className="mt-1 h-8 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                {Object.entries(CLIENT_TYPE_PRESETS).map(([k, v]) => (
                  <SelectItem key={k} value={k}>{t(v.labelKey)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="min-w-0">
            <Label className="text-xs">{t('settings.upstream.providerPreset')}</Label>
            <Select value={presetId} onValueChange={applyProviderPreset}>
              <SelectTrigger className="mt-1 h-8 text-xs"><SelectValue placeholder={t('settings.upstream.providerPresetPh')} /></SelectTrigger>
              <SelectContent>
                {PROVIDER_PRESETS.map((p) => (
                  <SelectItem key={p.id} value={p.id}>{t(p.labelKey)}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="mt-1 text-2xs text-muted-foreground">{t('settings.upstream.providerPresetHint')}</p>
          </div>
          <div>
            <Label className="text-xs">{t('settings.upstream.targetBaseUrl')}</Label>
            <Input className="mt-1 h-8 font-mono text-xs" value={form.target} onChange={(e) => set('target', e.target.value)} placeholder={t('settings.upstream.targetPh')} />
            <p className="mt-1 text-2xs text-muted-foreground">{t('settings.upstream.targetHint')}</p>
          </div>

          {/* 路径白名单：多选 chip */}
          <div>
            <Label className="text-xs">{t('settings.upstream.paths')}</Label>
            <p className="mt-1 text-2xs text-muted-foreground">{t('settings.upstream.pathsHint')}</p>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {(form.paths ?? []).map((p) => (
                <span key={p} className="group flex items-center gap-1 rounded-full border border-primary/40 bg-primary/10 px-2 py-0.5 font-mono text-2xs">
                  {p}
                  <button type="button" className="text-muted-foreground opacity-60 hover:text-destructive group-hover:opacity-100" onClick={() => togglePath(p)} title={t('settings.words.delTitle')} aria-label={t('settings.words.delTitle')}><X className="h-3 w-3" /></button>
                </span>
              ))}
              {presetPaths.map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => togglePath(p)}
                  className="rounded-full border border-dashed border-border bg-muted/40 px-2 py-0.5 font-mono text-2xs text-muted-foreground hover:border-primary/50 hover:text-foreground"
                >
                  + {p}
                </button>
              ))}
            </div>
            {form.paths?.includes('/v1') && (
              <p className="mt-1 text-2xs text-success-ink">
                {t('settings.upstream.wildcardHint')}
              </p>
            )}
            <div className="mt-1.5 flex items-center gap-1.5">
              <Input className="h-7 w-52 font-mono text-xs" value={newPath} onChange={(e) => setNewPath(e.target.value)} placeholder={t('settings.upstream.pathPh')} onKeyDown={(e) => {
                if (e.key === 'Enter' && newPath.trim().startsWith('/')) {
                  togglePath(newPath.trim()); setNewPath('')
                }
              }} />
              <Button size="xs" variant="ghost" className="" onClick={() => { if (newPath.trim().startsWith('/')) { togglePath(newPath.trim()); setNewPath('') } }}>{t('settings.upstream.pathAdd')}</Button>
            </div>
          </div>

          {/* 注入请求头：可选的高级覆盖入口，默认收起。
              请求头本来就原样透传（引擎只改写 Host，流式请求额外把 accept-encoding 置为
              identity），不碰这里就绝不会注入任何头。仅在「客户端根本不发某个头、上游又要求」
              时才需要展开填写，例如 anthropic-beta: context-1m-2025-08-07。 */}
          <details
            className="group rounded-lg border border-border bg-muted/20"
            open={advOpen}
            onToggle={(e) => setAdvOpen(e.currentTarget.open)}
          >
            <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2.5 py-2 text-xs text-muted-foreground hover:text-foreground">
              <ChevronRight className="h-3 w-3 transition-transform group-open:rotate-90" />
              {t('settings.upstream.headersAdvanced')}
              {Object.keys(extraHeaders).length > 0 && (
                <span className="rounded-full bg-muted px-1.5 py-0.5 font-mono text-2xs">{Object.keys(extraHeaders).length}</span>
              )}
            </summary>
            <div className="px-2.5 pb-2.5">
              <div className="space-y-1.5">
                {Object.entries(extraHeaders).map(([k, v]) => {
                  // 凭据头标红：这类头不该配在这里，非空值时保存会被拦下（见 saveChecked）。
                  // 历史配置里若残留，用户一眼就能看到该删哪行；值已清空的行等同于删行，不标红。
                  const cred = isCredentialHeader(k) && String(v ?? '').trim() !== ''
                  const base = 'h-7 font-mono text-2xs'
                  return (
                    <div key={k} className="flex items-center gap-1.5">
                      <Input
                        className={`${base} w-36 ${cred ? 'border-destructive/60 text-destructive-ink' : ''}`}
                        value={k}
                        readOnly
                        title={cred ? t('settings.upstream.headerCredentialRow') : undefined}
                      />
                      <Input className={`${base} flex-1`} value={v} onChange={(e) => setHeader(k, e.target.value)} />
                      <button type="button" className="shrink-0 text-muted-foreground opacity-60 hover:text-destructive" onClick={() => removeHeader(k)} title={t('settings.words.delTitle')} aria-label={t('settings.words.delTitle')}><X className="h-3 w-3" /></button>
                    </div>
                  )
                })}
                <div className="flex items-center gap-1.5">
                  <Input className="h-7 w-36 font-mono text-2xs" value={newHeaderKey} onChange={(e) => setNewHeaderKey(e.target.value)} placeholder={t('settings.upstream.headerNamePh')} />
                  <Input className="h-7 flex-1 font-mono text-2xs" value={newHeaderVal} onChange={(e) => setNewHeaderVal(e.target.value)} placeholder={t('settings.upstream.headerValPh')} />
                  <Button size="xs" variant="ghost" className="shrink-0" onClick={() => { if (newHeaderKey.trim()) { setHeader(newHeaderKey, newHeaderVal); setNewHeaderKey(''); setNewHeaderVal('') } }}>{t('settings.upstream.headerAdd')}</Button>
                </div>
              </div>
              <p className="mt-1.5 text-2xs text-muted-foreground">{t('settings.upstream.headerHint')}</p>
            </div>
          </details>

          <details className="group rounded-lg border border-border bg-muted/20">
            <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2.5 py-2 text-xs text-muted-foreground hover:text-foreground">
              <ChevronRight className="h-3 w-3 shrink-0 transition-transform group-open:rotate-90" />
              {t('connection.policy')}
            </summary>
            <div className="space-y-2 px-2.5 pb-2.5 text-xs">
              <p className="text-muted-foreground">{t('connection.policyHint')}</p>
              {!deadlinesAvailable && <p role="status" className="text-muted-foreground">{t('connection.unavailable')}</p>}
              {http2 && <p className="text-muted-foreground">{t('connection.h1Only')}</p>}
                <Label htmlFor="connection-reuse" className="flex items-center gap-1">
                  {t('connection.reuse')}
                  <Hint text={t('connection.reuseTooltip')} />
                </Label>
              <Select value={policy.reuse} disabled={!reuseAvailable} onValueChange={(v) => setPolicy({ reuse: v as 'default' | 'never' })}>
                <SelectTrigger id="connection-reuse" className="h-8 text-xs"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="default">{t('connection.defaultReuse')}</SelectItem>
                  <SelectItem value="never">{t('connection.neverReuse')}</SelectItem>
                </SelectContent>
              </Select>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <div className="min-w-0">
                    <Label htmlFor="connection-idle" className="flex items-center gap-1">{t('connection.idleTtl')}<Hint text={t('connection.idleTtlTooltip')} /></Label>
                  <Input id="connection-idle" className="mt-1 h-8 text-xs" type="number" min="0.001" step="any" disabled={!reuseAvailable} value={policy.idle_ttl_s ?? ''} placeholder={t('connection.unchanged')} onChange={(e) => setPolicy({ idle_ttl_s: e.target.value === '' ? null : Number(e.target.value) })} />
                </div>
                <div className="min-w-0">
                    <Label htmlFor="connection-connect" className="flex items-center gap-1">{t('connection.connectBudget')}<Hint text={t('connection.connectBudgetTooltip')} /></Label>
                  <Input id="connection-connect" className="mt-1 h-8 text-xs" type="number" min="1" max="120" disabled={!deadlinesAvailable} value={form.connection_policy?.connect_timeout_s ?? ''} placeholder={t('connection.unenforced')} onChange={(e) => setPolicy({ connect_timeout_s: Number(e.target.value) })} />
                </div>
                <div className="min-w-0">
                    <Label htmlFor="connection-tls" className="flex items-center gap-1">{t('connection.tlsBudget')}<Hint text={t('connection.tlsBudgetTooltip')} /></Label>
                  <Input id="connection-tls" className="mt-1 h-8 text-xs" type="number" min="1" max="120" disabled={!deadlinesAvailable} value={form.connection_policy?.tls_handshake_timeout_s ?? ''} placeholder={t('connection.unenforced')} onChange={(e) => setPolicy({ tls_handshake_timeout_s: Number(e.target.value) })} />
                </div>
              </div>
              {form.connection_policy && <Button size="sm" variant="outline" onClick={() => set('connection_policy', null)}>{t('connection.reset')}</Button>}
            </div>
          </details>

          {/* 单端口前缀模式才需要 base_path；反向代理模式无需 */}
          {captureMode !== 'reverse' && (
            <div>
              <Label className="text-xs">{t('settings.upstream.basePath')}</Label>
              <Input className="mt-1 h-8 font-mono text-xs" value={form.base_path ?? ''} onChange={(e) => set('base_path', e.target.value)} placeholder={t('settings.upstream.basePathPh')} />
            </div>
          )}

          <div className="space-y-2">
            <label className="flex cursor-pointer select-none items-center gap-2 text-xs text-muted-foreground transition-colors hover:text-foreground">
              <Switch checked={!!form.use_proxy} onCheckedChange={(v) => set('use_proxy', v)} />
              {t('settings.upstream.useEgress')}
            </label>
            {form.use_proxy && (
              (egressProxy?.enabled && egressProxy?.url) ? (
                <div className="flex items-center gap-1.5 rounded-md border border-success/20 bg-success/5 px-2.5 py-1.5 text-2xs text-success-ink">
                  <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
                  <span>{tf('settings.upstream.egressActiveHint', { url: egressProxy?.url ?? '' })}</span>
                </div>
              ) : (
                <div className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning/10 p-2.5 text-xs text-warning-ink">
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-warning-ink" />
                  <div className="flex-1 space-y-1">
                    <p className="font-medium leading-none">{t('settings.upstream.egressNotConfiguredTitle')}</p>
                    <p className="text-2xs leading-relaxed text-muted-foreground">{t('settings.upstream.egressNotConfiguredDesc')}</p>
                    {onGoToEgress && (
                      <Button
                        type="button"
                        variant="outline"
                        size="2xs"
                        className="mt-1 border-warning/30 bg-background px-2 text-warning-ink hover:bg-warning/10"
                        onClick={onGoToEgress}
                      >
                        {t('settings.upstream.goToEgressSettings')}
                      </Button>
                    )}
                  </div>
                </div>
              )
            )}
            {captureMode === 'reverse' && (
              <>
                <label className="flex cursor-pointer select-none items-center gap-2 text-xs text-muted-foreground transition-colors hover:text-foreground">
                  <Switch checked={!!form.takeover} onCheckedChange={(v) => set('takeover', v)} />
                  {t('settings.upstream.takeover')}
                </label>
                <p className="text-2xs leading-relaxed text-muted-foreground">{t('settings.upstream.takeoverHint')}</p>
              </>
            )}
          </div>
        </div>
        <DialogFooter>
          <Button size="sm" variant="outline" onClick={onClose}>{t('settings.upstream.cancel')}</Button>
          <Button size="sm" onClick={saveChecked}>{t('settings.upstream.save')}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ========== 配置备份与回滚 ==========
/**
 * 配置备份在数据目录中自动生成；此卡展示时间、结构摘要并提供一键回滚。
 */

/** 高级设置搜索索引：标题与子项全部复用现有 i18n key，中英文天然可搜 */
const ADV_SEARCH_SECTIONS: Array<{ id: string; titleKey: string; subKeys: string[] }> = [
  { id: 'adv-proxy-behavior', titleKey: 'settings.advanced.proxyBehavior', subKeys: ['settings.sw.filterEnabled', 'settings.sw.failClosed', 'settings.sw.responseScan', 'settings.sw.autoStart', 'settings.sw.nerAi'] },
  { id: 'adv-log-privacy', titleKey: 'settings.advanced.logPrivacy', subKeys: ['settings.sw.recordPlaintext', 'settings.sw.extRecordEvents', 'settings.sw.debug'] },
  { id: 'adv-engine-behavior', titleKey: 'settings.advanced.engineBehavior', subKeys: ['settings.advanced.captureMode', 'settings.advanced.stopMode'] },
  { id: 'adv-lan-access', titleKey: 'settings.advanced.lanAccess', subKeys: ['settings.advanced.lanAccessToggle'] },
  { id: 'adv-stream-exclude', titleKey: 'settings.advanced.streamExclude', subKeys: [] },
  { id: 'adv-visual', titleKey: 'settings.visual.title', subKeys: ['settings.visual.multimodal'] },
  { id: 'adv-system', titleKey: 'settings.advanced.system', subKeys: ['settings.language', 'settings.advanced.autostart', 'settings.advanced.uiIdleRelease', 'settings.advanced.ocrIdleRelease', 'settings.advanced.nerIdleRelease'] },
]

function advItemTitleKey(key: string): string {
  const map: Record<string, string> = {
    filter_enabled: 'settings.sw.filterEnabled',
    fail_closed: 'settings.sw.failClosed',
    response_scan: 'settings.sw.responseScan',
    record_plaintext_words: 'settings.sw.recordPlaintext',
    lan_access: 'settings.advanced.lanAccessToggle',
    origin_check: 'riskToggle.originCheckLabel',
  }
  return map[key] ? map[key] : ''
}

/** 搜索高级设置：标题 + 子项 label 做大小写无关子串匹配 */
function searchAdvSections(
  query: string,
  t: (k: string) => string,
): Array<{ id: string; titleKey: string; matchedTerm: string }> {
  const q = query.trim().toLowerCase()
  if (!q) return []
  const out: Array<{ id: string; titleKey: string; matchedTerm: string }> = []
  for (const sec of ADV_SEARCH_SECTIONS) {
    const title = t(sec.titleKey)
    if (title.toLowerCase().includes(q)) {
      out.push({ id: sec.id, titleKey: sec.titleKey, matchedTerm: '' })
      continue
    }
    for (const sk of sec.subKeys) {
      const subLabel = t(sk)
      if (subLabel.toLowerCase().includes(q)) {
        out.push({ id: sec.id, titleKey: sec.titleKey, matchedTerm: subLabel })
        break
      }
    }
  }
  return out
}

/** 开关行：label + ? 问号 Tooltip 说明 + Switch（全局统一样式） */
function SettingToggle({ label, desc, checked, onChange }: { label: string; desc: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex cursor-pointer items-center justify-between gap-2 rounded-md border-b border-border px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
      <span className="flex min-w-0 items-center gap-1.5 text-[13px]">
        <span className="truncate">{label}</span>
        <Hint text={desc} />
      </span>
      <Switch checked={checked} onCheckedChange={onChange} className="shrink-0" />
    </label>
  )
}

function ConfigBackupCard() {
  const { t, tf } = useI18n()
  const queryClient = useQueryClient()
  const { hidden } = useVisibility()
  const [pending, setPending] = useState<ConfigBackup | null>(null)
  const [restoring, setRestoring] = useState(false)
  const { data, isLoading } = useQuery({
    queryKey: ['configBackups'],
    queryFn: getConfigBackups,
    refetchOnMount: 'always',
    refetchInterval: hidden ? false : 120000,
  })
  const backups = data?.backups ?? []
  const cur = data?.current ?? {}

  const doRestore = async () => {
    if (!pending) return
    setRestoring(true)
    try {
      const r = await restoreConfigBackup(pending.file)
      if (!r.ok) {
        toast(r.error || t('settings.backup.restoreFail2'), 'error')
        return
      }
      r.warnings?.forEach((w) => toast(w, 'error'))
      toast(r.proxy_restarted ? t('settings.toast.restarted') : t('settings.backup.restored'))
      setPending(null)
      queryClient.invalidateQueries({ queryKey: ['config'] })
      queryClient.invalidateQueries({ queryKey: ['configBackups'] })
      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
      queryClient.invalidateQueries({ queryKey: ['subscriptionStatus'] })
    } catch (e) {
      toast(`${t('settings.backup.restoreFail2')}：${String(e)}`, 'error')
    } finally {
      setRestoring(false)
    }
  }

  return (
    <Card className="border bg-card shadow-card">
      <CardHeader className="flex-row items-center justify-between space-y-0">
        <div>
          <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
            {t('settings.backup.title')}
            <Hint text={`${t('settings.backup.desc')}　${t('settings.backup.desc2')}`} />
          </CardTitle>
        </div>
        <span className="shrink-0 rounded-lg border bg-muted/40 px-2.5 py-1 text-2xs text-muted-foreground">
          {t('settings.backup.currentLabel')} <b className="font-mono text-foreground">{cur.upstreams ?? '—'}</b>
          {' · '}{t('settings.backup.wordLabel')} <b className="font-mono text-foreground">{cur.words ?? '—'}</b>
        </span>
      </CardHeader>
      <CardContent>
        {isLoading && <p className="py-6 text-center text-xs text-muted-foreground">{t('settings.backup.loading')}</p>}
        {!isLoading && backups.length === 0 && (
          <p className="py-6 text-center text-xs text-muted-foreground">{t('settings.backup.empty')}</p>
        )}
        <div className="space-y-1.5">
          {backups.map((b) => {
            // 结构比当前「多」的备份高亮，方便识别可能包含更多配置的版本。
            const richer = (b.upstreams ?? 0) > (cur.upstreams ?? 0) || (b.words ?? 0) > (cur.words ?? 0)
            return (
              <div
                key={b.file}
                className={cn(
                  'flex flex-wrap items-center gap-2 rounded-lg border px-3 py-2 text-xs',
                  richer ? 'border-warning/40 bg-warning/5' : 'bg-muted/20',
                )}
              >
                <span className="font-mono text-2xs text-muted-foreground">
                  {b.mtime ? dayjs(b.mtime * 1000).format('YYYY-MM-DD HH:mm:ss') : '—'}
                </span>
                <span className="text-muted-foreground">
                  {t('settings.backup.summaryClients')} <b className="font-mono text-foreground">{b.upstreams}</b>
                  {' · '}{t('settings.backup.summaryCats')} <b className="font-mono text-foreground">{b.cats}</b>
                  {' · '}{t('settings.backup.summaryWords')} <b className="font-mono text-foreground">{b.words}</b>
                  {' · '}{t('settings.backup.summaryDomains')} <b className="font-mono text-foreground">{b.domains}</b>
                </span>
                {richer && (
                  <Badge className="bg-warning/15 text-2xs text-warning-ink hover:bg-warning/15">
                    {t('settings.backup.richer')}
                  </Badge>
                )}
                <Button size="xs" variant="outline" className="ml-auto px-2.5" onClick={() => setPending(b)}>
                  {t('settings.backup.restore')}
                </Button>
              </div>
            )
          })}
        </div>
      </CardContent>

      <Dialog open={pending != null} onOpenChange={(v) => !v && setPending(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('settings.backup.confirmTitle')}</DialogTitle>
            <DialogDescription>
              {tf('settings.backup.confirmDesc', {
                time: pending?.mtime ? dayjs(pending.mtime * 1000).format('YYYY-MM-DD HH:mm:ss') : '—',
                a: cur.upstreams ?? 0, b: pending?.upstreams ?? 0,
                c: cur.words ?? 0, d: pending?.words ?? 0,
              })}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={() => setPending(null)} disabled={restoring}>{t('settings.confirm.cancel')}</Button>
            <Button size="sm" onClick={doRestore} disabled={restoring}>
              {restoring && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
              {t('settings.backup.confirm')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  )
}

// ========== 主页面 ==========
export default function SettingsPage({ embeddedTab }: { embeddedTab?: string } = {}) {
  const { lang, setLang, t, tf } = useI18n()
  const [searchParams, setSearchParams] = useSearchParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  // 页面隐藏时停止轮询；可见时自动刷新
  const { hidden } = useVisibility()
  // embeddedTab（独立页模式）：敏感词库/客户端管理直接渲染单个 tab，无 tab 栏）
  const defaultTab = embeddedTab ?? searchParams.get('tab') ?? 'advanced'
  const [activeTab, setActiveTab] = useState(defaultTab)
  const [wordsSubTab, setWordsSubTab] = useState<'custom' | 'builtin'>('custom')
  const [seenFeatures, setSeenFeatures] = useState<Set<string>>(() => readSeenFeatures())
  useEffect(() => {
    const sync = () => setSeenFeatures(readSeenFeatures())
    window.addEventListener('maskit:feature_seen', sync)
    return () => window.removeEventListener('maskit:feature_seen', sync)
  }, [])
  // 侧边栏跳 /settings?tab=xxx 时同步 tab（defaultValue 只首次生效，已挂载后要受控切换）
  // 独立页模式不监听 searchParams（URL 保持 #/words / #/clients）
  // 注意：依赖必须是字符串值 searchParams.get('tab')，不能是 searchParams 对象——
  // HashRouter 下 useSearchParams 每次渲染可能返回新引用；依赖对象会让 effect 每次
  // 执行，因此只依赖字符串参数，避免覆盖用户当前选择。
  const tabParam = searchParams.get('tab')
  // 顶栏「更新到 vX」跳转时带 install=1，关于页自动开始下载
  const autoInstallUpdate = searchParams.get('install') === '1'
  useEffect(() => {
    if (!embeddedTab && tabParam) setActiveTab(tabParam)
  }, [tabParam, embeddedTab])
  const { data: cfg } = useQuery({ queryKey: ['config'], queryFn: getConfig, refetchInterval: hidden ? false : 120000 })
  const [editing, setEditing] = useState<UpstreamConfig | null>(null)
  const [adding, setAdding] = useState(false)
  const [testing, setTesting] = useState<string | null>(null)
  const [testResult, setTestResult] = useState<Record<string, string>>({})
  const [saving, setSaving] = useState(false)
  const [pendingRisk, setPendingRisk] = useState<PendingRiskToggle | null>(null)
  const [advQuery, setAdvQuery] = useDraftState('settings.advQuery', '')
  const [healthChecking, setHealthChecking] = useState(false)
  const [netRestoring, setNetRestoring] = useState(false)
  const [clientSearch, setClientSearch] = useState('')
  const [testModel, setTestModel] = useState('')
  const [testApiKey, setTestApiKey] = useState('')
  const [testPathPrefix, setTestPathPrefix] = useState('/v1')
  const [testMode, setTestMode] = useState<'port' | 'models' | 'chat'>('port')
  // 内联添加输入（替代 window.prompt，WebView2 下不可靠）
  const [addWordCat, setAddWordCat] = useState<string | null>(null)
  const [addWordVal, setAddWordVal] = useState('')
  // 词条搜索：跨分类过滤，词库多时快速定位
  const [wordSearch, setWordSearch] = useState('')
  const [newCatName, setNewCatName] = useState('')
  // 从 .env 导入对话框
  const [envImportOpen, setEnvImportOpen] = useState(false)
  // 敏感词库导入对话框
  const [wordsImportOpen, setWordsImportOpen] = useState(false)
  const [newPrefix, setNewPrefix] = useState('')
  const [newDomain, setNewDomain] = useState('')
  const [newPath, setNewPath] = useState('')
  const [newExcludeHost, setNewExcludeHost] = useDraftState('settings.newExcludeHost', '')
  const [demoText, setDemoText] = useState('')
  const [demoResult, setDemoResult] = useState<{ ok: boolean; masked?: string; count?: number; items?: { label: string; original_len: number; token: string }[]; error?: string } | null>(null)
  // 真实脱敏测试（走代理）：客户端 / key / 模型 / 文本
  const [demoUpstream, setDemoUpstream] = useState('')
  const [demoApiKey, setDemoApiKey] = useState('')
  const [demoModel, setDemoModel] = useState('')
  const [realTesting, setRealTesting] = useState(false)
  const [healthInfo, setHealthInfo] = useState<Record<string, unknown> | null>(null)
  // 一键自检（§16）：只手动触发；结论留在页面上直到用户重新跑，避免"看一眼就没了"
  const [selfCheck, setSelfCheck] = useState<SelfCheckResult | null>(null)
  const [selfCheckStale, setSelfCheckStale] = useState(false)
  const [selfChecking, setSelfChecking] = useState(false)
  const [copiedMap, setCopiedMap] = useState<Record<string, boolean>>({})
  const [confirmDeleteCat, setConfirmDeleteCat] = useState<{ name: string; count: number } | null>(null)

  const triggerCopy = async (key: string, text: string) => {
    try {
      await copyText(text)
      setCopiedMap((m) => ({ ...m, [key]: true }))
      setTimeout(() => setCopiedMap((m) => ({ ...m, [key]: false })), 1500)
      toast(t('settings.toast.copied'))
    } catch {
      toast(t('settings.toast.copyFailed'), 'error')
    }
  }

  // 关于页：官网更新日志一键跳转（panel os.startfile 打开系统默认浏览器）
  const openSiteChangelog = async () => {
    try {
      const r = await shieldFetch('/api/open-url', {
        method: 'POST',
        body: JSON.stringify({ url: 'https://github.com/xiaYuTian11/maskit/releases' }),
      })
      if (!(r as { ok?: boolean }).ok) toast(t('settings.toast.openFail'), 'error')
    } catch (e) { toast(`${t('settings.toast.openFail')}：${String(e)}`, 'error') }
  }

  // 关于页：GitHub Releases 最新版本（更新日志）
  // 与「检查更新」同源：先浏览器直连 GitHub API（需 CSP connect-src 放行），
  // 失败再退到服务端 /api/update/check —— 覆盖「浏览器能通」与「服务器能通」两种部署。
  const [siteRelease, setSiteRelease] = useState<{ version: string; notes?: string; pub_date?: string } | null>(null)
  const [siteReleaseErr, setSiteReleaseErr] = useState('')
  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        let version = ''
        let notes = ''
        let pubDate = ''
        try {
          // 8s 超时 + 显式 r.ok 检查：GitHub 不可达时这段会永久 pending（Tauri 分支
          // 此前没有超时），403 限流时 r.json() 会把错误体当 `{}` 静默吞掉——两者都
          // 该抛错走 catch 退到服务端 /api/update/check 兜底（与 checkUpdate 同策略）。
          const r = await (isTauri()
            ? (await import('@tauri-apps/plugin-http')).fetch('https://api.github.com/repos/xiaYuTian11/maskit/releases/latest', { signal: AbortSignal.timeout(8000) })
            : window.fetch('https://api.github.com/repos/xiaYuTian11/maskit/releases/latest', { signal: AbortSignal.timeout(8000) }))
          if (!r.ok) throw new Error(`HTTP ${r.status}`)
          const d = await r.json()
          version = String(d?.tag_name || '')
          // GitHub 的 body 是整章 CHANGELOG；服务端 /api/update/check 也可能把 GitHub
          // body 原样转回。两处都过 pickUserNotes：有「更新摘要」取那段，没有则剥掉
          // Markdown 标记再截断（老版本 Release 兼容），绝不把 `###` 甩到「关于」页。
          notes = pickUserNotes(String(d?.body || ''))
          pubDate = String(d?.published_at || '')
        } catch {
          const d = await shieldFetch<{ version?: string; notes?: string; pub_date?: string }>('/api/update/check', { timeoutMs: 20000 })
          version = String(d?.version || '')
          notes = pickUserNotes(String(d?.notes || ''))
          pubDate = String(d?.pub_date || '')
        }
        if (alive && version) {
          setSiteRelease({
            version: version.replace(/^v/, ''),
            notes,
            pub_date: pubDate,
          })
        }
      } catch (e) {
        if (alive) setSiteReleaseErr(String(e).slice(0, 80))
      }
    }
    load()
    return () => { alive = false }
  }, [])

  // 「清空内存映射」（§D3.3）：独立动作 + 独立确认弹窗。
  // 不复用清日志的确认：两者后果完全不同（那个删历史，这个让**当前对话**
  // 的历史占位符立即还原不了），合成一个弹窗只会让用户点错。
  const [confirmClearMappings, setConfirmClearMappings] = useState(false)
  const mappingStatsQuery = useQuery({
    queryKey: ['mappingStats'],
    queryFn: getMappingStats,
    staleTime: 10_000,
    // 与 Logs 页同口径：页面隐藏时不轮询（设置页可以开一整天，
    // 而「现在有多少东西可清」只在用户真的要动手看时才需要新鲜）。
    refetchInterval: hidden ? false : 30_000,
    refetchIntervalInBackground: false,
  })
  const mappingStats = mappingStatsQuery.data
  const clearMappingsMutation = useMutation({
    mutationFn: clearMappings,
    onSuccess: () => {
      toast(t('settings.toast.mappingsCleared'))
      mappingStatsQuery.refetch()
    },
    onError: (e) => toast(tf('settings.toast.mappingsClearFail', { e: String(e) }), 'error'),
  })
  // 版本号取引擎运行时值，不写死在前端，避免与实际产物脱节。
  const { data: status } = useQuery({ queryKey: ['proxyStatus'], queryFn: getStatus, refetchInterval: hidden ? false : 10000 })

  // 价格同步状态 + 手动触发
  const { data: priceSyncState, refetch: refetchPriceSync } = useQuery({
    queryKey: ['priceSync'],
    queryFn: getPriceSyncStatus,
    refetchInterval: hidden ? false : 30000,
  })
  const priceSyncing = priceSyncState?.syncing ?? false
  // 价格明细弹窗：搜索 + 列表
  const [priceListOpen, setPriceListOpen] = useState(false)
  const [priceSearch, setPriceSearch] = useState('')
  const { data: priceList } = useQuery({
    queryKey: ['priceList'],
    queryFn: getPriceList,
    enabled: priceListOpen,
  })
  const openPriceList = () => { setPriceSearch(''); setPriceListOpen(true) }
  const syncPricesMutation = useMutation({
    mutationFn: syncPricesNow,
    onSuccess: (r) => {
      if (!r.ok) {
        toast(r.error || t('settings.toast.syncFail'), 'error')
      } else {
        toast(tf('settings.toast.syncDone', { n: r.state?.model_count ?? 0 }))
      }
      refetchPriceSync()
    },
    onError: (e: Error) => toast(`${t('settings.toast.syncErr')}：${e.message}`, 'error'),
  })

  const upstreams = useMemo(() => cfg?.upstreams ?? [], [cfg?.upstreams])
  const verificationUpstreams = useMemo(() => {
    const seen = new Set(upstreams.map((u) => u.name))
    const list: { name: string }[] = [...upstreams]
    const sub = cfg?.subscription_proxy
    if (sub?.enabled && sub.profiles) {
      for (const [id, prof] of Object.entries(sub.profiles)) {
        if (prof?.enabled !== false && !seen.has(id)) {
          seen.add(id)
          list.push({ name: id })
        }
      }
    }
    return list
  }, [upstreams, cfg?.subscription_proxy])
  const egressActive = Boolean(cfg?.egress_proxy?.enabled && cfg?.egress_proxy?.url)
  const hasUnconfiguredEgress = useMemo(
    () => upstreams.some((u) => u.use_proxy) && !egressActive,
    [upstreams, egressActive],
  )

  const handleGoToEgress = () => {
    setEditing(null)
    setAdding(false)
    if (embeddedTab) {
      navigate('/settings?tab=advanced#egress-proxy')
    } else {
      setActiveTab('advanced')
      setTimeout(() => {
        document.getElementById('egress-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'center' })
      }, 100)
    }
  }

  useEffect(() => {
    if (window.location.hash === '#egress-proxy') {
      if (!embeddedTab && activeTab !== 'advanced') {
        setActiveTab('advanced')
      }
      setTimeout(() => {
        document.getElementById('egress-proxy')?.scrollIntoView({ behavior: 'smooth', block: 'center' })
      }, 150)
    }
  }, [activeTab, embeddedTab])
  const nextPort = useMemo(() => {
    const used = new Set(upstreams.map((u) => u.port))
    // 18704 已被内置 Gemini 上游占用；从 18701 起找第一个空闲端口，
    // 既兼容旧配置缺省项，也不会把新客户端默认值撞到 Gemini 上。
    for (let p = 18701; p <= 18799; p++) {
      if (!used.has(p)) return p
    }
    return 18711
  }, [upstreams])

  const words = useMemo(() => {
    const raw = cfg?.sensitive as Record<string, string[]> | undefined
    return raw ?? {}
  }, [cfg])

  const saveQueueRef = useRef<Promise<void>>(Promise.resolve())

  const save = async (next: Partial<ShieldConfig> | (() => Promise<SaveConfigResponse>), msg?: string) => {
    setSaving(true)
    // 串行执行保存请求；规则开关只提交变化的条目，不携带旧的整表快照。
    const task = saveQueueRef.current.then(async () => {
      try {
        const r = await (typeof next === 'function' ? next() : saveConfig(next))
        if (!r.ok) {
          toast(r.error || t('settings.toast.saveFailed'), 'error')
          return
        }
        if (r.warnings?.length) {
          r.warnings.forEach((w) => toast(w, 'error'))
        }
        if (r.proxy_restarted) toast(t('settings.toast.restarted'))
        else toast(msg || t('settings.toast.saved'))
        if (r.config) {
          queryClient.setQueryData(['config'], r.config)
        }
        queryClient.invalidateQueries({ queryKey: ['config'] })
        queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
        queryClient.invalidateQueries({ queryKey: ['subscriptionStatus'] })
      } catch (e) {
        toast(`${t('settings.toast.saveFailed')}：${String(e)}`, 'error')
      }
    })
    saveQueueRef.current = task.catch(() => {})
    try {
      await task
    } finally {
      setSaving(false)
    }
  }

  /**
   * 顺序下发多条配置增量；任一步失败立即返回该错误，不再继续后续步骤，
   * 避免「一半生效一半没生效」的中间态。返回最后一步的响应（含最新配置）。
   */
  const patchSequence = async (steps: ConfigPatch[]): Promise<SaveConfigResponse> => {
    let last: SaveConfigResponse | null = null
    for (const step of steps) {
      last = await patchConfig(step)
      if (!last.ok) return last
    }
    if (!last) throw new Error(t('settings.toast.saveFailed'))
    return last
  }

  const onSaveUpstream = (u: UpstreamConfig) => {
    // 清理空 header（Key 为空或 Value 为空的条目不发后端）
    const extra = u.extra_headers ?? {}
    const cleanExtra = Object.fromEntries(Object.entries(extra).filter(([, v]) => v.trim() !== ''))
    const clean: UpstreamConfig = {
      ...u,
      name: String(u.name ?? '').trim(),
      target: String(u.target ?? '').trim(),
      extra_headers: Object.keys(cleanExtra).length ? cleanExtra : undefined,
    }
    // 编辑：按原 name 匹配（改名/改端口都更新而非新增）；新增：无匹配则添加
    const isEdit = editing != null
    // 只提交这一个客户端，由服务端在锁内按 name 就地更新/追加。
    // 提交整份 upstreams 快照会覆盖掉另一个标签页刚加/刚删的客户端。
    const matchName = isEdit ? editing!.name : undefined
    save(() => patchConfig({ key: 'upstreams', op: 'list_upsert', value: clean, match: matchName }),
      isEdit ? t('settings.toast.clientUpdated') : t('settings.toast.clientAdded'))
    setEditing(null)
    setAdding(false)
  }

  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const removeUpstream = (name: string) => {
    save(() => patchConfig({ key: 'upstreams', op: 'list_del', value: name }), tf('settings.toast.deleted', { name }))
    setConfirmDelete(null)
  }

  const doTest = async (u: UpstreamConfig) => {
    setTesting(u.name)
    setTestResult((r) => ({ ...r, [u.name]: '' }))
    try {
      const r = await testUpstream({
        name: u.name, port: u.port, mode: testMode,
        api_key: testApiKey || undefined,
        model: testModel || undefined,
        path_prefix: testPathPrefix || undefined,
      })
      setTestResult((m) => ({
        ...m,
        [u.name]: r.ok ? `✓ ${r.message ?? (testMode === 'port' ? t('settings.toast.portListenOk') : t('settings.toast.testOk'))}` : `✗ ${r.error ?? t('settings.toast.testFailed')}`,
      }))
      if (!r.ok) toast(`${t('settings.toast.testFailed')}：${r.error}`, 'error')
      else toast(t('settings.toast.testPassed'))
    } catch (e) {
      setTestResult((m) => ({ ...m, [u.name]: `✗ ${String(e)}` }))
    } finally {
      setTesting(null)
    }
  }

  const addWord = (cat: string, val: string) => {
    const v = val.trim()
    if (!v) return
    const existing = (words[cat] ?? [])
    // 去重：已存在则提示，不重复添加
    if (existing.some((x) => x === v)) {
      toast(tf('settings.toast.wordExists', { word: v }), 'error')
      setAddWordVal('')
      return
    }
    // 短词告警（不阻断）：自定义词是无边界的字面子串匹配，1-2 字符会连带打码 data1 这类
    // 标识符（实测加 "a1" 会把 "data1" 变成 "dat{{TERM_x}}"），把上游 prompt 改坏且极难排查。
    // re: 正则词走用户自己的模式，不套用这个长度门槛。
    if (v.length < 3 && !v.startsWith('re:')) {
      toast(tf('settings.toast.wordTooShort', { word: v, n: v.length }), 'error')
    }
    // 大小写变体友好提示（不阻断）：系统默认忽略大小写
    if (!v.startsWith('re:')) {
      const caseMatch = existing.find((x) => !x.startsWith('re:') && x.toLowerCase() === v.toLowerCase())
      if (caseMatch) {
        toast(tf('settings.words.caseVariantExists', { word: caseMatch }))
      }
    }
    save(() => patchConfig({ key: 'sensitive', op: 'list_add', path: [cat], value: [v] }), t('settings.toast.added'))
    setAddWordVal('')
    setAddWordCat(null)
  }

  const removeWord = (cat: string, word: string) => {
    save(() => patchConfig({ key: 'sensitive', op: 'list_remove', path: [cat], value: [word] }), t('settings.toast.removed'))
  }

  const addCategory = (name: string) => {
    if (!name.trim()) return
    save(() => patchConfig({ key: 'sensitive', op: 'set', path: [name.trim()], value: [] }), t('settings.toast.catAdded'))
    setNewCatName('')
  }

  const exportWords = () => {
    const data = {
      version: 1,
      exported_at: new Date().toISOString(),
      sensitive: cfg?.sensitive ?? {},
      sensitive_disabled: cfg?.sensitive_disabled ?? [],
      sensitive_word_disabled: cfg?.sensitive_word_disabled ?? {},
      credential_categories: cfg?.credential_categories ?? [],
      sensitive_word_whole: cfg?.sensitive_word_whole ?? [],
    }
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    const dateStr = new Date().toISOString().slice(0, 10)
    a.href = url
    a.download = `maskit-words-${dateStr}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
    toast(t('settings.words.exportSuccess'))
  }

  const removeCategory = (cat: string) => {
    // 四条增量分别对应「删分类 / 清该分类的禁用词 / 取消该分类的整类禁用 / 清凭据标记」。
    // 原先提交三份整表快照，任一表在别处被并发改动都会被静默覆盖。
    // 凭据标记必须一并清：留着会让以后新建的同名分类「继承」一个用户早已忘记的
    // 凭据属性（引擎 normalize_config 也会按分类存在性过滤，这里同步做一遍）。
    save(() => patchSequence([
      { key: 'sensitive', op: 'map_del', value: [cat] },
      { key: 'sensitive_word_disabled', op: 'map_del', value: [cat] },
      { key: 'sensitive_disabled', op: 'list_remove', value: [cat] },
      { key: 'credential_categories', op: 'list_remove', value: [cat] },
    ]), tf('settings.toast.catDeleted', { cat }))
  }

  const setRule = (rule: string, on: boolean) => {
    save(() => saveBuiltinRules({ [rule]: on }), tf(on ? 'settings.toast.ruleOn' : 'settings.toast.ruleOff', { rule }))
  }

  // per-kind 三态（B-4）：走增量 patch（`merge` 到 `rule_actions`），
  // 不整份覆盖 —— 整表快照会把另一个标签页刚改的其它规则冲掉。
  const setRuleAction = (rule: string, action: string) => {
    save(
      () => patchConfig({ key: 'rule_actions', op: 'merge', value: { [rule]: action } }),
      tf('settings.toast.ruleAction', { rule, action }),
    )
  }

  // 前缀增删一律下发增量：整表快照会把并发新增的前缀覆盖掉
  const addSecret = (p: string, msg?: string) => save(() => patchConfig({ key: 'secret_prefixes', op: 'list_add', value: [p] }), msg || t('settings.toast.prefixUpdated'))
  const removeSecret = (p: string, msg?: string) => save(() => patchConfig({ key: 'secret_prefixes', op: 'list_remove', value: [p] }), msg || t('settings.toast.prefixUpdated'))
  const clearSecret = (msg?: string) => save(() => patchConfig({ key: 'secret_prefixes', op: 'set', value: [] }), msg || t('settings.toast.prefixUpdated'))

  const handleAddPrefix = () => {
    const p = newPrefix.trim()
    if (!p) return
    if (secretPrefixes.includes(p)) {
      toast(t('settings.words.prefixExists'), 'error')
      return
    }
    if (!/^[@A-Za-z0-9][@A-Za-z0-9_.-]*$/.test(p) || p.length > 32) {
      toast(t('settings.words.prefixInvalid'), 'error')
      return
    }
    addSecret(p, `${t('settings.toast.prefixUpdated')} (+${p})`)
    setNewPrefix('')
  }

  const doOpenDataDir = async () => {
    try {
      await openDataDir()
    } catch {
      // 忽略
    }
  }

  const toggle = (key: keyof ShieldConfig, v: boolean) => {
    if (riskConfirmDescKey(String(key), v)) {
      setPendingRisk({
        key: String(key),
        label: advItemTitleKey(String(key)) ? t(advItemTitleKey(String(key))) : String(key),
        value: v,
        onConfirm: () => {
          void save({ [key]: v } as Partial<ShieldConfig>)
        },
      })
      return
    }
    return save({ [key]: v } as Partial<ShieldConfig>)
  }

  // 高级设置搜索：平滑滚动到目标卡片并用 feature-spotlight 高亮 2.2s
  const jumpToAdvSection = (anchorId: string) => {
    setAdvQuery('')
    window.requestAnimationFrame(() => {
      window.setTimeout(() => {
        const el = document.getElementById(anchorId)
        if (!el) return
        el.scrollIntoView({ behavior: 'smooth', block: 'start' })
        el.classList.remove('feature-spotlight')
        void el.offsetWidth
        el.classList.add('feature-spotlight')
        window.setTimeout(() => el.classList.remove('feature-spotlight'), 2200)
      }, 40)
    })
  }

  const builtinRules = (cfg?.builtin_rules as Record<string, boolean>) ?? {}
  // per-kind 三态（B-4）：缺省 mask。`warn` = **只提醒、明文出网**，UI 必须标清。
  const ruleActions = (cfg?.rule_actions as Record<string, string>) ?? {}
  const ruleMeta = (cfg?._meta?.builtin_rule_meta as Record<string, string>) ?? {}
  const secretPrefixes = (cfg?.secret_prefixes as string[]) ?? []
  const streamExclude = (cfg?.stream_exclude_hosts as string[]) ?? []
  // 分类级禁用（sensitive_disabled: string[]）
  const catDisabledList = (cfg?.sensitive_disabled as string[]) ?? []
  const toggleCatDisabled = (cat: string) => {
    if (!cfg) return
    const wasDisabled = catDisabledList.includes(cat)
    save(() => patchConfig({
      key: 'sensitive_disabled',
      op: wasDisabled ? 'list_remove' : 'list_add',
      value: [cat],
    }), tf(wasDisabled ? 'settings.toast.catEnabled' : 'settings.toast.catDisabled', { cat }))
  }

  // 词级禁用（sensitive_word_disabled: {label: [words]}）
  const wordDisabled = (cfg?.sensitive_word_disabled as Record<string, string[]>) ?? {}

  // 凭据类分类（credential_categories: [labels]）
  //
  // 这是**安全红线开关**：凭据判定此前只看内置集合，用户把 API key 放进中文分类时
  // label 不在集合里 → items[].original 明文落库。标记后引擎按 is_credential() 处理，
  // 只存打码形态 + 摘要。前端这里只负责把标记写进配置，不做任何本地推断——
  // 「哪些值算凭据」必须由用户显式声明，靠猜必然漏。
  const credentialCats = (cfg?.credential_categories as string[]) ?? []
  const toggleCatCredential = (cat: string) => {
    if (!cfg) return
    const was = credentialCats.includes(cat)
    save(() => patchConfig({
      key: 'credential_categories',
      op: was ? 'list_remove' : 'list_add',
      value: [cat],
    }), tf(was ? 'settings.toast.catCredentialOff' : 'settings.toast.catCredentialOn', { cat }))
  }

  const toggleWordDisabled = (cat: string, word: string) => {
    if (!cfg) return
    const wasDisabled = (wordDisabled[cat] ?? []).includes(word)
    save(() => patchConfig({
      key: 'sensitive_word_disabled',
      op: wasDisabled ? 'list_remove' : 'list_add',
      path: [cat],
      value: [word],
    }), wasDisabled ? t('settings.toast.wordEnabled') : t('settings.toast.wordDisabled'))
  }

  // 整词匹配开关（sensitive_word_whole: [words]）：开启后该词两侧加边界，
  // 避免短词子串误命中更长的词。
  const wordWhole = (cfg?.sensitive_word_whole as string[]) ?? []
  const toggleWordWhole = (word: string) => {
    if (!cfg) return
    const wasWhole = wordWhole.includes(word)
    save(() => patchConfig({
      key: 'sensitive_word_whole',
      op: wasWhole ? 'list_remove' : 'list_add',
      value: [word],
    }), wasWhole ? t('settings.toast.wholeOff') : t('settings.toast.wholeOn'))
  }

  return (
    <div className="space-y-4">
      {/* 独立页（clients/words/extension）保留副标题与保存态；settings 主视图由顶栏提供唯一主标题 */}
      {embeddedTab ? (
        <PageHeader
          title={embeddedTab === 'words'
            ? t('settings.pageTitle.words')
            : embeddedTab === 'clients'
              ? t('settings.pageTitle.clients')
              : t('settings.pageTitle.extension')}
          subtitle={embeddedTab === 'words'
            ? t('settings.pageSubtitle.words')
            : embeddedTab === 'clients'
              ? t('settings.pageSubtitle.clients')
              : t('settings.pageSubtitle.extension')}
          actions={
            <span className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
              {saving
                ? <><Loader2 className="h-3.5 w-3.5 animate-spin" />{t('settings.saving')}</>
                : <><Check className="h-3.5 w-3.5 text-success-ink" />{t('settings.autoSaved')}</>}
            </span>
          }
        />
      ) : (
        <div className="flex items-center justify-between gap-2 px-0.5">
          <p className="text-xs text-muted-foreground">{t('settings.pageSubtitle.advanced')}</p>
          <span className="flex shrink-0 items-center gap-1.5 text-xs font-medium text-muted-foreground">
            {saving
              ? <><Loader2 className="h-3.5 w-3.5 animate-spin" />{t('settings.saving')}</>
              : <><Check className="h-3.5 w-3.5 text-success-ink" />{t('settings.autoSaved')}</>}
          </span>
        </div>
      )}

      {!!cfg?._meta?.warnings?.length && (
        <div role="alert" className="space-y-1 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive-ink">
          {cfg._meta.warnings.map((warning, index) => <p key={index}>{warning}</p>)}
        </div>
      )}

      {/* macOS 系统设置风格：非 embedded 模式使用左侧固定分类栏 + 右侧居中阅读栏 */}
      <Tabs
        value={activeTab}
        onValueChange={(v) => {
          setActiveTab(v)
          if (!embeddedTab) {
            setSearchParams(v === 'advanced' ? {} : { tab: v }, { replace: true })
          }
        }}
        className={embeddedTab ? 'w-full' : 'flex w-full flex-col gap-5 lg:flex-row lg:items-start'}
      >
        {!embeddedTab && (
          <div className="w-full shrink-0 lg:sticky lg:top-0 lg:w-[196px]">
            <div className="rounded-xl border border-border/70 bg-card/85 p-2 shadow-card">
              <div className="relative mb-2">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={advQuery}
                  onChange={(e) => {
                    setAdvQuery(e.target.value)
                    if (activeTab !== 'advanced' && e.target.value.trim()) {
                      setActiveTab('advanced')
                      setSearchParams({}, { replace: true })
                    }
                  }}
                  placeholder={t('settings.advanced.searchPlaceholder')}
                  className="h-8 w-full pl-8 pr-2 text-xs"
                />
              </div>
              <TabsList className="flex h-auto w-full flex-row gap-0.5 overflow-x-auto bg-transparent p-0 lg:flex-col lg:items-stretch">
                <TabsTrigger value="advanced" className="justify-start gap-1.5 rounded-lg px-2.5 py-2 text-[13px] data-[state=active]:bg-primary/12 data-[state=active]:text-primary-ink data-[state=active]:shadow-none">
                  <span className="truncate">{t('settings.tab.advanced')}</span>
                  {hasUnseenSettingsTabFeature('advanced', seenFeatures) && (
                    <span className="ml-auto rounded bg-primary/15 px-1 py-px text-[9px] font-semibold uppercase text-primary-ink">
                      {t('whatsNew.badge')}
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="security" className="justify-start rounded-lg px-2.5 py-2 text-[13px] data-[state=active]:bg-primary/12 data-[state=active]:text-primary-ink data-[state=active]:shadow-none">{t('settings.tab.security')}</TabsTrigger>
                <TabsTrigger value="tools" className="justify-start rounded-lg px-2.5 py-2 text-[13px] data-[state=active]:bg-primary/12 data-[state=active]:text-primary-ink data-[state=active]:shadow-none">{t('settings.tab.tools')}</TabsTrigger>
                <TabsTrigger value="appearance" className="justify-start gap-1.5 rounded-lg px-2.5 py-2 text-[13px] data-[state=active]:bg-primary/12 data-[state=active]:text-primary-ink data-[state=active]:shadow-none">
                  <span className="truncate">{t('settings.tab.appearance')}</span>
                  {hasUnseenSettingsTabFeature('appearance', seenFeatures) && (
                    <span className="ml-auto rounded bg-primary/15 px-1 py-px text-[9px] font-semibold uppercase text-primary-ink">
                      {t('whatsNew.badge')}
                    </span>
                  )}
                </TabsTrigger>
                <TabsTrigger value="about" className="justify-start rounded-lg px-2.5 py-2 text-[13px] data-[state=active]:bg-primary/12 data-[state=active]:text-primary-ink data-[state=active]:shadow-none">{t('settings.tab.about')}</TabsTrigger>
              </TabsList>
              <div className="mt-2 hidden space-y-0.5 border-t border-border/50 pt-2 lg:block">
                <Link to="/clients" className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs text-muted-foreground transition-colors hover:bg-foreground/[0.05] hover:text-foreground">
                  <span className="truncate">{t('nav.clients')}</span>
                  <ChevronRight className="h-3 w-3 opacity-60" />
                </Link>
                <Link to="/extension" className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs text-muted-foreground transition-colors hover:bg-foreground/[0.05] hover:text-foreground">
                  <span className="truncate">{t('nav.extension')}</span>
                  <ChevronRight className="h-3 w-3 opacity-60" />
                </Link>
                <Link to="/words" className="flex items-center justify-between rounded-lg px-2.5 py-1.5 text-xs text-muted-foreground transition-colors hover:bg-foreground/[0.05] hover:text-foreground">
                  <span className="truncate">{t('nav.words')}</span>
                  <ChevronRight className="h-3 w-3 opacity-60" />
                </Link>
              </div>
            </div>
          </div>
        )}
        <div className={embeddedTab ? 'w-full' : 'min-w-0 flex-1 max-w-3xl'}>

        {/* ===== 浏览器扩展（仅 embedded 独立页渲染；#/settings 不含此项） ===== */}
        {embeddedTab === 'extension' && (
        <TabsContent value="extension" className="space-y-4">
          <ExtBridgeCard cfg={cfg} toggle={toggle} saving={saving} />
        </TabsContent>
        )}

        {/* ===== 客户端管理（仅 embedded 独立页渲染；#/settings 不含此项） ===== */}
        {embeddedTab === 'clients' && (
        <TabsContent value="clients" className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-[13px] text-muted-foreground">
              {tf('settings.clients.count', { n: upstreams.length })}
            </p>
            <Input
              className="h-8 w-48 text-xs"
              placeholder={t('settings.clients.searchPh')}
              value={clientSearch}
              onChange={(e) => setClientSearch(e.target.value)}
            />
            <Button size="sm" variant="outline" className="" onClick={() => setAdding(true)}>
              <Plus className="mr-1 h-3.5 w-3.5" /> {t('settings.clients.add')}
            </Button>
          </div>

          {/* 测试参数 */}
          <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/30 px-3 py-2">
            <span className="text-xs text-muted-foreground">{t('settings.clients.testParams')}</span>
            <Select value={testMode} onValueChange={(v) => setTestMode(v as typeof testMode)}>
              <SelectTrigger className="h-7 w-24 text-xs"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="port">{t('settings.clients.mode.port')}</SelectItem>
                <SelectItem value="models">{t('settings.clients.mode.models')}</SelectItem>
                <SelectItem value="chat">{t('settings.clients.mode.chat')}</SelectItem>
              </SelectContent>
            </Select>
            <Input className="h-7 w-32 font-mono text-xs" placeholder={t('settings.clients.modelPh')} value={testModel} onChange={(e) => setTestModel(e.target.value)} />
            <Input className="h-7 w-40 font-mono text-xs" placeholder={t('settings.clients.apiKeyPh')} value={testApiKey} onChange={(e) => setTestApiKey(e.target.value)} />
                  <Input className="h-7 w-24 font-mono text-xs" placeholder={t('settings.clients.pathPrefixPh')} value={testPathPrefix} onChange={(e) => setTestPathPrefix(e.target.value)} />
          </div>

          {/* 网页版 AI 扩展与官方订阅通道独立页引导 */}
          <div className="grid gap-2 md:grid-cols-2">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-card px-3.5 py-2.5 text-xs text-muted-foreground shadow-card">
              <div className="flex min-w-0 items-center gap-2">
                <Globe className="h-4 w-4 shrink-0 text-primary-ink" />
                <span className="truncate">{t('settings.clients.extBridgeTip')}</span>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="h-7 shrink-0"
                onClick={() => navigate('/extension')}
              >
                {t('settings.clients.goToExtBridge')}
              </Button>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border bg-card px-3.5 py-2.5 text-xs text-muted-foreground shadow-card">
              <div className="flex min-w-0 items-center gap-2">
                <KeyRound className="h-4 w-4 shrink-0 text-primary-ink" />
                <span className="truncate">{t('settings.clients.subscriptionTip')}</span>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="h-7 shrink-0"
                onClick={() => navigate('/subscription')}
              >
                {t('settings.clients.goToSubscription')}
              </Button>
            </div>
          </div>

          {hasUnconfiguredEgress && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning/30 bg-warning/10 px-3.5 py-2.5 text-xs text-warning-ink">
              <div className="flex items-center gap-2">
                <AlertCircle className="h-4 w-4 shrink-0 text-warning-ink" />
                <span>{t('settings.clients.egressGlobalWarning')}</span>
              </div>
              <Button
                size="sm"
                variant="outline"
                className="h-7 border-warning/30 bg-background text-warning-ink hover:bg-warning/10"
                onClick={handleGoToEgress}
              >
                {t('settings.clients.goToEgressSetting')}
              </Button>
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3" style={{ alignItems: 'stretch' }}>
            {upstreams.filter((u) => !clientSearch || u.name.includes(clientSearch) || String(u.port).includes(clientSearch) || (u.target ?? '').includes(clientSearch)).map((u) => {
              const baseUrl = `http://127.0.0.1:${u.port}`
              // SDK Base URL 规范化：
              // 1. OpenAI 兼容体系：官方 SDK 要求带 /v1（例如 http://127.0.0.1:18701/v1）
              // 2. Anthropic、Gemini 体系：官方 SDK 明确要求根地址（例如 http://127.0.0.1:18703），SDK 内部会自动请求 /v1/messages 等，追加 /v1 会导致 /v1/v1/messages 404
              const cType = detectClientType(u)
              // OpenAI 规范 Base URL 带 /v1。除明确识别为 openai 外，「/v1 通配」
              // 模板（通用聚合，paths 恰为 ['/v1']）也是 OpenAI 兼容入口，同样要带；
              // anthropic/gemini/mixed 聚合保持根地址（SDK 自己拼 /v1/xxx）。
              const isStandardOpenAI = (cType === 'openai' || (u.paths ?? []).some((p) => p === '/v1'))
                && (u.paths ?? []).some((p) => p.startsWith('/v1'))
              const standardBaseUrl = isStandardOpenAI ? `${baseUrl}/v1` : baseUrl
              // Base URL 已含 /v1 时 path chips 不再重复渲染 /v1：同一卡片出现
              // 「OpenAI 带 /v1」+「/v1 复制项」两个入口，用户不知道点哪个
              const paths: string[] = ((u.paths ?? []).length > 0 ? (u.paths as string[]) : ['/v1/chat/completions', '/v1/completions', '/v1/messages', '/v1/responses'])
                .filter((p) => !(isStandardOpenAI && p === '/v1'))
              return (
              <Card key={u.port} className="flex h-full flex-col border bg-card shadow-card transition-[transform,box-shadow] duration-200 hover:-translate-y-0.5 hover:shadow-card-hover">
                <CardContent className="flex flex-1 flex-col gap-2.5 p-3.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold">{u.name}</span>
                    <Badge variant="outline" className="font-mono text-2xs">
                      :{u.port}
                    </Badge>
                    {u.use_proxy && (
                      egressActive ? (
                        <Badge
                          className="bg-warning/10 px-1.5 text-2xs font-medium text-warning-ink hover:bg-warning/10"
                          title={tf('settings.clients.egressActiveTip', { url: cfg?.egress_proxy?.url ?? '' })}
                        >
                          {t('settings.clients.egress')}
                        </Badge>
                      ) : (
                        <Badge
                          variant="outline"
                          className="gap-1 border-warning/40 bg-warning/10 px-1.5 text-2xs font-medium text-warning-ink"
                          title={t('settings.clients.egressDisabledTip')}
                        >
                          <AlertCircle className="h-3 w-3" />
                          {t('settings.clients.egress')} ({t('settings.clients.egressNotConfigured')})
                        </Badge>
                      )
                    )}
                    <code className="ml-auto truncate font-mono text-2xs text-muted-foreground" title={u.target}>
                      {u.target}
                    </code>
                    <div className="flex items-center gap-1">
                      <Button size="sm" variant="ghost" className="px-2" onClick={() => doTest(u)} disabled={testing === u.name}>
                        {testing === u.name ? <Loader2 className="h-3 w-3 animate-spin" /> : <Plug className="h-3 w-3" />}
                        {t('settings.clients.test')}
                      </Button>
                      <Button size="sm" variant="ghost" className="px-2" onClick={() => setEditing(u)}>
                        <Pencil className="h-3 w-3" /> {t('settings.clients.edit')}
                      </Button>
                      <Button size="sm" variant="ghost" className="px-2 text-destructive-ink hover:text-destructive-ink" onClick={() => setConfirmDelete(u.name)}>
                        <Trash2 className="h-3 w-3" />
                      </Button>
                    </div>
                  </div>
                  {/* Base URL 行：一键复制符合 SDK 规范的 Base URL（OpenAI 规范带 /v1） */}
                  <div className="flex items-center gap-2 rounded-lg border bg-muted/30 px-2.5 py-1.5">
                    <span className="shrink-0 text-2xs font-semibold uppercase tracking-wider text-muted-foreground">{t('settings.clients.baseUrl')}</span>
                    <code className="min-w-0 flex-1 truncate font-mono text-[12px] font-medium text-foreground">{standardBaseUrl}</code>
                    <Button
                      size="2xs" variant="ghost" className="shrink-0 gap-1 px-2"
                      onClick={() => triggerCopy(`url:${u.name}`, standardBaseUrl)}
                    >
                      {copiedMap[`url:${u.name}`] ? (
                        <>
                          <Check className="h-3 w-3 text-success-ink" />
                          <span className="font-medium text-success-ink">{t('detail.copied')}</span>
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          <span>{t('settings.clients.copy')}</span>
                        </>
                      )}
                    </Button>
                  </div>
                  {/* 支持路径：点击复制带路径的完整地址。/v1 通配被 Base URL 行
                      覆盖后 chips 可能为空（general 预设 paths 恰为 ['/v1']），
                      但 base_path / 注入头徽章仍需展示，故按三者任一存在渲染 */}
                  {(paths.length > 0
                    || ((cfg?.capture_mode ?? 'reverse') !== 'reverse' && Boolean(u.base_path))
                    || Object.keys(u.extra_headers ?? {}).length > 0) && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {paths.length > 0 && (
                      <span className="shrink-0 text-2xs font-medium text-muted-foreground">{t('settings.clients.supportPaths')}</span>
                    )}
                    {paths.map((p) => {
                      const isCopied = !!copiedMap[`path:${u.name}:${p}`]
                      return (
                        <button
                          key={p}
                          type="button"
                          title={tf('settings.clients.copyUrl', { url: `${baseUrl}${p}` })}
                          onClick={() => triggerCopy(`path:${u.name}:${p}`, `${baseUrl}${p}`)}
                          className={cn(
                            'rounded-full border px-2 py-0.5 font-mono text-2xs transition-all',
                            isCopied
                              ? 'border-success bg-success/10 font-semibold text-success-ink'
                              : 'border-border bg-card text-muted-foreground hover:border-primary/40 hover:text-foreground',
                          )}
                        >
                          {isCopied ? `✓ ${p}` : p}
                        </button>
                      )
                    })}
                    {(cfg?.capture_mode ?? 'reverse') !== 'reverse' && u.base_path && (
                      <Badge variant="outline" className="font-mono text-2xs" title={t('settings.clients.routePrefix')}>{tf('settings.clients.routePrefixVal', { p: u.base_path })}</Badge>
                    )}
                    {Object.keys(u.extra_headers ?? {}).length > 0 && (
                      <Badge variant="outline" className="font-mono text-2xs" title={tf('settings.clients.injectedHeaders', { list: Object.keys(u.extra_headers ?? {}).join(', ') })}>
                        {tf('settings.clients.headerCount', { n: Object.keys(u.extra_headers ?? {}).length })}
                      </Badge>
                    )}
                  </div>
                  )}
                  {testResult[u.name] && (
                    <div className={cn('truncate text-2xs', testResult[u.name].startsWith('✓') ? 'text-success-ink' : 'text-destructive-ink')}>
                      {testResult[u.name]}
                    </div>
                  )}
                </CardContent>
              </Card>
              )
            })}
            {upstreams.length === 0 && (
              <Card className="border bg-card shadow-card">
                <CardContent className="py-10 text-center text-sm text-muted-foreground">
                  {t('settings.clients.noClients')}
                </CardContent>
              </Card>
            )}
          </div>
          {/* 占位符 Skill（行为契约）与本地试验台：都收在接入页——它们服务的对象
              是“刚接上这些客户端的人”，与上面的客户端列表同一屏。试在前、包在后。 */}
          <LabCard />
          <VerificationCard upstreams={verificationUpstreams} />
          <SkillBundleCard version={status?.version} />
        </TabsContent>
        )}

        {/* ===== 敏感词库（仅 embedded 独立页渲染） ===== */}
        {embeddedTab === 'words' && (
        <TabsContent value="words" className="space-y-4">
          <Tabs value={wordsSubTab} onValueChange={(v) => setWordsSubTab(v as 'custom' | 'builtin')} className="w-full">
            <TabsList className="mb-2">
              <TabsTrigger value="custom">{t('words.tab.custom')}</TabsTrigger>
              <TabsTrigger value="builtin">{t('words.tab.builtin')}</TabsTrigger>
            </TabsList>

            <TabsContent value="custom" className="space-y-4">
          <div className="flex items-center justify-between">
            <p className="text-[13px] text-muted-foreground">
              {tf('settings.words.count', { a: Object.keys(words).length, b: Object.values(words).reduce((a, b) => a + b.length, 0) })}
            </p>
            <div className="flex gap-1.5">
              <Button size="xs" variant="outline" className="text-xs" onClick={() => {
                // 并集：保留已有禁用 + 新增 ≤2 字短词，不覆盖用户手动禁用的长词。
                // 按分类下发 list_add 增量（服务端也是并集），避免整表覆盖。
                const steps: ConfigPatch[] = []
                let total = 0
                Object.entries(words).forEach(([cat, list]) => {
                  const shorts = list.filter((w) => w.length <= 2)
                  if (!shorts.length) return
                  total += shorts.length
                  steps.push({ key: 'sensitive_word_disabled', op: 'list_add', path: [cat], value: shorts })
                })
                if (!steps.length) return
                save(() => patchSequence(steps), tf('settings.toast.disableShorts', { n: total }))
              }} title={t('settings.words.disableShortsTitle')}>
                {t('settings.words.disableShorts')}
              </Button>
              <div className="flex items-center gap-1.5">
                {newCatName !== '' && (
                  <Input
                    className="h-7 w-32 text-xs"
                    placeholder={t('settings.words.catNamePh')}
                    value={newCatName}
                    onChange={(e) => setNewCatName(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && addCategory(newCatName)}
                    autoFocus
                  />
                )}
                <Button size="xs" variant="outline" className="text-xs" onClick={() => newCatName === '' ? setNewCatName(' ') : addCategory(newCatName)}>
                  <Plus className="mr-1 h-3 w-3" /> {t('settings.words.newCat')}
                </Button>
              </div>
              <Button size="xs" variant="outline" className="text-xs" onClick={() => setEnvImportOpen(true)}>
                <FileText className="mr-1 h-3 w-3" /> {t('settings.words.envImport')}
              </Button>
              <Button size="xs" variant="outline" className="text-xs" onClick={() => setWordsImportOpen(true)}>
                <Upload className="mr-1 h-3 w-3" /> {t('settings.words.import')}
              </Button>
              <Button size="xs" variant="outline" className="text-xs" onClick={exportWords}>
                <Download className="mr-1 h-3 w-3" /> {t('settings.words.export')}
              </Button>
            </div>
          </div>

          {/* 词表未生效告警（引擎侧外发）：整表失效时面板原本完全看不出来 ——
              词库显示得好好的、代理照常 200，只是所有词都不命中。见 S35 自检项。 */}
          {(() => {
            const w = status?.words
            const bad = Object.entries(w?.issues ?? {})
            const emptyTable = !w?.engine_stale && (w?.configured ?? 0) > 0 && w?.engine_count === 0
            if (!bad.length && !emptyTable) return null
            return (
              <div className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-2xs leading-snug text-warning-ink">
                <div className="font-medium">
                  {tf('settings.words.tableIssues', { n: bad.length || (w?.configured ?? 0) })}
                </div>
                {bad.length > 0 && (
                  <ul className="mt-1 list-disc space-y-0.5 pl-4 font-mono">
                    {bad.slice(0, 5).map(([word, why]) => (
                      <li key={word}>{word} — {why}</li>
                    ))}
                  </ul>
                )}
                <div className="mt-1 text-muted-foreground">{t('settings.words.tableIssuesHint')}</div>
              </div>
            )
          })()}
          {/* 分类词表：卡片式（每分类一张卡，网格布局） */}
          <div className="rounded-lg border bg-muted/30 px-3 py-2 text-2xs text-muted-foreground space-y-1">
            <div>
              {t('settings.words.regexHint').split('{n}')[0]}<code className="font-mono">re:</code>{t('settings.words.regexHint').split('{n}').slice(1).join('{n}')}
            </div>
            <div>
              {t('settings.words.caseInsensitiveHint')}
            </div>
          </div>
          {/* 词条搜索：词库多时快速定位 */}
          {Object.values(words).reduce((n, l) => n + l.length, 0) > 15 && (
            <div className="relative max-w-xs">
              <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={wordSearch}
                onChange={(e) => setWordSearch(e.target.value)}
                placeholder={t('settings.words.searchPh')}
                className="h-8 pl-8 pr-7 text-xs"
              />
              {wordSearch && (
                <button
                  type="button"
                  onClick={() => setWordSearch('')}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
          )}
          {/* 等高拉伸（items-stretch）：分类间词条数差异大（1 条 vs 12 条），
              试过 items-start 让卡片按内容收缩，结果两列高度参差、看起来像瀑布流，
              比卡底留白更乱。留白是整洁的代价，参差不是。 */}
          <div className="grid items-stretch gap-3 md:grid-cols-2">
            {Object.entries(words).map(([cat, list]) => {
              const isCatDisabled = catDisabledList.includes(cat)
              const isCredentialCat = credentialCats.includes(cat)
              const filtered = wordSearch.trim()
                ? list.filter((w) => w.toLowerCase().includes(wordSearch.trim().toLowerCase()))
                : list
              return (
              <Card
                key={cat}
                className={cn(
                  'group flex h-full flex-col border bg-card shadow-card transition-all hover:shadow-card-hover',
                  isCatDisabled && 'border-dashed border-border/80 bg-muted/15 opacity-65 hover:opacity-100',
                )}
              >
                <CardHeader className="flex-row items-center justify-between space-y-0 pb-2">
                  <div className="flex items-center gap-2">
                    <Switch
                      checked={!isCatDisabled}
                      onCheckedChange={() => toggleCatDisabled(cat)}
                      className="shrink-0"
                      title={isCatDisabled ? t('settings.words.catEnableHint') : t('settings.words.catDisableHint')}
                    />
                    <span className={cn('text-[13px] font-semibold', isCatDisabled && 'text-muted-foreground line-through')}>{cat}</span>
                    <span className={cn('flex h-5 min-w-5 items-center justify-center rounded-full px-1.5 text-2xs font-semibold', isCatDisabled ? 'bg-muted text-muted-foreground' : 'bg-primary/10 text-primary-ink')}>
                      {list.length}
                    </span>
                    {isCatDisabled && (
                      <span className="rounded bg-muted/80 px-1.5 py-0.5 text-2xs font-medium text-muted-foreground">
                        {t('settings.words.catDisabledBadge')}
                      </span>
                    )}
                    {/* 凭据类标记：分类名就是占位符标签，而凭据判定只看标签——
                        中文分类（如「密钥」）不标记就会让原文落库。做成可点击的小徽章，
                        标记后常显（不藏在悬停里）：它是「原文会/不会落库」的区分点。 */}
                    <button
                      type="button"
                      onClick={() => toggleCatCredential(cat)}
                      title={isCredentialCat ? t('settings.words.credentialOnHint') : t('settings.words.credentialOffHint')}
                      className={cn(
                        'shrink-0 rounded px-1.5 py-0.5 text-2xs font-medium transition-colors',
                        isCredentialCat
                          ? 'bg-warning/15 text-warning-ink hover:bg-warning/25'
                          : 'text-muted-foreground/60 opacity-0 hover:text-foreground group-hover:opacity-100',
                      )}
                    >
                      {isCredentialCat ? t('settings.words.credentialBadge') : t('settings.words.credentialOff')}
                    </button>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {addWordCat === cat ? (
                      <Input
                        className="h-6 w-28 text-xs"
                        placeholder={t('settings.words.inputWordPh')}
                        title={t('settings.words.regexTitle')}
                        value={cat === addWordCat ? addWordVal : ''}
                        onChange={(e) => setAddWordVal(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault()
                            if (addWordVal.trim()) addWord(cat, addWordVal)
                          }
                        }}
                        onBlur={() => { if (!addWordVal.trim()) setAddWordCat(null) }}
                        autoFocus
                      />
                    ) : null}
                    <Button
                      size="2xs"
                      variant="ghost"
                      className="px-2"
                      title={t('settings.words.regexTitle')}
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={() => {
                        if (addWordCat === cat) {
                          if (addWordVal.trim()) {
                            addWord(cat, addWordVal)
                          } else {
                            setAddWordCat(null)
                          }
                        } else {
                          setAddWordCat(cat)
                          setAddWordVal('')
                        }
                      }}
                    >
                      {addWordCat === cat && addWordVal.trim() ? t('common.save') : t('settings.words.addWord')}
                    </Button>
                    <Button
                      size="icon"
                      variant="ghost"
                      className="h-6 w-6 text-muted-foreground hover:bg-destructive/10 hover:text-destructive-ink"
                      title={t('settings.words.deleteCat')}
                      onClick={() => {
                        if (list.length > 0) {
                          setConfirmDeleteCat({ name: cat, count: list.length })
                        } else {
                          removeCategory(cat)
                        }
                      }}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </CardHeader>
                <CardContent>
                  <div className="flex min-h-8 flex-wrap gap-1.5">
                    {filtered.map((w) => {
                      const disabled = (wordDisabled[cat] ?? []).includes(w)
                      const whole = wordWhole.includes(w)
                      // 三态：正常 → 整词匹配 → 禁用（循环）
                      const nextAction = () => {
                        if (disabled) {
                          // 禁用 → 正常
                          toggleWordDisabled(cat, w)
                        } else if (whole) {
                          // 整词 → 禁用
                          toggleWordWhole(w)
                          toggleWordDisabled(cat, w)
                        } else {
                          // 正常 → 整词
                          toggleWordWhole(w)
                          if (/[\u4e00-\u9fff]/.test(w)) {
                            toast(t('settings.words.cjkWholeHint'))
                          }
                        }
                      }
                      return (
                        <span
                          key={w}
                          className={cn(
                            'group inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs transition-colors',
                            disabled
                              ? 'border-border bg-muted/30 text-muted-foreground line-through opacity-60'
                              : whole
                                ? 'border-warning/40 bg-warning/10 text-warning-ink'
                                : 'border-primary/15 bg-primary/5 text-foreground hover:border-primary/40',
                          )}
                        >
                          <button
                            title={disabled ? t('settings.words.wordTitle') : whole ? t('settings.words.wholeTitle') : t('settings.words.substrTitle')}
                            onClick={nextAction}
                          >
                            {w}
                            {whole && !disabled && <span className="ml-0.5 text-2xs font-bold">{t('settings.words.wholeBadge')}</span>}
                          </button>
                          <button
                            type="button"
                            className="text-muted-foreground opacity-50 transition-opacity hover:text-destructive group-hover:opacity-100"
                            onClick={() => removeWord(cat, w)}
                            title={t('settings.words.delTitle')}
                            aria-label={t('settings.words.delTitle')}
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      )
                    })}
                    {filtered.length === 0 && (
                      <span className="text-xs text-muted-foreground">{wordSearch ? t('settings.words.noMatch') : t('settings.words.emptyCat')}</span>
                    )}
                  </div>
                </CardContent>
              </Card>
              )
            })}
            {Object.keys(words).length === 0 && (
              <Card className="col-span-full border bg-card shadow-card">
                <CardContent className="py-10 text-center text-sm text-muted-foreground">
                  {t('settings.words.noCats')}
                </CardContent>
              </Card>
            )}
          </div>

          {/* 分类删除确认弹窗 */}
          <Dialog open={!!confirmDeleteCat} onOpenChange={(open) => !open && setConfirmDeleteCat(null)}>
            <DialogContent className="max-w-md">
              <DialogHeader>
                <DialogTitle className="flex items-center gap-2 text-destructive-ink">
                  <AlertTriangle className="h-5 w-5" />
                  {t('settings.words.confirmDeleteCatTitle')}
                </DialogTitle>
                <DialogDescription className="pt-2 text-sm leading-relaxed text-foreground">
                  {tf('settings.words.confirmDeleteCatDesc', {
                    name: confirmDeleteCat?.name ?? '',
                    count: confirmDeleteCat?.count ?? 0,
                  })}
                </DialogDescription>
              </DialogHeader>
              <DialogFooter className="gap-2">
                <Button variant="outline" size="sm" onClick={() => setConfirmDeleteCat(null)}>
                  {t('common.cancel')}
                </Button>
                <Button
                  variant="destructive"
                  size="sm"
                  onClick={() => {
                    if (confirmDeleteCat) {
                      removeCategory(confirmDeleteCat.name)
                      setConfirmDeleteCat(null)
                    }
                  }}
                >
                  {t('common.confirmDelete')}
                </Button>
              </DialogFooter>
            </DialogContent>
          </Dialog>

          {/* 从 .env 导入：目标分类候选取引擎内置标签（cfg.builtin_rules 的键），
              这样用户不必先手工建分类；凭据行的可选范围由对话框内部收窄到凭据标签。 */}
          <EnvImportDialog
            open={envImportOpen}
            onOpenChange={setEnvImportOpen}
            words={words}
            builtinLabels={Object.keys(builtinRules)}
            credentialCategories={credentialCats}
            onImport={(next, msg) => save(() => {
              // 只下发「本地快照里没有的新词」，按分类走 list_add 增量，
              // 不整份覆盖 sensitive（会丢掉别处并发新增的词条与分类）。
              const steps: ConfigPatch[] = []
              for (const [cat, list] of Object.entries(next)) {
                const before = new Set(words[cat] ?? [])
                const added = (list ?? []).filter((w) => !before.has(w))
                if (added.length) steps.push({ key: 'sensitive', op: 'list_add', path: [cat], value: added })
              }
              return patchSequence(steps)
            }, msg)}
          />

          <WordsImportDialog
            open={wordsImportOpen}
            onOpenChange={setWordsImportOpen}
            currentSensitive={words}
            currentSensitiveDisabled={cfg?.sensitive_disabled ?? []}
            currentSensitiveWordDisabled={wordDisabled}
            currentSensitiveWordWhole={wordWhole}
            onImport={(payload, msg) => {
              save(payload, msg)
            }}
          />
            </TabsContent>

            <TabsContent value="builtin" className="space-y-4">
          <Card className="border bg-card shadow-card">
            <CardHeader className="flex-row items-center justify-between space-y-0">
              <div>
                <CardTitle className="text-sm font-semibold">{t('settings.words.builtinRules')}</CardTitle>
                <p className="mt-0.5 text-2xs text-muted-foreground">{t('settings.words.builtinRulesHint')}</p>
              </div>
              <div className="flex gap-1.5">
                <Button size="2xs" variant="outline" className="" disabled={Object.keys(builtinRules).length === 0} onClick={() => {
                  const next = Object.fromEntries(Object.keys(builtinRules).map((r) => [r, true]))
                  save(() => saveBuiltinRules(next), t('settings.toast.allOn'))
                }}>{t('settings.words.allOn')}</Button>
                <Button size="2xs" variant="outline" className="" disabled={Object.keys(builtinRules).length === 0} onClick={() => {
                  const next = Object.fromEntries(Object.keys(builtinRules).map((r) => [r, false]))
                  save(() => saveBuiltinRules(next), t('settings.toast.allOff'))
                }}>{t('settings.words.allOff')}</Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              {BUILTIN_RULE_GROUPS.map((group) => {
                const groupRules = group.rules.filter((r) => r in builtinRules)
                if (groupRules.length === 0) return null
                const onCount = groupRules.filter((r) => builtinRules[r]).length
                return (
                  <div key={group.key} className="space-y-2">
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-semibold text-foreground/80">{t(group.labelKey)}</span>
                      <span className="rounded-full bg-muted px-1.5 py-0.5 font-mono text-2xs text-muted-foreground">
                        {onCount}/{groupRules.length}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 md:grid-cols-3">
                      {groupRules.map((rule) => {
                        const on = Boolean(builtinRules[rule])
                        const switchId = `builtin-rule-${rule}`
                        return (
                          <div
                            key={rule}
                            title={ruleMeta[rule] || rule}
                            className={cn(
                              'flex items-center justify-between rounded-lg border px-3 py-2 transition-colors',
                              on
                                ? 'border-primary/25 bg-primary/5 hover:border-primary/40'
                                : 'border-border bg-muted/30 opacity-70 hover:opacity-100',
                            )}
                          >
                            <label htmlFor={switchId} className="min-w-0 flex-1 cursor-pointer pr-2">
                              <span className={cn('font-mono text-xs', on && 'font-medium text-primary-ink')}>{rule}</span>
                              {ruleMeta[rule] && (
                                <div className="truncate text-2xs text-muted-foreground" title={ruleMeta[rule]}>{ruleMeta[rule]}</div>
                              )}
                            </label>
                            <div className="flex shrink-0 items-center gap-1">
                              {on && (
                                <Select
                                  value={ruleActions[rule] ?? 'mask'}
                                  onValueChange={(v) => setRuleAction(rule, v)}
                                >
                                  <SelectTrigger
                                    aria-label={t('settings.words.actionHint')}
                                    title={t('settings.words.actionHint')}
                                    className={cn(
                                      'h-6 w-auto min-w-[4.5rem] gap-1 px-1.5 py-0 font-mono text-2xs',
                                      (ruleActions[rule] ?? 'mask') === 'warn'
                                        ? 'border-warning/50 text-warning-ink'
                                        : (ruleActions[rule] ?? 'mask') === 'block'
                                          ? 'border-destructive/50 text-destructive-ink'
                                          : 'border-border text-muted-foreground',
                                    )}
                                  >
                                    <SelectValue />
                                  </SelectTrigger>
                                  <SelectContent>
                                    <SelectItem value="mask">{t('settings.words.actionMask')}</SelectItem>
                                    <SelectItem value="warn">{t('settings.words.actionWarn')}</SelectItem>
                                    <SelectItem value="block">{t('settings.words.actionBlock')}</SelectItem>
                                  </SelectContent>
                                </Select>
                              )}
                              <Switch id={switchId} checked={on} onCheckedChange={(v) => setRule(rule, v)} className="shrink-0" />
                            </div>
                          </div>
                        )
                      })}
                    </div>
                  </div>
                )
              })}
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardHeader className="space-y-1">
              <CardTitle className="text-sm font-semibold">{t('settings.words.secretPrefix')}</CardTitle>
              <CardDescription className="text-xs text-muted-foreground">
                {t('settings.words.secretPrefixDesc')}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-2">
                {secretPrefixes.map((p) => (
                  <span key={p} className="group inline-flex items-center gap-1 rounded-full border bg-muted/30 px-2.5 py-0.5 font-mono text-xs">
                    {p}
                    <button type="button" className="text-muted-foreground opacity-60 hover:text-destructive group-hover:opacity-100" onClick={() => removeSecret(p, `${t('settings.toast.removed')} ${p}`)} title={t('settings.words.delTitle')} aria-label={t('settings.words.delTitle')}><X className="h-3 w-3" /></button>
                  </span>
                ))}
                <div className="flex items-center gap-1.5">
                  <Input
                    className="h-7 w-36 text-xs font-mono"
                    placeholder={t('settings.words.prefixPh')}
                    value={newPrefix}
                    onChange={(e) => setNewPrefix(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        handleAddPrefix()
                      }
                    }}
                  />
                  <Button
                    size="2xs" variant="ghost" className=""
                    onClick={handleAddPrefix}
                  >
                    {t('settings.words.prefixAdd')}
                  </Button>
                </div>
                {secretPrefixes.length > 0 && (
                  <Button size="2xs" variant="ghost" className="text-muted-foreground" onClick={() => clearSecret()}>
                    {t('settings.words.clear')}
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>
            </TabsContent>
          </Tabs>
        </TabsContent>
        )}

        {/* ===== 高级选项 ===== */}
        {!embeddedTab && (
        <TabsContent value="advanced" className="space-y-4">
          {/* 高级设置快速定位：解决高级 Tab 长页难找项（中英文均可搜，点击平滑定位并高亮） */}
          <div data-feature-id="adv-settings-search-card" className="rounded-2xl border bg-card/90 p-3.5 shadow-card">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={advQuery}
                onChange={(e) => setAdvQuery(e.target.value)}
                placeholder={t('settings.advSearch.placeholder')}
                aria-label={t('settings.advSearch.placeholder')}
                className="h-9 pl-9 pr-9"
              />
              {advQuery && (
                <button
                  type="button"
                  onClick={() => setAdvQuery('')}
                  title={t('common.clear')}
                  aria-label={t('common.clear')}
                  className="absolute right-2 top-1/2 flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            {advQuery.trim() ? (
              <div className="mt-2.5 space-y-1">
                {searchAdvSections(advQuery, t).length === 0 ? (
                  <p className="px-1 py-1.5 text-xs text-muted-foreground">{t('settings.advSearch.empty')}</p>
                ) : (
                  searchAdvSections(advQuery, t).map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => jumpToAdvSection(item.id)}
                      className="flex w-full items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left text-xs transition-colors hover:bg-primary/[0.08]"
                    >
                      <span className="min-w-0">
                        <span className="font-medium text-foreground">{t(item.titleKey)}</span>
                        {item.matchedTerm && (
                          <span className="ml-2 truncate text-muted-foreground">— {item.matchedTerm}</span>
                        )}
                      </span>
                      <span className="flex shrink-0 items-center gap-0.5 text-2xs text-primary-ink">
                        {t('settings.advSearch.locate')}
                        <ChevronRight className="h-3 w-3" />
                      </span>
                    </button>
                  ))
                )}
              </div>
            ) : (
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {ADV_SEARCH_SECTIONS.map((sec) => (
                  <button
                    key={sec.id}
                    type="button"
                    onClick={() => jumpToAdvSection(sec.id)}
                    className="rounded-full border border-border/80 bg-muted/50 px-2.5 py-1 text-2xs font-medium text-muted-foreground transition-colors hover:border-primary/40 hover:bg-primary/[0.08] hover:text-primary-ink"
                  >
                    {t(sec.titleKey)}
                  </button>
                ))}
              </div>
            )}
          </div>
          {/*
                  目标域名 / 拦截路径只在「透传模式」下生效，反向代理模式（默认）走的是
            另一条路：apply_reverse_routing 按入站端口匹配到客户端，再用该客户端自己的
            paths 白名单判断是否脱敏（transparent.py 反代分支根本不读 TARGET_DOMAINS）。
              反代模式下把它们摆在设置里会造成「配了不生效」的假开关——用户在客户端配一遍、
            这里再配一遍，还互相矛盾。所以按模式条件显示，而不是删（透传模式仍需要）。
          */}
          {(cfg?.capture_mode ?? 'reverse') === 'reverse' ? (
            <Card className="border bg-card shadow-card">
              <CardHeader>
                {/* 解释不再整段铺在卡里：它是一段「为什么这里没有全局配置」的原理说明，
                    每次进设置页都要读一遍才会被忽略，占位成本却是永久的。
                    收进标题旁的 ?：需要时 hover 看，不需要时只剩一行标题。 */}
                <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                  {t('settings.advanced.trafficScope')}
                  <Hint text={`${t('settings.advanced.currentModeIs')}${t('dash.captureMode.reverse')}${t('settings.advanced.reverseScopeHint')}`} />
                </CardTitle>
              </CardHeader>
              <CardContent>
                <Button size="sm" variant="outline" className="" onClick={() => navigate('/clients')}>
                  {t('settings.advanced.goClients')}
                </Button>
              </CardContent>
            </Card>
          ) : (
          <>
          {/* 目标域名（仅透传模式生效） */}
          <Card className="border bg-card shadow-card">
            <CardHeader className="flex-row items-center justify-between space-y-0">
              <div>
                <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                  {t('settings.advanced.targetDomains')}
                  <Hint text={t('settings.advanced.targetDomainsHint')} />
                </CardTitle>
              </div>
              <div className="flex items-end gap-2">
                <Input
                  className="h-8 w-56 text-xs"
                  placeholder={t('settings.advanced.domainPh')}
                  value={newDomain}
                  onChange={(e) => setNewDomain(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && newDomain.trim()) {
                      const domains = (cfg?.target_domains as string[] | undefined) ?? []
                      if (!domains.includes(newDomain.trim())) save(() => patchConfig({ key: 'target_domains', op: 'list_add', value: [newDomain.trim()] }), t('settings.toast.domainAdded'))
                      setNewDomain('')
                    }
                  }}
                />
                <Button size="sm" variant="ghost" className="text-2xs" onClick={() => {
                  if (newDomain.trim()) {
                    const domains = (cfg?.target_domains as string[] | undefined) ?? []
                    if (!domains.includes(newDomain.trim())) save(() => patchConfig({ key: 'target_domains', op: 'list_add', value: [newDomain.trim()] }), t('settings.toast.domainAdded'))
                    setNewDomain('')
                  }
                }}>{t('settings.advanced.domainAdd')}</Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                {((cfg?.target_domains as string[] | undefined) ?? []).map((d) => (
                  <span key={d} className="group flex items-center gap-1 rounded-full border bg-muted/30 px-2.5 py-0.5 font-mono text-xs">
                    {d}
                    <button type="button" className="text-muted-foreground opacity-60 hover:text-destructive group-hover:opacity-100" onClick={() => {
                      save(() => patchConfig({ key: 'target_domains', op: 'list_remove', value: [d] }), tf('settings.toast.deleted', { name: d }))
                    }} title={t('settings.words.delTitle')} aria-label={t('settings.words.delTitle')}><X className="h-3 w-3" /></button>
                  </span>
                ))}
                {((cfg?.target_domains as string[] | undefined) ?? []).length === 0 && (
                  <span className="text-xs text-muted-foreground">{t('settings.advanced.noDomains')}</span>
                )}
              </div>
            </CardContent>
          </Card>

          {/* 拦截路径 */}
          <Card className="border bg-card shadow-card">
            <CardHeader className="flex-row items-center justify-between space-y-0">
              <div>
                <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                  {t('settings.advanced.interceptPaths')}
                  <Hint text={t('settings.advanced.interceptPathsHint')} />
                </CardTitle>
              </div>
              <div className="flex items-end gap-2">
                <Input
                  className="h-8 w-56 text-xs"
                  placeholder={t('settings.advanced.pathPh')}
                  value={newPath}
                  onChange={(e) => setNewPath(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && newPath.trim()) {
                      const paths = (cfg?.api_paths as string[] | undefined) ?? []
                      if (!paths.includes(newPath.trim())) save(() => patchConfig({ key: 'api_paths', op: 'list_add', value: [newPath.trim()] }), t('settings.toast.pathAdded'))
                      setNewPath('')
                    }
                  }}
                />
                <Button size="sm" variant="ghost" className="text-2xs" onClick={() => {
                  if (newPath.trim()) {
                    const paths = (cfg?.api_paths as string[] | undefined) ?? []
                    if (!paths.includes(newPath.trim())) save(() => patchConfig({ key: 'api_paths', op: 'list_add', value: [newPath.trim()] }), t('settings.toast.pathAdded'))
                    setNewPath('')
                  }
                }}>{t('settings.advanced.pathAdd')}</Button>
              </div>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap gap-2">
                {((cfg?.api_paths as string[] | undefined) ?? []).map((p) => (
                  <span key={p} className="group flex items-center gap-1 rounded-full border bg-muted/30 px-2.5 py-0.5 font-mono text-xs">
                    {p}
                    <button type="button" className="text-muted-foreground opacity-60 hover:text-destructive group-hover:opacity-100" onClick={() => {
                      save(() => patchConfig({ key: 'api_paths', op: 'list_remove', value: [p] }), tf('settings.toast.deleted', { name: p }))
                    }} title={t('settings.words.delTitle')} aria-label={t('settings.words.delTitle')}><X className="h-3 w-3" /></button>
                  </span>
                ))}
              </div>
            </CardContent>
          </Card>
          </>
          )}

          <Card id="adv-engine-behavior" className="scroll-mt-20 border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.advanced.engineBehavior')}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-2">
              <div>
                <Label className="text-xs">{t('settings.advanced.captureMode')}</Label>
                {/* reverse 模式是核心场景（客户端 base_url 指向本机端口），
                    锁定 reverse 隐藏选择器，避免误切到 explicit/local（需证书+管理员）
                    若未来启用这些模式，再恢复选择器 */}
                <div className="mt-1 flex h-8 items-center rounded-md border bg-muted/30 px-3 text-xs text-muted-foreground">
                  {t('settings.advanced.captureModeHint')}
                </div>
              </div>
              <div>
                <Label className="text-xs">{t('settings.advanced.stopMode')}</Label>
                <Select value={cfg?.stop_mode ?? 'error'} onValueChange={(v) => save({ stop_mode: v as ShieldConfig['stop_mode'] }, t('settings.toast.stopModeUpdated'))}>
                  <SelectTrigger className="mt-1 h-8 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="error">{t('settings.advanced.stopMode.error')}</SelectItem>
                    <SelectItem value="passthrough">{t('settings.advanced.stopMode.passthrough')}</SelectItem>
                    <SelectItem value="block">{t('settings.advanced.stopMode.block')}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardContent>
          </Card>

          {/* 局域网访问。绑定地址在 app.run 时确定，改开关必须重启引擎才生效，
              所以这里只保存配置 + 提示，不在前端假装“已生效”。 */}
          <Card id="adv-lan-access" className="scroll-mt-20 border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                {t('settings.advanced.lanAccess')}
                <Hint text={t('settings.advanced.lanAccessHint')} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              <SettingToggle
                label={t('settings.advanced.lanAccessToggle')}
                desc={t('settings.advanced.lanAccessToggleDesc')}
                checked={!!cfg?.lan_access}
                onChange={(v) => {
                  if (riskConfirmDescKey('lan_access', v)) {
                    setPendingRisk({
                      key: 'lan_access',
                      label: t('settings.advanced.lanAccessToggle'),
                      value: v,
                      onConfirm: () => {
                        void save({ lan_access: v }, t('settings.toast.lanAccessSaved'))
                      },
                    })
                  } else {
                    void save({ lan_access: v }, t('settings.toast.lanAccessSaved'))
                  }
                }}
              />
              {!!cfg?.lan_access && (
                <>
                  <p className="text-2xs leading-snug text-warning-ink">
                    {t('settings.advanced.lanAccessSecurity')}
                  </p>
                  {!!status?.lan_urls?.length && (
                    <div>
                      <div className="text-2xs text-muted-foreground">{t('settings.advanced.lanAccessUrls')}</div>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {status.lan_urls.map((u) => (
                          <code key={u} className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-2xs">{u}</code>
                        ))}
                      </div>
                    </div>
                  )}
                  {/* 配置已开但仍绑在回环：说明本进程启动时开关还是关的 */}
                  {(status?.panel_host ?? '').startsWith('127.') && (
                    <p className="text-2xs text-muted-foreground">{t('settings.advanced.lanAccessRestart')}</p>
                  )}
                  {/* 局域网用户没有本机 token，必须告诉用户令牌存在哪；
                      不给路径的话这个开关等于摆设（其它设备进不去面板）。 */}
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Button size="xs" variant="outline" className="" onClick={doOpenDataDir}>
                      {t('settings.security.openDataDir')}
                    </Button>
                    <span className="text-2xs text-muted-foreground">{t('settings.advanced.lanAccessToken')}</span>
                  </div>
                </>
              )}
            </CardContent>
          </Card>

          {/* 开关按功能分类：代理行为 / 日志与隐私 / 系统 */}
          <div className="grid gap-3 lg:grid-cols-3">
            {/* 代理行为 */}
            <Card id="adv-proxy-behavior" className="scroll-mt-20 p-4">
              <div className="mb-2 text-sm font-semibold text-foreground">{t('settings.advanced.proxyBehavior')}</div>
              <div>
                {([
                  ['filter_enabled', t('settings.sw.filterEnabled'), t('settings.sw.filterEnabledDesc')],
                  ['fail_closed', t('settings.sw.failClosed'), t('settings.sw.failClosedDesc')],
                  ['response_scan', t('settings.sw.responseScan'), t('settings.sw.responseScanDesc')],
                  ['auto_start_proxy', t('settings.sw.autoStart'), t('settings.sw.autoStartDesc')],
                ] as [string, string, string][]).map(([k, label, desc]) => (
                  <SettingToggle key={k} label={label} desc={desc} checked={!!(cfg as Record<string, unknown> | undefined)?.[k]} onChange={(v) => toggle(k, v)} />
                ))}
                {/* 语义识别（NER）已独立成页：后端切换、模型下载、预算与诊断都在那里，
                    设置页只保留入口，避免同一组控件两处维护。 */}
                <Link
                  to="/ner"
                  className="flex items-center justify-between gap-2 rounded-md border-b border-border px-1.5 py-2.5 text-[13px] transition-colors last:border-0 hover:bg-muted/60"
                >
                  <span>{t('settings.sw.nerAi')}</span>
                  <span className="flex items-center gap-1 text-2xs text-muted-foreground">
                    {t('settings.sw.nerGoToPage')}
                    <ChevronRight className="h-3.5 w-3.5" />
                  </span>
                </Link>
              </div>
            </Card>
            {/* 日志与隐私 */}
            <Card id="adv-log-privacy" className="scroll-mt-20 p-4">
              <div className="mb-2 text-sm font-semibold text-foreground">{t('settings.advanced.logPrivacy')}</div>
              <div>
                {([
                  ['record_plaintext_words', t('settings.sw.recordPlaintext'), t('settings.sw.recordPlaintextDesc')],
                  // ext_record_events 放这一组而不是扩展卡片：落库发生在**引擎侧**，
                  // 开关放引擎一处生效、用户不必重装扩展；它和 record_plaintext_words
                  // 同属「落库/隐私」语义，放一起才不会出现「一个开关出现在两处」。
                  ['ext_record_events', t('settings.sw.extRecordEvents'), t('settings.sw.extRecordEventsDesc')],
                  ['debug', t('settings.sw.debug'), t('settings.sw.debugDesc')],
                  ['start_minimized', t('settings.sw.startMinimized'), t('settings.sw.startMinimizedDesc')],
                ] as [string, string, string][]).map(([k, label, desc]) => (
                  <SettingToggle key={k} label={label} desc={desc} checked={!!(cfg as Record<string, unknown> | undefined)?.[k]} onChange={(v) => toggle(k, v)} />
                ))}
              </div>
            </Card>
            {/* 系统 */}
            <Card id="adv-system" className="scroll-mt-20 p-4">
              <div className="mb-2 text-sm font-semibold text-foreground">{t('settings.advanced.system')}</div>
              <div>
                {/* 界面语言切换（i18n） */}
                <div className="flex items-center justify-between gap-2 border-b border-border px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
                  <span className="text-[13px]">{t('settings.language')}</span>
                  <Select value={lang} onValueChange={(v) => setLang(v as 'zh' | 'en')}>
                    <SelectTrigger className="h-7 w-28 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="zh">{t('settings.language.zh')}</SelectItem>
                      <SelectItem value="en">{t('settings.language.en')}</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <SettingToggle label={t('settings.advanced.autostart')} desc={t('settings.advanced.autostartDesc')} checked={!!cfg?.autostart} onChange={async (v) => {
                  if (isTauri()) {
                    try {
                      await setAutostartTauri(v)
                      toast(v ? t('settings.toast.autostartOn') : t('settings.toast.autostartOff'))
                      queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
                    } catch (e) {
                      toast(tf('settings.toast.autostartFail', { e: String(e) }), 'error')
                    }
                  } else {
                    toggle('autostart', v)
                  }
                }} />
                {/* 内存与闲置释放：不影响后台网关，重新唤起时自动恢复 */}
                <div className="mt-2 border-t border-border pt-2">
                  <div className="px-1.5 pt-1 text-xs font-medium text-muted-foreground">
                    {t('settings.advanced.idleMemoryTitle')}
                  </div>
                  {isTauri() && (
                    <>
                      <SettingToggle
                        label={t('settings.advanced.uiIdleRelease')}
                        desc={t('settings.advanced.uiIdleReleaseDesc')}
                        checked={cfg?.ui_idle_release !== false}
                        onChange={(v) => toggle('ui_idle_release', v)}
                      />
                      {cfg?.ui_idle_release !== false && (
                        <div className="flex items-center justify-between gap-2 border-b border-border px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
                          <span className="text-[13px]">{t('settings.advanced.uiIdleMinutes')}</span>
                          <Select
                            value={String(cfg?.ui_idle_release_minutes ?? 10)}
                            onValueChange={(v) => save({ ui_idle_release_minutes: Number(v) })}
                          >
                            <SelectTrigger className="h-7 w-28 text-xs"><SelectValue /></SelectTrigger>
                            <SelectContent>
                              {[5, 10, 15, 30, 60].map((m) => (
                                <SelectItem key={m} value={String(m)}>
                                  {tf('settings.advanced.idleMinutesUnit', { n: String(m) })}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        </div>
                      )}
                    </>
                  )}
                  <div className="flex items-center justify-between gap-2 px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
                    <div className="min-w-0 pr-2">
                      <div className="text-[13px]">{t('settings.advanced.ocrIdleRelease')}</div>
                      <div className="mt-0.5 text-2xs leading-snug text-muted-foreground">
                        {t('settings.advanced.ocrIdleReleaseDesc')}
                      </div>
                    </div>
                    <Select
                      value={String(cfg?.ocr_idle_release_s ?? 600)}
                      onValueChange={(v) => save({ ocr_idle_release_s: Number(v) })}
                    >
                      <SelectTrigger className="h-7 w-28 shrink-0 text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="300">{tf('settings.advanced.idleMinutesUnit', { n: '5' })}</SelectItem>
                        <SelectItem value="600">{tf('settings.advanced.idleMinutesUnit', { n: '10' })}</SelectItem>
                        <SelectItem value="1800">{tf('settings.advanced.idleMinutesUnit', { n: '30' })}</SelectItem>
                        <SelectItem value="0">{t('settings.advanced.idleNever')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex items-center justify-between gap-2 px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
                    <div className="min-w-0 pr-2">
                      <div className="text-[13px]">{t('settings.advanced.nerIdleRelease')}</div>
                      <div className="mt-0.5 text-2xs leading-snug text-muted-foreground">
                        {t('settings.advanced.nerIdleReleaseDesc')}
                      </div>
                    </div>
                    <Select
                      value={String(cfg?.ner_idle_release_s ?? 300)}
                      onValueChange={(v) => save({ ner_idle_release_s: Number(v) })}
                    >
                      <SelectTrigger className="h-7 w-28 shrink-0 text-xs"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        <SelectItem value="180">{tf('settings.advanced.idleMinutesUnit', { n: '3' })}</SelectItem>
                        <SelectItem value="300">{tf('settings.advanced.idleMinutesUnit', { n: '5' })}</SelectItem>
                        <SelectItem value="600">{tf('settings.advanced.idleMinutesUnit', { n: '10' })}</SelectItem>
                        <SelectItem value="1800">{tf('settings.advanced.idleMinutesUnit', { n: '30' })}</SelectItem>
                        <SelectItem value="0">{t('settings.advanced.idleNever')}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>
                <p className="text-2xs text-muted-foreground">
                  {t('settings.advanced.moreSwitchesHint')}
                </p>
              </div>
            </Card>
          </div>

          {/* 图片/文档/PDF 脱敏与 OCR 组件管理：引擎级全局能力，放主设置页
              （此前误放在「浏览器扩展」卡里，不用扩展的用户找不到，2026-11-01） */}
          <div id="adv-visual" className="scroll-mt-20">
            <VisualMaskingCard cfg={cfg} toggle={toggle} onPatch={save} saving={saving} />
          </div>

          <Card id="adv-stream-exclude" className="scroll-mt-20 border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.advanced.streamExclude')}</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="flex flex-wrap items-center gap-2">
                {streamExclude.map((h) => (
                  <Badge key={h} variant="outline" className="font-mono">{h}</Badge>
                ))}
                <div className="flex items-center gap-1.5">
                  <Input
                    className="h-7 w-40 text-xs"
                    placeholder={t('settings.advanced.domainPh')}
                    value={newExcludeHost}
                    onChange={(e) => setNewExcludeHost(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && newExcludeHost.trim() && !streamExclude.includes(newExcludeHost.trim())) {
                        save(() => patchConfig({ key: 'stream_exclude_hosts', op: 'list_add', value: [newExcludeHost.trim()] }), t('settings.toast.added'))
                        setNewExcludeHost('')
                      }
                    }}
                  />
                  <Button size="2xs" variant="ghost" className="" onClick={() => {
                    if (newExcludeHost.trim() && !streamExclude.includes(newExcludeHost.trim())) {
                      save(() => patchConfig({ key: 'stream_exclude_hosts', op: 'list_add', value: [newExcludeHost.trim()] }), t('settings.toast.added'))
                      setNewExcludeHost('')
                    }
                  }}>{t('settings.advanced.hostAdd')}</Button>
                </div>
              </div>
              <p className="mt-2 text-2xs text-muted-foreground">{t('settings.advanced.streamExcludeHint')}</p>
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardContent className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div className="flex min-w-0 items-center gap-2.5">
                <Radar className="h-4 w-4 shrink-0 text-primary-ink" />
                <div className="min-w-0">
                  <div className="text-sm font-semibold">{t('settings.advanced.auditProbe')}</div>
                  <div className="truncate text-xs text-muted-foreground">{t('settings.advanced.auditMovedHint')}</div>
                </div>
              </div>
              <Button asChild size="sm" variant="outline" className="gap-1.5">
                <Link to="/audit">
                  <span>{t('nav.audit')}</span>
                  <ChevronRight className="h-3.5 w-3.5" />
                </Link>
              </Button>
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardHeader className="flex-row items-center gap-2 space-y-0">
              <Coins className="h-4 w-4 text-primary-ink" />
              <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                {t('settings.advanced.priceSync')}
                <Hint text={t('settings.advanced.priceSyncHint')} />
              </CardTitle>
              <Badge variant="outline" className="ml-auto text-2xs">{t('settings.advanced.priceSyncAuto')}</Badge>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <label className="flex cursor-pointer select-none items-center gap-2 text-xs text-muted-foreground transition-colors hover:text-foreground">
                  <Switch
                    checked={!!cfg?.price_sync_enabled}
                    onCheckedChange={(v) => save({ price_sync_enabled: v }, v ? t('settings.toast.priceSyncOn') : t('settings.toast.priceSyncOff'))}
                  />
                  {t('settings.advanced.enableSync')}
                </label>
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  {t('settings.advanced.syncInterval')}
                  <Select value={String(cfg?.price_sync_interval_days ?? 7)} onValueChange={(v) => save({ price_sync_interval_days: Number(v) }, t('settings.toast.priceIntervalUpdated'))}>
                    <SelectTrigger className="h-7 w-28 text-xs"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1">{t('settings.advanced.syncInterval.1')}</SelectItem>
                      <SelectItem value="3">{t('settings.advanced.syncInterval.3')}</SelectItem>
                      <SelectItem value="7">{t('settings.advanced.syncInterval.7')}</SelectItem>
                      <SelectItem value="30">{t('settings.advanced.syncInterval.30')}</SelectItem>
                    </SelectContent>
                  </Select>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" onClick={() => syncPricesMutation.mutate()} disabled={syncPricesMutation.isPending || priceSyncing} className="gap-1.5">
                  <RefreshCw className={cn('h-3.5 w-3.5', (syncPricesMutation.isPending || priceSyncing) && 'animate-spin')} />
                  {t('settings.advanced.syncNow')}
                </Button>
                <Button size="sm" variant="outline" className="gap-1.5" onClick={openPriceList}>
                  <List className="h-3.5 w-3.5" />{t('settings.advanced.viewPrices')}
                </Button>
                {priceSyncState && (
                  <span className="text-2xs text-muted-foreground">
                    {priceSyncState.syncing
                      ? t('settings.advanced.syncing')
                      : priceSyncState.synced_at > 0
                        ? tf('settings.advanced.syncedAt', { time: dayjs(priceSyncState.synced_at * 1000).format('MM-DD HH:mm') })
                        : t('settings.advanced.notSynced')}
                    {priceSyncState.last_error && (
                      <span className="ml-1 text-destructive">{tf('settings.advanced.syncFailed', { e: priceSyncState.last_error.slice(0, 60) })}</span>
                    )}
                  </span>
                )}
              </div>
            </CardContent>
          </Card>

      {/* 模型价格明细弹窗：搜索 + 厂商快速筛选 + 输入/输出/缓存输入/缓存写入价 */}
      <Dialog open={priceListOpen} onOpenChange={setPriceListOpen}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              {t('settings.priceList.title')}
              <span className="rounded bg-muted px-1.5 py-0.5 text-2xs font-normal text-muted-foreground">{tf('settings.priceList.countUnit', { n: priceList?.count ?? 0 })}</span>
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-2">
            <Input
              className="h-8 text-xs"
              placeholder={t('settings.priceList.searchPh')}
              value={priceSearch}
              onChange={(e) => setPriceSearch(e.target.value)}
            />
            {/* 常用厂商快速过滤标签 */}
            <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
              {[
                { label: t('common.all'), value: '' },
                { label: 'OpenAI', value: 'openai/' },
                { label: 'Anthropic', value: 'anthropic/' },
                { label: 'Qwen', value: 'qwen/' },
                { label: 'DeepSeek', value: 'deepseek/' },
                { label: 'Google', value: 'google/' },
                { label: 'Meta', value: 'meta-llama/' },
                { label: 'Mistral', value: 'mistralai/' },
              ].map((v) => {
                const active = v.value === '' ? priceSearch === '' : priceSearch.toLowerCase() === v.value.toLowerCase()
                return (
                  <button
                    key={v.label}
                    type="button"
                    onClick={() => setPriceSearch(v.value)}
                    className={cn(
                      'rounded-full px-2.5 py-0.5 text-2xs font-medium transition-colors',
                      active
                        ? 'bg-primary text-primary-foreground'
                        : 'bg-muted/70 text-muted-foreground hover:bg-muted hover:text-foreground',
                    )}
                  >
                    {v.label}
                  </button>
                )
              })}
            </div>
          </div>
          <div className="max-h-[380px] overflow-auto rounded-lg border">
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-muted">
                <tr className="text-muted-foreground">
                  <th className="px-3 py-2 font-medium">{t('logs.colModel')}</th>
                  <th className="px-3 py-2 text-right font-medium">{t('settings.priceList.input')}</th>
                  <th className="px-3 py-2 text-right font-medium">{t('settings.priceList.output')}</th>
                  <th className="px-3 py-2 text-right font-medium">{t('settings.priceList.cacheInput')}</th>
                  <th className="px-3 py-2 text-right font-medium">{t('settings.priceList.cacheWrite')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {(priceList?.models ?? [])
                  .filter((m) => !priceSearch || m.model.toLowerCase().includes(priceSearch.toLowerCase()))
                  .slice(0, 300)
                  .map((m) => (
                    <tr key={m.model} className="hover:bg-muted/30">
                      <td className="px-3 py-1.5 font-mono">{m.model}</td>
                      <td className="px-3 py-1.5 text-right tabular-nums">${Number(m.input ?? 0).toFixed(2)}</td>
                      <td className="px-3 py-1.5 text-right tabular-nums">${Number(m.output ?? 0).toFixed(2)}</td>
                      <td className="px-3 py-1.5 text-right tabular-nums text-muted-foreground">
                        {m.cache_read != null ? `$${Number(m.cache_read).toFixed(2)}` : '—'}
                      </td>
                      <td className="px-3 py-1.5 text-right tabular-nums text-muted-foreground">
                        {m.cache_write != null ? `$${Number(m.cache_write).toFixed(2)}` : '—'}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
            {(priceList?.models ?? []).length === 0 && (
              <div className="py-8 text-center text-sm text-muted-foreground">{t('settings.priceList.empty')}</div>
            )}
          </div>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={() => setPriceListOpen(false)}>{t('common.close')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

          <Card id="egress-proxy" className="border bg-card shadow-card scroll-mt-6">
            <CardHeader>
              <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                {t('settings.advanced.egress')}
                <Hint text={t('settings.advanced.egressTip')} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <label className="flex cursor-pointer select-none items-center gap-2 text-xs text-muted-foreground transition-colors hover:text-foreground">
                <Switch checked={!!cfg?.egress_proxy?.enabled} onCheckedChange={(v) => save(() => patchConfig({ key: 'egress_proxy', op: 'set', path: ['enabled'], value: v }))} />
                {t('settings.advanced.egressHint')}
              </label>
              {/* 非受控 + key：避免每次击键触发保存，且在外部配置刷新后同步初值。
                  key 绑定已保存值 → 保存成功/外部刷新后重新挂载同步，中途击键不打断输入也不触发存盘。 */}
              <Input
                key={cfg?.egress_proxy?.url ?? ''}
                className="h-8 max-w-md font-mono text-xs"
                defaultValue={cfg?.egress_proxy?.url ?? ''}
                placeholder={t('settings.advanced.egressPh')}
                onBlur={(e) => {
                  const v = e.target.value
                  const cur = cfg?.egress_proxy ?? { enabled: false, url: '' }
                  if (v !== cur.url) save(() => patchConfig({ key: 'egress_proxy', op: 'set', path: ['url'], value: v }), t('settings.toast.egressUpdated'))
                }}
              />
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.advanced.sessionDiag')}</CardTitle>
            </CardHeader>
            <CardContent className="grid gap-3 md:grid-cols-3">
              <div>
                <Label className="flex items-center gap-1 text-xs">{t('settings.advanced.sessionTtl')}
                  <Hint text={t('settings.advanced.sessionTtlTooltip')} />
                </Label>
                {/* onBlur 存盘：避免把输入过程中的中间值写进配置。 */}
                <Input type="number" className="mt-1 h-8 text-xs"
                  key={cfg?.session_ttl ?? 600}
                  defaultValue={cfg?.session_ttl ?? 600}
                  onBlur={(e) => {
                    const v = Number(e.target.value) || 600
                    if (v !== (cfg?.session_ttl ?? 600)) save({ session_ttl: v }, t('settings.toast.ttlUpdated'))
                  }} />
              </div>
              <div className="[&>label]:min-h-[52px]">
                <SettingToggle label={t('settings.advanced.unmatched')} desc={t('settings.advanced.unmatchedDesc')} checked={!!cfg?.diagnostic_unmatched} onChange={(v) => save({ diagnostic_unmatched: v })} />
              </div>
              <div className="[&>label]:min-h-[52px]">
                <SettingToggle label="HTTP/2" desc={t('settings.advanced.http2Desc')} checked={cfg?.http2 === true} onChange={(v) => save({ http2: v }, t('settings.toast.http2Saved'))} />
              </div>
            </CardContent>
          </Card>

          <Section
            title={t('settings.advanced.dataRetention')}
            contentClassName="flex flex-wrap items-center gap-3"
          >
              <Label className="flex items-center gap-1 text-xs">{t('settings.advanced.retentionDays')}
                <Hint text={t('settings.advanced.retentionTooltip')} />
              </Label>
              <Input
                type="number"
                min={0}
                step={1}
                className="h-8 w-24 text-xs"
                // key 让输入框在 cfg 到达 / 被回滚后**重新挂载**：defaultValue 只在挂载
                // 时生效，而首帧 cfg 还是 undefined（useQuery 异步），没有 key 时输入框
                // 会一直显示兜底的 7；用户随手聚焦再失焦，就把 7 写回去、把真实设置
                // （比如 30）静默改掉。带 key 后显示值与配置始终一致。
                key={`retention-${cfg?.log_retention_days ?? 7}`}
                defaultValue={cfg?.log_retention_days ?? 7}
                onBlur={(e) => {
                  const raw = e.target.value.trim()
                  const parsed = Number(raw)
                  const current = cfg?.log_retention_days ?? 7
                  // 空/非法：回落默认 7（与后端 _normalize_retention 的取舍一致）
                  if (raw === '' || !Number.isFinite(parsed)) {
                    e.target.value = String(current)
                    toast(t('settings.toast.retentionInvalid'), 'error')
                    return
                  }
                  // 负数直接拒绝并还原：以前 Math.max(0, …) 会把它折成 0，
                  // 而 0 是「永久保留」—— 正好是用户输入负数时想要的反面。
                  if (parsed < 0) {
                    e.target.value = String(current)
                    toast(t('settings.toast.retentionInvalid'), 'error')
                    return
                  }
                  const v = Math.floor(parsed)
                  e.target.value = String(v)
                  if (v !== current) save({ log_retention_days: v }, t('settings.toast.retentionUpdated'))
                }}
              />
              <span className="text-2xs text-muted-foreground">{t('settings.advanced.retentionHint')}</span>
              {/* @guard G633 占用与「留几天」是同一件事的两面：放一起，用户调天数时
                  立刻看到代价。数值只能来自 /api/status 的 db_size_mib（引擎侧已
                  round 到一位小数），前端不估算、不写死。 */}
              <span className="text-2xs text-muted-foreground">
                {tf('settings.advanced.storageUsed', {
                  mb: status?.db_size_mib == null ? '—' : Number(status.db_size_mib).toFixed(1),
                })}
              </span>
          </Section>

          {/* 内存映射（§D3.3）：清日志/清统计/清映射是三个独立动作，不合并成
              「彻底清除」——那会让只想清对话日志的用户把趋势图一起抹掉。 */}
          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="flex items-center gap-1.5 text-sm font-semibold">
                {t('settings.advanced.mappingTitle')}
                <Hint text={t('settings.advanced.mappingDesc')} />
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <Button size="sm" variant="outline" className=""
                  onClick={() => setConfirmClearMappings(true)}>
                  {t('settings.advanced.mappingClear')}
                </Button>
                <span className="text-2xs text-muted-foreground">
                  {mappingStats
                    ? tf('settings.advanced.mappingStat', {
                        sessions: String((mappingStats.panel?.sessions ?? 0) + (mappingStats.engine?.sessions ?? 0)),
                        entries: String((mappingStats.panel?.recent_entries ?? 0) + (mappingStats.engine?.recent_entries ?? 0)),
                        stale: mappingStats.engine_stale ? t('settings.advanced.mappingStale') : '',
                      })
                    : t('settings.advanced.mappingStatLoading')}
                </span>
              </div>
            </CardContent>
          </Card>
        </TabsContent>
        )}

        {/* ===== 安全设置 ===== */}
        {!embeddedTab && (
        <TabsContent value="security" className="space-y-4">
          {/* 配置备份与回滚 */}
          <ConfigBackupCard />
          {/* 控制面访问安全：Origin 校验开关（反代/CDN 回源 403 逃生舱） */}
          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.security.access')}</CardTitle>
            </CardHeader>
            <CardContent>
              <SettingToggle
                label={t('settings.security.originCheck')}
                desc={t('settings.security.originCheckDesc')}
                checked={cfg?.origin_check ?? true}
                onChange={(v) => save({ origin_check: v }, v ? t('settings.toast.originCheckOn') : t('settings.toast.originCheckOff'))}
              />
            </CardContent>
          </Card>
          {/* 证书安装：reverse 模式不需要证书，隐藏避免误操作。
              explicit/local 模式需要证书，未来如果启用这些模式再恢复此卡片 */}
          {/* 审计信号与开关已集中到「审计中心」页面，此处仅保留跳转入口避免重复卡片 */}
          <Card className="border bg-card shadow-card">
            <CardContent className="flex flex-wrap items-center justify-between gap-3 p-4">
              <div className="flex min-w-0 items-center gap-2.5">
                <Radar className="h-4 w-4 shrink-0 text-primary-ink" />
                <div className="min-w-0">
                  <div className="text-sm font-semibold">{t('settings.security.auditProbe')}</div>
                  <div className="truncate text-xs text-muted-foreground">{t('settings.advanced.auditMovedHint')}</div>
                </div>
              </div>
              <Button asChild size="sm" variant="outline" className="gap-1.5">
                <Link to="/audit">
                  <span>{t('nav.audit')}</span>
                  <ChevronRight className="h-3.5 w-3.5" />
                </Link>
              </Button>
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.security.health')}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-3">
              <Button size="sm" variant="outline" className="" onClick={async () => {
                if (healthChecking) return
                setHealthChecking(true)
                try {
                  const h = await getHealth()
                  setHealthInfo(h)
                } catch (e) { toast(tf('settings.toast.healthFail', { e: String(e) }), 'error') } finally { setHealthChecking(false) }
              }} loading={healthChecking}>
                {t('settings.tools.healthCheck')}
              </Button>
              <Button size="sm" variant="outline" className="" onClick={async () => {
                if (netRestoring) return
                setNetRestoring(true)
                try {
                  const r = await restoreNetwork()
                  toast(r.ok ? t('settings.toast.restoreDone') : tf('settings.toast.restoreManual', { d: JSON.stringify(r).slice(0, 120) }), r.ok ? 'success' : 'error')
                } catch (e) { toast(tf('settings.toast.recoverFail', { e: String(e) }), 'error') } finally { setNetRestoring(false) }
              }} loading={netRestoring}>
                {t('settings.tools.recover')}
              </Button>
              {healthInfo && (
                <pre className="w-full overflow-auto rounded-lg border bg-muted/30 p-3 font-mono text-2xs">
                  {JSON.stringify(healthInfo, null, 2).slice(0, 1500)}
                </pre>
              )}
              {/*
                一键自检（§16）：结论 + 证据 + 建议。
                刻意**不自动跑**：它读日志做聚合，属于"用户要看的时候才做"的动作，
                自动跑等于给每次打开设置页都加一次全表聚合。
              */}
              <div className="w-full space-y-2 border-t pt-3">
                <div className="flex flex-wrap items-center gap-3">
                  <Button size="sm" variant="outline" className="" onClick={async () => {
                    if (selfChecking) return
                    setSelfChecking(true)
                    try {
                      const r = await runSelfCheck()
                      if (!r.ok || !r.selfcheck) throw new Error(r.error || 'selfcheck failed')
                      setSelfCheck(r.selfcheck)
                      setSelfCheckStale(Boolean(r.engine_metrics_stale))
                    } catch (e) { toast(tf('settings.selfcheck.fail', { e: String(e) }), 'error') } finally { setSelfChecking(false) }
                  }} loading={selfChecking}>
                    {selfCheck ? t('settings.selfcheck.rerun') : t('settings.selfcheck.run')}
                  </Button>
                  {selfCheck && (
                    <Button size="sm" variant="outline" className="" onClick={async () => {
                      try {
                        await copyText(selfCheck.summary_line + '\n' +
                          selfCheck.findings.map((f) => `[${f.severity}] ${f.title} | ${f.evidence} | ${f.action}`).join('\n'))
                        toast(t('settings.selfcheck.copied'), 'success')
                      } catch (e) { toast(tf('settings.selfcheck.copyFail', { e: String(e) }), 'error') }
                    }}>
                      {t('settings.selfcheck.copy')}
                    </Button>
                  )}
                  <DiagnosticPreviewButton />
                  <span className="text-2xs text-muted-foreground">{t('settings.selfcheck.hint')}</span>
                </div>
                {selfCheck && (
                  <div className="space-y-2">
                    <div className={
                      selfCheck.overall === 'high' ? 'text-xs font-medium text-destructive-ink'
                        : selfCheck.overall === 'medium' ? 'text-xs font-medium text-warning-ink'
                        : 'text-xs font-medium text-success-ink'
                    }>
                      {selfCheck.overall === 'high'
                        ? tf('settings.selfcheck.overallHigh', { n: String(selfCheck.findings.length) })
                        : selfCheck.overall === 'medium'
                          ? tf('settings.selfcheck.overallMedium', { n: String(selfCheck.findings.length) })
                          : t('settings.selfcheck.overallOk')}
                      {selfCheckStale ? ' ' + t('settings.selfcheck.stale') : ''}
                    </div>
                    <ul className="space-y-2">
                      {selfCheck.findings.map((f) => (
                        <li key={f.id} className="rounded-lg border bg-muted/20 p-2">
                          <div className="flex items-start gap-2">
                            <span className={
                              f.severity === 'high' ? 'mt-0.5 shrink-0 rounded bg-destructive/15 px-1.5 py-0.5 text-2xs font-semibold text-destructive-ink'
                                : f.severity === 'medium' ? 'mt-0.5 shrink-0 rounded bg-warning/15 px-1.5 py-0.5 text-2xs font-semibold text-warning-ink'
                                  : 'mt-0.5 shrink-0 rounded bg-muted px-1.5 py-0.5 text-2xs font-semibold text-muted-foreground'
                            }>
                              {f.severity === 'high' ? t('settings.selfcheck.sevHigh')
                                : f.severity === 'medium' ? t('settings.selfcheck.sevMedium')
                                  : t('settings.selfcheck.sevLow')}
                            </span>
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="text-xs font-medium">
                                {f.title}
                                {f.verified === false && (
                                  <span className="ml-1 text-2xs text-muted-foreground">({t('settings.selfcheck.unverified')})</span>
                                )}
                              </div>
                              <div className="font-mono text-2xs text-muted-foreground">{f.evidence}</div>
                              <div className="text-2xs">
                                <span className="text-muted-foreground">{t('settings.selfcheck.action')}：</span>{f.action}
                              </div>
                            </div>
                          </div>
                        </li>
                      ))}
                    </ul>
                    {selfCheck.ok_items && selfCheck.ok_items.length > 0 && (
                      <div className="text-2xs text-muted-foreground">
                        {t('settings.selfcheck.okTitle')}：{selfCheck.ok_items.map((o) => o.note).join(' / ')}
                      </div>
                    )}
                    {selfCheck.input_errors && selfCheck.input_errors.length > 0 && (
                      <div className="text-2xs text-warning-ink">
                        {t('settings.selfcheck.inputErrors')}：{selfCheck.input_errors.map((e) => e.error).join('；').slice(0, 300)}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </CardContent>
          </Card>

          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('about.dataDir')}</CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap items-center gap-3">
              <Button size="sm" variant="outline" className="" onClick={doOpenDataDir}>
                <FolderOpen className="mr-1.5 h-3.5 w-3.5" />{t('settings.security.openDataDir')}
              </Button>
              <code className="text-2xs text-muted-foreground">{cfg?.data_root ?? '%APPDATA%\\Maskit'}</code>
            </CardContent>
          </Card>
        </TabsContent>
        )}

        {/* ===== 工具 ===== */}
        {!embeddedTab && (
        <TabsContent value="tools" className="space-y-4">
          {/* 更新卡只放「关于」页一处：这里原本也渲染了一份，同一张卡出现在两个 tab，
              用户在哪点都行反而不知道该信哪个，版本/更新日志也会各查一次接口。 */}

          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('settings.tools.realTest')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="flex flex-wrap items-end gap-2">
                <div className="min-w-[140px]">
                  <Label className="text-xs">{t('dash.colClient')}</Label>
                  <Select value={demoUpstream} onValueChange={setDemoUpstream}>
                    <SelectTrigger className="mt-1 h-8 text-xs"><SelectValue placeholder={t('settings.tools.chooseClient')} /></SelectTrigger>
                    <SelectContent>
                      {upstreams.map((u) => (
                        <SelectItem key={u.name} value={u.name}>{u.name} :{u.port}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="min-w-[160px] flex-1">
                  <Label className="text-xs">{t('settings.tools.apiKey')}</Label>
                  <Input className="mt-1 h-8 font-mono text-xs" type="password" value={demoApiKey} onChange={(e) => setDemoApiKey(e.target.value)} placeholder={t('settings.tools.apiKeyPh')} />
                </div>
                <div className="min-w-[150px]">
                  <Label className="text-xs">{t('logs.colModel')}</Label>
                  <Input className="mt-1 h-8 font-mono text-xs" value={demoModel} onChange={(e) => setDemoModel(e.target.value)} placeholder={t('settings.tools.modelPh')} />
                </div>
              </div>
              <Textarea
                className="min-h-20 font-mono text-xs"
                placeholder={t('settings.tools.textPh')}
                value={demoText}
                onChange={(e) => setDemoText(e.target.value)}
              />
              <div className="flex gap-2">
                <Button size="sm" className="" disabled={realTesting} onClick={async () => {
                  if (!demoUpstream) { toast(t('settings.toast.chooseClient'), 'error'); return }
                  if (!demoApiKey) { toast(t('settings.toast.needApiKey'), 'error'); return }
                  const u = upstreams.find((x) => x.name === demoUpstream)
                  if (!u) return
                  setRealTesting(true)
                  try {
                    const r = await testUpstream({
                      name: u.name, port: u.port, mode: 'chat',
                      api_key: demoApiKey, model: demoModel || undefined,
                      content: demoText || undefined,
                    })
                    setDemoResult({ ok: r.ok, masked: String(r.raw_preview ?? r.message ?? r.error ?? ''), error: r.error, items: [] })
                    if (!r.ok) toast(r.error || t('settings.toast.testFailed'), 'error')
                  } catch (e) { toast(tf('settings.toast.testFail', { e: String(e) }), 'error') }
                  finally { setRealTesting(false) }
                }}>
                  {realTesting ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
                  {t('settings.tools.sendTest')}
                </Button>
                <Button size="sm" variant="outline" className="" onClick={() => setDemoText(t('settings.tools.sampleText'))}>
                  {t('settings.tools.fillSample')}
                </Button>
              </div>
              <p className="text-2xs text-muted-foreground">
                {t('settings.tools.hint')}
              </p>
              {demoResult && (
                <div className="space-y-2 rounded-lg border bg-muted/30 p-3 text-xs">
                  {demoResult.ok ? (
                    <>
                      <div className="font-mono text-success-ink">
                        <span className="text-muted-foreground">{t('settings.tools.upstreamResp')}</span>{demoResult.masked}
                      </div>
                    </>
                  ) : (
                    <div className="text-destructive-ink">{demoResult.error || demoResult.masked}</div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>
        )}

        {/* ===== 个性化背景 ===== */}
        {!embeddedTab && (
        <TabsContent value="appearance" className="space-y-4">
          <BackgroundCard />
        </TabsContent>
        )}

        {/* ===== 关于 ===== */}
        {!embeddedTab && (
        <TabsContent value="about" className="space-y-4">
          {/* 产品信息 + 在线更新（合并为一个卡片） */}
          <AboutUpdateCard
            version={status?.version}
            dataRoot={cfg?.data_root}
            running={status?.proxy_running}
            autoInstall={autoInstallUpdate}
            updateSource={cfg?.update_check_url}
            includeBeta={!!cfg?.update_include_beta}
            onSaveUpdateSource={(v) => save({ update_check_url: v }, t('settings.toast.updateSourceSaved'))}
            // 返回「是否已落盘」：卡片据此决定是否按新通道重查，失败要回滚开关，
            // 不能让界面停在一个配置里并不存在的通道上。
            onSaveIncludeBeta={async (v) => {
              const r = await saveConfig({ update_include_beta: v })
              if (!r.ok) {
                toast(r.error || t('settings.toast.saveFailed'), 'error')
                return false
              }
              if (r.config) queryClient.setQueryData(['config'], r.config)
              queryClient.invalidateQueries({ queryKey: ['config'] })
              return true
            }}
          />

          {/* 更新日志 */}
          <Card className="border bg-card shadow-card">
            <CardHeader>
              <CardTitle className="text-sm font-semibold">{t('about.changelog')}</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {siteRelease ? (
                <>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge className="bg-primary/15 text-2xs text-primary-ink">{tf('settings.about.latestBadge', { v: siteRelease.version })}</Badge>
                    <span className="text-2xs text-muted-foreground">{tf('settings.about.publishedAt', { d: siteRelease.pub_date && dayjs(siteRelease.pub_date).isValid() ? dayjs(siteRelease.pub_date).format('YYYY-MM-DD') : '—' })}</span>
                    {siteRelease.version === status?.version && (
                      <span className="text-2xs text-success-ink">{t('about.currentLatest')}</span>
                    )}
                  </div>
                  {siteRelease.notes && (
                    <p className="whitespace-pre-wrap rounded-lg bg-muted/40 p-3 text-xs leading-relaxed">{siteRelease.notes}</p>
                  )}
                  <div className="flex items-center gap-3 pt-1">
                    <p className="text-2xs text-muted-foreground">{t('settings.about.changelogLinkHint')}</p>
                    <Button size="xs" variant="outline" className="gap-1" onClick={openSiteChangelog}>
                      <ExternalLink className="h-3 w-3" />{t('settings.about.viewSiteChangelog')}
                    </Button>
                  </div>
                </>
              ) : siteReleaseErr ? (
                /* 不把原始 JS 异常（TypeError: Failed to fetch 之类）甩给用户：
                   那串文字对使用者没有任何信息量，只会显得程序坏了。断网/服务器
                   抽风是常态，说清「不影响使用」即可。 */
                <p className="text-xs text-muted-foreground">
                  {t('settings.about.changelogUnavailable')}
                </p>
              ) : (
                <p className="text-xs text-muted-foreground">{t('common.loading')}</p>
              )}
            </CardContent>
          </Card>
        </TabsContent>
        )}
        </div>
      </Tabs>

      {/* 编辑弹窗 */}
      {/* 主动审计确认弹窗：消耗真实 token，需二次确认 */}
      <Dialog open={confirmClearMappings} onOpenChange={setConfirmClearMappings}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('settings.confirm.mappingTitle')}</DialogTitle>
            <DialogDescription>{t('settings.confirm.mappingDesc')}</DialogDescription>
          </DialogHeader>
          {/* 后果必须写在弹窗里，不能只放在卡片说明里：用户点「确认」时
              看的就是这个弹窗。 */}
          <ul className="list-disc space-y-1 pl-5 text-xs text-muted-foreground">
            <li>{t('settings.confirm.mappingEffect1')}</li>
            <li>{t('settings.confirm.mappingEffect2')}</li>
            <li>{t('settings.confirm.mappingEffect3')}</li>
          </ul>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={() => setConfirmClearMappings(false)}>{t('common.cancel')}</Button>
            <Button size="sm" variant="destructive" onClick={() => {
              setConfirmClearMappings(false)
              clearMappingsMutation.mutate()
            }}>{t('settings.advanced.mappingClear')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 删除客户端确认 */}
      <Dialog open={confirmDelete !== null} onOpenChange={(v) => !v && setConfirmDelete(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>{t('settings.confirm.deleteTitle')}</DialogTitle>
            <DialogDescription>{tf('settings.clients.deleteConfirm', { name: String(confirmDelete ?? '') })}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={() => setConfirmDelete(null)}>{t('common.cancel')}</Button>
            <Button size="sm" variant="destructive" onClick={() => confirmDelete && removeUpstream(confirmDelete)}>{t('settings.confirm.delete')}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {(editing || adding) && (
        <UpstreamForm
          http2={cfg?.http2 === true}
          transportCapabilities={cfg?._meta?.transport_capabilities}
          initial={editing ?? { name: '', port: nextPort, target: '', use_proxy: false, takeover: false, paths: ['/v1'], base_path: '' }}
          usedPorts={new Set(upstreams.filter((u) => u.name !== editing?.name).map((u) => u.port))}
          onSave={onSaveUpstream}
          onClose={() => { setEditing(null); setAdding(false) }}
          captureMode={cfg?.capture_mode ?? 'reverse'}
          egressProxy={cfg?.egress_proxy}
          onGoToEgress={handleGoToEgress}
        />
      )}

      <RiskToggleConfirmDialog pending={pendingRisk} onClose={() => setPendingRisk(null)} busy={saving} />
    </div>
  )
}

/**
 * CLI 代理接入独立工作台（/subscription，内部键名仍为 subscription_proxy）：
 * - 由后端 `DEFAULT_SUBSCRIPTION_PROFILES` + `_SUBSCRIPTION_CLI_SPECS` 驱动多客户端标签页；
 * - 「一键启用 / 一键停用」只配置合并证书与受控局部封装；启用前必须弹窗确认账号风险；
 * - 出口代理、SNI 白名单与作用域环境变量默认收进「高级设置」，保持日常视图轻量直观。
 */
import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
  Trash2,
  X,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Alert, AlertTitle, AlertDescription } from '@/components/ui/alert'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { Hint } from '@/components/common/Hint'
import { PageHeader } from '@/components/patterns/PageHeader'
import { Section } from '@/components/patterns/Section'
import { Toolbar } from '@/components/patterns/Toolbar'
import {
  downloadSubscriptionCa,
  getConfig,
  getSubscriptionStatus,
  patchConfig,
  prepareSubscriptionChannel,
  toggleSubscriptionProfile,
} from '@/api/settings'
import { getStatus } from '@/api/proxy'
import { useI18n } from '@/lib/i18n'
import { ShieldApiError } from '@/lib/shield-fetch'
import { toast } from '@/lib/toast'
import { useVisibility } from '@/lib/useVisibility'
import { cn, copyText } from '@/lib/utils'
import type {
  SubscriptionProfileDescriptor,
  SubscriptionProxyConfig,
} from '@/types/api'

type EnvFormat = 'orca' | 'powershell' | 'cmd' | 'bash'

type ConflictModalState = {
  profile: SubscriptionProfileDescriptor
  files: string[]
  riskAckVersion: number
} | null

type RiskModalState = {
  profile: SubscriptionProfileDescriptor
} | null

type ProfileFallbackMeta = {
  name: string
  vendor: string
  protocol: string
  cli: string
  command_hint: string
  summary_zh: string
  summary_en: string
  mitm_hosts: string[]
  verify_args: string[]
  inject_all_proxy: boolean
}

const DEFAULT_SUB_HOSTS = ['daily-cloudcode-pa.googleapis.com']

const PROFILE_FALLBACKS: Record<string, ProfileFallbackMeta> = {
  antigravity: {
    name: 'Google Antigravity (agy)',
    vendor: 'Google',
    protocol: 'ccpa_gemini',
    cli: 'agy',
    command_hint: 'agy',
    summary_zh: 'Google Antigravity 官方 CLI（OAuth 登录 + CCPA 推理协议）',
    summary_en: 'Google Antigravity official CLI (OAuth + CCPA inference protocol)',
    mitm_hosts: DEFAULT_SUB_HOSTS,
    verify_args: ['-p', '{prompt}'],
    inject_all_proxy: true,
  },
  claude: {
    name: 'Claude Code (claude)',
    vendor: 'Anthropic',
    protocol: 'anthropic_messages',
    cli: 'claude',
    command_hint: 'claude',
    summary_zh: 'Anthropic Claude Code CLI（Messages API，支持本地代理脱敏与流式还原）',
    summary_en: 'Anthropic Claude Code CLI (Messages API with local proxy masking and streaming restore)',
    mitm_hosts: ['api.anthropic.com'],
    verify_args: ['-p', '{prompt}'],
    inject_all_proxy: false,
  },
  codex: {
    name: 'OpenAI Codex CLI (codex)',
    vendor: 'OpenAI',
    protocol: 'openai_responses',
    cli: 'codex',
    command_hint: 'codex',
    summary_zh: 'OpenAI Codex CLI（Responses API + WebSocket，需走本地代理脱敏还原）',
    summary_en: 'OpenAI Codex CLI (Responses API + WebSocket via local proxy masking/restoring)',
    mitm_hosts: ['chatgpt.com'],
    verify_args: ['exec', '{prompt}'],
    inject_all_proxy: false,
  },
}

const DEFAULT_SUB_CFG: SubscriptionProxyConfig = {
  enabled: false,
  port: 5803,
  egress_mode: 'auto',
  egress_url: '',
  profiles: {
    antigravity: { enabled: false, mitm_hosts: DEFAULT_SUB_HOSTS },
    claude: { enabled: false, mitm_hosts: ['api.anthropic.com'] },
    codex: { enabled: false, mitm_hosts: ['chatgpt.com'] },
  },
  risk_acks: {},
}

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/

function buildFallbackProfiles(subCfg: SubscriptionProxyConfig): SubscriptionProfileDescriptor[] {
  const entries = Object.entries(subCfg.profiles ?? {})
  const ids = entries.length > 0 ? entries.map(([id]) => id) : Object.keys(PROFILE_FALLBACKS)
  return ids.map((id) => {
    const prof = subCfg.profiles?.[id]
    const meta = PROFILE_FALLBACKS[id]
    const enabled = prof?.enabled === true
    return {
      id,
      name: meta?.name ?? id,
      vendor: meta?.vendor ?? '',
      protocol: meta?.protocol ?? '',
      cli: meta?.cli ?? '',
      command_hint: meta?.command_hint ?? id,
      summary_zh: meta?.summary_zh ?? '',
      summary_en: meta?.summary_en ?? '',
      enabled,
      active: Boolean(subCfg.enabled && enabled),
      mitm_hosts: Array.isArray(prof?.mitm_hosts) ? prof.mitm_hosts : (meta?.mitm_hosts ?? []),
      default_mitm_hosts: meta?.mitm_hosts ?? [],
      verify_args: meta?.verify_args ?? ['-p', '{prompt}'],
      inject_all_proxy: meta?.inject_all_proxy ?? true,
      has_cli_adapter: Boolean(meta?.cli),
      cli_status: null,
    }
  })
}

export default function SubscriptionPage() {
  const { lang, t, tf } = useI18n()
  const { hidden } = useVisibility()
  const queryClient = useQueryClient()

  const { data: cfg } = useQuery({
    queryKey: ['config'],
    queryFn: getConfig,
    refetchInterval: hidden ? false : 120000,
  })
  const { data: status } = useQuery({
    queryKey: ['proxyStatus'],
    queryFn: getStatus,
    refetchInterval: hidden ? false : 5000,
  })
  const subQuery = useQuery({
    queryKey: ['subscriptionStatus'],
    queryFn: getSubscriptionStatus,
    retry: false,
    refetchInterval: hidden ? false : 15000,
  })

  const subData = subQuery.data
  const subCfg: SubscriptionProxyConfig = cfg?.subscription_proxy ?? subData?.subscription_proxy ?? DEFAULT_SUB_CFG
  const profiles = useMemo(
    () => (subData?.profiles && subData.profiles.length > 0 ? subData.profiles : buildFallbackProfiles(subCfg)),
    [subData?.profiles, subCfg],
  )

  const [selectedProfileId, setSelectedProfileId] = useState<string>('antigravity')
  const userPickedTabRef = useRef(false)
  const autoFocusedRef = useRef(false)
  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === selectedProfileId) ?? profiles[0],
    [profiles, selectedProfileId],
  )

  useEffect(() => {
    if (autoFocusedRef.current || !subData?.profiles?.length) return
    autoFocusedRef.current = true
    const firstActive = subData.profiles.find((p) => p.active)
    if (firstActive && firstActive.id !== selectedProfileId) {
      setSelectedProfileId(firstActive.id)
    }
  }, [subData?.profiles, selectedProfileId])

  const riskAckVersion = typeof subData?.risk_ack_version === 'number'
    && Number.isInteger(subData.risk_ack_version)
    && subData.risk_ack_version > 0
    ? subData.risk_ack_version
    : null

  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [savingAdv, setSavingAdv] = useState(false)
  const [preparing, setPreparing] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [conflictModal, setConflictModal] = useState<ConflictModalState>(null)
  const [riskModal, setRiskModal] = useState<RiskModalState>(null)
  const [riskChecked, setRiskChecked] = useState(false)

  const [newHost, setNewHost] = useState('')
  const [draftMode, setDraftMode] = useState<'auto' | 'custom' | 'direct' | null>(null)
  const [draftEgressUrl, setDraftEgressUrl] = useState<string | null>(null)
  const [envFmt, setEnvFmt] = useState<EnvFormat>('orca')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const [startingGrace, setStartingGrace] = useState(false)
  const delayedRefreshRef = useRef<number | null>(null)
  const graceTimerRef = useRef<number | null>(null)

  useEffect(() => () => {
    if (delayedRefreshRef.current !== null) {
      window.clearTimeout(delayedRefreshRef.current)
    }
    if (graceTimerRef.current !== null) {
      window.clearTimeout(graceTimerRef.current)
    }
  }, [])

  const refreshAll = () => {
    void queryClient.invalidateQueries({ queryKey: ['subscriptionStatus'] })
    void queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
    void queryClient.invalidateQueries({ queryKey: ['config'] })
  }

  const scheduleSettledRefresh = () => {
    refreshAll()
    if (delayedRefreshRef.current !== null) {
      window.clearTimeout(delayedRefreshRef.current)
    }
    delayedRefreshRef.current = window.setTimeout(() => {
      delayedRefreshRef.current = null
      refreshAll()
    }, 1800)
  }

  const subscriptionListening = Boolean(status?.subscription_port_listening ?? subData?.listening)
  const egressReachable = subData?.egress_reachable
  const subscriptionReady = subscriptionListening && Boolean(subData?.egress_source) && egressReachable !== false
  const proxyRunning = Boolean(status?.proxy_running ?? subData?.proxy_running)
  const containerLocalMode = Boolean(subData?.container_local_mode)
  const remoteMode = subData?.supported === false || (Boolean(subData?.remote_mode) && !containerLocalMode)
  const unsupportedHint = subData?.unsupported_reason === 'subscription_local_capture_not_supported'
    ? t('subscription.localCaptureUnsupported') : t('settings.subscription.remoteModeNotice')
  const portNum = subCfg.port || 5803
  const subErrorRaw = useMemo(() => {
    const raw = (status?.subscription_last_error || subData?.last_error || '').trim()
    if (!raw || raw === 'remote_subscription_not_supported' || raw === 'subscription_local_capture_not_supported') {
      return ''
    }
    return raw
  }, [status?.subscription_last_error, subData?.last_error])
  const subErrorText = (() => {
    if (subErrorRaw.startsWith('subscription_port_occupied:')) {
      return tf('subscription.errPortOccupied', { port: subErrorRaw.split(':')[1] || String(portNum) })
    }
    if (subErrorRaw === 'subscription_egress_unreachable') {
      return t('subscription.errEgressUnreachable')
    }
    if (subErrorRaw === 'subscription_start_failed') {
      return t('subscription.errStartFailed')
    }
    return subErrorRaw ? tf('subscription.channelError', { e: subErrorRaw }) : t('subscription.unavailableHint')
  })()

  useEffect(() => {
    if (subscriptionReady || subErrorRaw || !subCfg.enabled || !proxyRunning) {
      setStartingGrace(false)
      if (graceTimerRef.current !== null) {
        window.clearTimeout(graceTimerRef.current)
        graceTimerRef.current = null
      }
    }
  }, [subscriptionReady, subErrorRaw, subCfg.enabled, proxyRunning])
  const egressMode = (subCfg.egress_mode || 'auto') as 'auto' | 'custom' | 'direct'
  const uiEgressMode = draftMode ?? egressMode
  const uiEgressUrl = draftEgressUrl ?? (subCfg.egress_url ?? '')
  const effectiveEgress = subData?.effective_egress || ''
  const egressSource = subData?.egress_source || ''

  const doCopy = async (key: string, text: string) => {
    if (!text) return
    try {
      await copyText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500)
      toast(t('settings.toast.copied'))
    } catch {
      toast(t('settings.toast.copyFailed'), 'error')
    }
  }

  const parse409Files = (err: ShieldApiError): string[] => {
    try {
      const parsed = JSON.parse(err.body) as { files?: unknown }
      if (Array.isArray(parsed.files)) {
        return parsed.files.filter((x): x is string => typeof x === 'string')
      }
    } catch {
      // ignore malformed body
    }
    return []
  }

  const errText = (code?: string, fallback?: string) => {
    if (code === 'remote_mode_forbidden') return t('settings.subscription.errRemoteMode')
    if (code === 'native_cli_not_found') return t('settings.subscription.errNativeNotFound')
    if (code === 'node_not_found') return t('settings.subscription.errNodeNotFound')
    if (code === 'risk_ack_required') return t('subscription.riskAckExpired')
    if (
      code === 'target_dir_outside_home'
      || code === 'invalid_target_dir'
      || code === 'target_dir_forbidden'
      || code === 'target_dir_not_allowed'
    ) {
      return t('settings.subscription.errTargetDir')
    }
    return code || fallback || t('settings.subscription.wrapperOpFail')
  }

  const closeRiskModal = () => {
    setRiskModal(null)
    setRiskChecked(false)
  }

  const requestToggle = async (
    profile: SubscriptionProfileDescriptor,
    enable: boolean,
    overwriteExisting = false,
    providedAckVersion?: number,
  ) => {
    if (togglingId) return
    const ackVersion: number | undefined = enable ? (providedAckVersion ?? riskAckVersion ?? undefined) : undefined
    if (enable && ackVersion === undefined) {
      void subQuery.refetch()
      toast(t('subscription.riskAckNotReady'), 'error')
      return
    }
    setTogglingId(profile.id)
    try {
      const res = await toggleSubscriptionProfile({
        profile_id: profile.id,
        enabled: enable,
        confirm: true,
        ...(overwriteExisting ? { overwrite_existing: true } : {}),
        ...(enable && ackVersion !== undefined ? { risk_ack_version: ackVersion } : {}),
      })
      if (!res.ok) {
        if (res.error === 'risk_ack_required') {
          setConflictModal(null)
          setRiskChecked(false)
          setRiskModal({ profile })
          void subQuery.refetch()
        }
        toast(errText(res.error), 'error')
        return
      }
      setConflictModal(null)
      if (enable) {
        setStartingGrace(true)
        if (graceTimerRef.current !== null) {
          window.clearTimeout(graceTimerRef.current)
        }
        graceTimerRef.current = window.setTimeout(() => {
          graceTimerRef.current = null
          setStartingGrace(false)
        }, 2500)
        if (res.wrapper_state === 'native_not_found') {
          toast(tf('subscription.oneClickEnableOkNoBin', { cli: profile.command_hint || profile.id }))
          setAdvancedOpen(true)
        } else if (res.wrapper_state === 'remote_mode_skipped') {
          toast(t('subscription.oneClickEnableOkRemote'))
        } else {
          toast(tf('subscription.oneClickEnableOk', { name: profile.name }))
        }
      } else if (res.wrapper_state === 'restored') {
        toast(tf('subscription.oneClickDisableRestored', { name: profile.name }))
      } else {
        toast(tf('subscription.oneClickDisableOk', { name: profile.name }))
      }
      scheduleSettledRefresh()
    } catch (e) {
      if (e instanceof ShieldApiError && e.status === 409 && e.code === 'existing_unmanaged_wrapper') {
        if (typeof ackVersion === 'number') {
          setConflictModal({ profile, files: parse409Files(e), riskAckVersion: ackVersion })
        }
        return
      }
      if (e instanceof ShieldApiError && e.status === 400 && e.code === 'risk_ack_required') {
        setConflictModal(null)
        setRiskChecked(false)
        setRiskModal({ profile })
        void subQuery.refetch()
        toast(t('subscription.riskAckExpired'), 'error')
        return
      }
      if (e instanceof ShieldApiError) {
        toast(errText(e.code, e.message), 'error')
      } else {
        toast(`${t('settings.subscription.wrapperOpFail')}: ${String(e)}`, 'error')
      }
    } finally {
      setTogglingId(null)
    }
  }

  const handleOneClickToggle = async (
    profile: SubscriptionProfileDescriptor,
    enable: boolean,
    overwriteExisting = false,
    providedAckVersion?: number,
  ) => {
    if (!enable) {
      await requestToggle(profile, false)
      return
    }
    // D7：每次启用都必须弹出风险确认（无「不再提示」）；409 覆盖二次确认沿用已确认版本。
    if (overwriteExisting && typeof providedAckVersion === 'number') {
      await requestToggle(profile, true, true, providedAckVersion)
      return
    }
    if (riskAckVersion === null) {
      void subQuery.refetch()
      toast(t('subscription.riskAckNotReady'), 'error')
      return
    }
    setRiskChecked(false)
    setRiskModal({ profile })
  }

  const confirmRiskEnable = () => {
    if (!riskModal || !riskChecked || riskAckVersion === null || togglingId) return
    const profile = riskModal.profile
    const ack = riskAckVersion
    setRiskModal(null)
    setRiskChecked(false)
    void requestToggle(profile, true, false, ack)
  }

  const patchSub = async (
    path: string[],
    value: unknown,
    op: 'set' | 'merge' | 'list_add' | 'list_remove' = 'set',
  ) => {
    if (savingAdv) return
    setSavingAdv(true)
    try {
      const r = await patchConfig({ key: 'subscription_proxy', op, path, value })
      if (!r.ok) {
        toast(r.error || t('settings.toast.saveFailed'), 'error')
        return
      }
      r.warnings?.forEach((w) => toast(w, 'error'))
      toast(r.proxy_restarted ? t('settings.toast.restarted') : t('settings.toast.saved'))
      if (r.config) queryClient.setQueryData(['config'], r.config)
      scheduleSettledRefresh()
    } catch (e) {
      toast(`${t('settings.toast.saveFailed')}: ${String(e)}`, 'error')
    } finally {
      setSavingAdv(false)
    }
  }

  const handleSaveCustomEgress = async () => {
    const trimmed = uiEgressUrl.trim()
    if (!trimmed) return
    await patchSub([], { egress_mode: 'custom', egress_url: trimmed }, 'merge')
    const latest = queryClient.getQueryData<typeof cfg>(['config'])
    if (latest?.subscription_proxy?.egress_mode === 'custom') {
      setDraftMode(null)
      setDraftEgressUrl(null)
    }
  }

  const handleAddHost = async (profile: SubscriptionProfileDescriptor) => {
    const raw = newHost.trim().toLowerCase()
    if (!raw) return
    if (!HOST_RE.test(raw)) {
      toast(t('settings.subscription.hostInvalid'), 'error')
      return
    }
    if (profile.mitm_hosts.includes(raw)) {
      toast(t('settings.subscription.hostDuplicate'), 'error')
      return
    }
    await patchSub(['profiles', profile.id, 'mitm_hosts'], [raw], 'list_add')
    setNewHost('')
  }

  const handlePrepareCa = async () => {
    if (preparing) return
    setPreparing(true)
    try {
      const res = await prepareSubscriptionChannel()
      if (!res.ok) {
        toast(res.error || t('settings.subscription.caPrepareFail'), 'error')
        return
      }
      toast(t('settings.subscription.caPrepareOk'))
      scheduleSettledRefresh()
    } catch (e) {
      toast(`${t('settings.subscription.caPrepareFail')}: ${String(e)}`, 'error')
    } finally {
      setPreparing(false)
    }
  }

  const handleDownloadCa = async () => {
    try {
      const resp = await downloadSubscriptionCa()
      if (!resp.ok) throw new Error(String(resp.status))
      const blob = await resp.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = 'maskit-combined-ca.pem'
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    } catch (e) {
      toast(`${t('settings.subscription.caPrepareFail')}: ${String(e)}`, 'error')
    }
  }

  const egressSourceLabel = (src: string) => {
    if (src === 'custom') return t('settings.subscription.egressSrcCustom')
    if (src === 'config_egress') return t('settings.subscription.egressSrcConfig')
    if (src === 'env_upstream') return t('settings.subscription.egressSrcEnv')
    if (src === 'system_proxy') return t('settings.subscription.egressSrcSystem')
    return t('settings.subscription.egressSrcDirect')
  }

  const envBlockText = (() => {
    if (!subData) return ''
    const preview = activeProfile?.env_preview ?? subData.env_preview ?? {}
    let text = ''
    if (envFmt === 'orca') {
      text = JSON.stringify(preview, null, 2)
    } else {
      const sh = envFmt === 'powershell' ? 'powershell' : envFmt === 'cmd' ? 'cmd' : 'bash'
      const snippet = activeProfile?.snippets?.[sh] ?? subData.snippets?.[sh] ?? ''
      text = snippet.replaceAll('__MASKIT_CLI__', activeProfile?.cli || 'agy')
    }
    const caPath = subData.combined_ca_path
    if (containerLocalMode && caPath) {
      text = text.replaceAll(caPath, './maskit-combined-ca.pem')
    }
    return text
  })()

  const verifyCommandFor = (profile: SubscriptionProfileDescriptor) => {
    const cmd = profile.command_hint || profile.cli || profile.id
    const prompt = t('subscription.verifyProbePrompt')
    const rawArgs = profile.verify_args && profile.verify_args.length > 0
      ? profile.verify_args
      : ['-p', '{prompt}']
    const args = rawArgs.map((arg) => (arg === '{prompt}' ? `"${prompt}"` : arg))
    return `${cmd} ${args.join(' ')}`
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={t('subscription.pageTitle')}
        subtitle={t('subscription.pageSubtitle')}
        actions={
          <Button
            size="sm"
            variant="ghost"
            className="h-7 gap-1 text-xs"
            onClick={() => setAdvancedOpen((v) => !v)}
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            <span>{advancedOpen ? t('subscription.advancedCollapse') : t('subscription.advancedExpand')}</span>
            {advancedOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
          </Button>
        }
      />

      {remoteMode && (
        <p role="status" className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-ink">
          {unsupportedHint}
        </p>
      )}
      {containerLocalMode && (
        <div role="status" className="flex flex-col gap-2 rounded-md border border-border bg-muted/30 px-3 py-2 text-xs text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
          <span>{t('subscription.containerLocalHint')}</span>
          <Button size="xs" variant="outline" className="shrink-0" onClick={() => void handleDownloadCa()}>
            <Download className="mr-1 h-3 w-3" />
            {t('subscription.downloadCaBtn')}
          </Button>
        </div>
      )}

      {/* 客户端标签页（由后端 DEFAULT_SUBSCRIPTION_PROFILES 表驱动） */}
      <Tabs
        value={activeProfile?.id ?? 'antigravity'}
        onValueChange={(v) => {
          userPickedTabRef.current = true
          setSelectedProfileId(v)
          setNewHost('')
        }}
        className="space-y-4"
      >
        {profiles.length > 1 && (
          <TabsList>
            {profiles.map((p) => (
              <TabsTrigger key={p.id} value={p.id} className="gap-1.5">
                {p.active && (
                  <span
                    className={cn(
                      'inline-block h-1.5 w-1.5 rounded-full',
                      subscriptionReady ? 'bg-emerald-500' : 'bg-amber-500',
                    )}
                    aria-hidden="true"
                  />
                )}
                <span>{p.name}</span>
              </TabsTrigger>
            ))}
          </TabsList>
        )}

        {profiles.map((profile) => {
          const cliStatus = profile.cli_status ?? (profile.cli === 'agy' ? subData?.cli_status : null)
          const busy = togglingId === profile.id
          const wrapperReady = Boolean(cliStatus?.installed)
          const summaryText =
            (lang === 'en' ? profile.summary_en : profile.summary_zh)
            || t('settings.subscription.profileDesc')

          return (
            <TabsContent key={profile.id} value={profile.id} className="space-y-4">
              {/* 主工作区：订阅配置 + 快速验证 */}
              <Section
                featureId="subscription-one-click-card"
                title={profile.name}
                icon={KeyRound}
                hint={t('settings.subscription.scopeNotice')}
                desc={summaryText}
              >
                {!profile.active ? (
                  <div className="flex flex-col gap-3 rounded-lg border border-border/80 bg-muted/20 p-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="space-y-1">
                      <p className="text-xs font-medium text-foreground">
                        {tf('subscription.oneClickSummary', { cli: profile.command_hint || profile.id })}
                      </p>
                      <p className="text-2xs text-muted-foreground">
                        {t('settings.subscription.stopPolicyNotice')}
                      </p>
                    </div>
                    <div className="flex shrink-0 flex-col items-end gap-1">
                      <Button
                        size="sm"
                        className="shrink-0"
                        disabled={busy || remoteMode || riskAckVersion === null}
                        loading={busy}
                        onClick={() => void handleOneClickToggle(profile, true)}
                      >
                        {!busy && <ShieldCheck className="mr-1.5 h-3.5 w-3.5" />}
                        {t('subscription.oneClickEnable')}
                      </Button>
                      <span className="text-2xs text-muted-foreground">
                        {t('subscription.riskConfirmHint')}
                      </span>
                    </div>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className={cn(
                      'flex flex-col gap-3 rounded-lg border p-3.5 sm:flex-row sm:items-center sm:justify-between',
                      subscriptionReady ? 'border-success/30 bg-success/10' : 'border-border bg-muted/30',
                    )}>
                      <div className="flex min-w-0 items-start gap-2.5">
                        {subscriptionReady
                          ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success-ink" />
                          : <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />}
                        <div className="min-w-0 space-y-1">
                          <p className="text-xs font-medium text-foreground">
                            {subscriptionReady
                              ? tf('subscription.activeBanner', { cmd: profile.command_hint || profile.id })
                              : t('subscription.configuredBanner')}
                          </p>
                          <p className="text-2xs leading-relaxed text-muted-foreground">{t('subscription.automaticHint')}</p>
                          {advancedOpen && <div className="flex flex-wrap items-center gap-1.5 text-2xs text-muted-foreground">
                            <span>
                              {wrapperReady
                                ? t('settings.subscription.wrapperInstalled')
                                : t('subscription.wrapperModeEnvOnly')}
                            </span>
                            {cliStatus?.has_backup && (
                              <Badge variant="outline" className="text-2xs">
                                {t('subscription.backupBadge')}
                              </Badge>
                            )}
                            {cliStatus?.target_dir && wrapperReady && (
                              <code className="truncate font-mono text-[11px]">{cliStatus.target_dir}</code>
                            )}
                          </div>}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busy}
                          loading={busy}
                          onClick={() => void handleOneClickToggle(profile, false)}
                        >
                          {!busy && <Trash2 className="mr-1 h-3.5 w-3.5" />}
                          {t('subscription.oneClickDisable')}
                        </Button>
                      </div>
                    </div>

                    {/* 主代理未运行提示 */}
                    {!proxyRunning && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-warning/35 bg-warning/10 px-3 py-2 text-xs text-warning-ink">
                        <div className="flex items-center gap-2">
                          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                          <span>{t('subscription.proxyStoppedHint')}</span>
                        </div>

                      </div>
                    )}

                    {!remoteMode && proxyRunning && !subscriptionReady && subCfg.enabled && (Boolean(subErrorRaw) || egressReachable === false || !startingGrace) && (
                      subData?.egress_degraded ? (
                        <Alert variant="warning" icon={<AlertTriangle className="h-4 w-4" />}>
                          <AlertTitle>{t('subscription.egressDegradedTitle')}</AlertTitle>
                          <AlertDescription className="text-foreground/85">
                            {t('subscription.egressDegradedDesc')}
                          </AlertDescription>
                        </Alert>
                      ) : (
                        <div
                          role="status"
                          className="flex items-start gap-2 rounded-xl border border-warning/35 bg-warning/[0.07] px-3.5 py-2.5 text-xs text-warning-ink"
                        >
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>{egressReachable === false && !subErrorRaw ? t('subscription.errEgressUnreachable') : subErrorText}</span>
                        </div>
                      )
                    )}

                    {/* 封装漂移告警：CLI 自动更新可能覆盖托管封装或迁移原生目标 */}
                    {profile.has_cli_adapter && !remoteMode && cliStatus
                      && (cliStatus.wrapper_tampered || cliStatus.target_missing) && (
                      <div className="flex flex-col gap-2 rounded-md border border-warning/45 bg-warning/10 px-3 py-2 text-2xs text-warning-ink sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <div className="space-y-0.5">
                            <p className="font-medium">
                              {cliStatus.wrapper_tampered
                                ? t('subscription.wrapperTamperedWarn')
                                : tf('subscription.targetMissingWarn', { cli: profile.command_hint || profile.cli })}
                            </p>
                            <p>{t('subscription.wrapperDriftHint')}</p>
                          </div>
                        </div>
                        <Button
                          size="xs"
                          variant="outline"
                          className="shrink-0"
                          disabled={busy || remoteMode || riskAckVersion === null}
                          onClick={() => void handleOneClickToggle(profile, true)}
                        >
                          {t('subscription.repairWrapperBtn')}
                        </Button>
                      </div>
                    )}

                    {/* 原生 CLI 未找到或 PATH 优先级 / PowerShell 执行策略提醒 */}
                    {profile.has_cli_adapter && !remoteMode && !containerLocalMode && cliStatus && !cliStatus.native_binary && (
                      <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-2xs text-muted-foreground">
                        {tf('subscription.nativeMissingNotice', { cli: profile.command_hint || profile.cli })}
                      </div>
                    )}
                    {cliStatus?.installed && cliStatus.ps_execution_policy_blocked && (
                      <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-2xs text-warning-ink sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>{t('subscription.psExecPolicyWarn')}</span>
                        </div>
                        <Button
                          size="xs"
                          variant="outline"
                          className="shrink-0"
                          onClick={() => void doCopy(
                            `pspolicy-${profile.id}`,
                            'Set-ExecutionPolicy -Scope CurrentUser RemoteSigned',
                          )}
                        >
                          {copiedKey === `pspolicy-${profile.id}` ? (
                            <Check className="mr-1 h-3 w-3 text-success-ink" />
                          ) : (
                            <Copy className="mr-1 h-3 w-3" />
                          )}
                          {t('subscription.copyPsPolicyCmd')}
                        </Button>
                      </div>
                    )}
                    {cliStatus?.installed && cliStatus.native_in_system_path && (
                      <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-2xs text-warning-ink sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>{tf('subscription.systemPathWarn', { dir: cliStatus.target_dir })}</span>
                        </div>
                        {profile.snippets?.powershell_function && (
                          <Button
                            size="xs"
                            variant="outline"
                            className="shrink-0"
                            onClick={() => void doCopy(
                              `psfn-warn-${profile.id}`,
                              profile.snippets?.powershell_function ?? '',
                            )}
                          >
                            {copiedKey === `psfn-warn-${profile.id}` ? (
                              <Check className="mr-1 h-3 w-3 text-success-ink" />
                            ) : (
                              <Copy className="mr-1 h-3 w-3" />
                            )}
                            {t('subscription.copyPsFnBtn')}
                          </Button>
                        )}
                      </div>
                    )}
                    {cliStatus?.installed && !cliStatus.native_in_system_path
                      && (!cliStatus.wrapper_in_path || !cliStatus.precedes_native) && (
                      <div className="flex flex-col gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-2xs text-warning-ink sm:flex-row sm:items-center sm:justify-between">
                        <div className="flex items-start gap-2">
                          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                          <span>{tf('settings.subscription.pathOrderWarn', { dir: cliStatus.target_dir })}</span>
                        </div>
                        {profile.snippets?.shell_path_hint && (
                          <Button
                            size="xs"
                            variant="outline"
                            className="shrink-0"
                            onClick={() => void doCopy(
                              `pathhint-${profile.id}`,
                              profile.snippets?.shell_path_hint ?? '',
                            )}
                          >
                            {copiedKey === `pathhint-${profile.id}` ? (
                              <Check className="mr-1 h-3 w-3 text-success-ink" />
                            ) : (
                              <Copy className="mr-1 h-3 w-3" />
                            )}
                            {t('subscription.copyPathCmdBtn')}
                          </Button>
                        )}
                      </div>
                    )}

                    {/* 客户端差异提示：Claude / Codex */}
                    {profile.cli === 'claude' && (
                      <div className="space-y-1 rounded-md border border-border bg-muted/25 px-3 py-2 text-2xs text-muted-foreground">
                        <p className="font-medium text-foreground">{t('subscription.claudeNoticeTitle')}</p>
                        <p>{t('subscription.claudeBaseUrlNotice')}</p>
                        <p>{t('subscription.claudeBackgroundNotice')}</p>
                      </div>
                    )}
                    {profile.cli === 'codex' && (
                      <div className="space-y-1 rounded-md border border-border bg-muted/25 px-3 py-2 text-2xs text-muted-foreground">
                        <p className="font-medium text-foreground">{t('subscription.codexNoticeTitle')}</p>
                        <p>{t('subscription.codexConfigConflictNotice')}</p>
                        <p>{t('subscription.codexApiKeyNotice')}</p>
                      </div>
                    )}

                    {/* 快捷验证命令 */}
                    {!remoteMode && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-muted/20 px-3 py-2">
                        <div className="min-w-0 space-y-0.5">
                          <div className="text-2xs text-muted-foreground">{t('subscription.quickVerifyLabel')}</div>
                          <code className="block truncate font-mono text-xs">{verifyCommandFor(profile)}</code>
                        </div>
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 shrink-0"
                          onClick={() => void doCopy(`verify-${profile.id}`, verifyCommandFor(profile))}
                        >
                          {copiedKey === `verify-${profile.id}` ? (
                            <Check className="mr-1 h-3 w-3 text-success-ink" />
                          ) : (
                            <Copy className="mr-1 h-3 w-3" />
                          )}
                          {t('subscription.copyVerifyCmd')}
                        </Button>
                      </div>
                    )}
                  </div>
                )}
              </Section>

              {/* 高级设置（默认折叠：5803 出口上游代理 + SNI 白名单 + 作用域 env 片段） */}
              {advancedOpen && (
                <Section
                  title={t('subscription.advancedToggle')}
                  icon={SlidersHorizontal}
                  className="animate-page-enter"
                >
                  {/* 日常隐藏诊断；故障时可在这里刷新端口、出口和证书状态。 */}
                  <Toolbar
                    actions={
                      <Button size="sm" variant="outline" onClick={() => void subQuery.refetch()} disabled={subQuery.isFetching}>
                        <RefreshCw className={cn('mr-1 h-3.5 w-3.5', subQuery.isFetching && 'animate-spin')} />
                        {t('common.refresh')}
                      </Button>
                    }
                  >
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
                      <div className="flex items-center gap-1.5">
                        <span className="text-muted-foreground">{t('subscription.endpointLabel')}</span>
                        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                          127.0.0.1:{portNum}
                        </code>
                        <span>{t(subscriptionListening ? 'subscription.listening' : 'subscription.notListening')}</span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="text-muted-foreground">{t('subscription.egressLabel')}</span>
                        <span className="font-mono text-[11px]">
                          {effectiveEgress || t(egressSource === 'direct'
                            ? 'settings.subscription.egressSrcDirect' : 'subscription.noActiveEgress')}
                        </span>
                        {egressSource && egressSource !== 'direct' && (
                          <span className="text-2xs text-muted-foreground">({egressSourceLabel(egressSource)})</span>
                        )}
                        {egressReachable === true && <Badge variant="outline">{t('subscription.egressProbeOk')}</Badge>}
                        {egressReachable === false && (
                          <Badge variant="outline" className="border-destructive/40 bg-destructive/10 text-2xs text-destructive-ink">
                            {t('settings.subscription.egressUnreachable')}
                          </Badge>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5">
                        <span className="text-muted-foreground">{t('subscription.caLabel')}</span>
                        <Badge
                          variant="outline"
                          className={cn(
                            'text-2xs',
                            subData?.combined_ca_exists
                              ? 'border-success/40 bg-success/10 text-success-ink'
                              : 'text-muted-foreground',
                          )}
                        >
                          {subData?.combined_ca_exists
                            ? t('settings.subscription.caReady')
                            : t('settings.subscription.caMissing')}
                        </Badge>
                      </div>
                    </div>
                  </Toolbar>

                  {/* 1. 5803 出口上游代理 */}
                  <div className="space-y-2 border-b border-border/60 pb-4">
                    <div className="flex items-center gap-1.5">
                      <Label className="text-xs font-semibold">{t('settings.subscription.egressTitle')}</Label>
                      <Hint text={t('settings.subscription.egressHint')} />
                    </div>
                    <div className="grid gap-2 md:grid-cols-[260px_1fr_auto]">
                      <Select
                        value={uiEgressMode}
                        onValueChange={(v) => {
                          const nextMode = v as 'auto' | 'custom' | 'direct'
                          if (nextMode === 'custom') {
                            setDraftMode('custom')
                            if (draftEgressUrl === null) setDraftEgressUrl(subCfg.egress_url || '')
                          } else {
                            setDraftMode(null)
                            setDraftEgressUrl(null)
                            void patchSub([], { egress_mode: nextMode }, 'merge')
                          }
                        }}
                      >
                        <SelectTrigger className="h-8 text-xs">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="auto">{t('settings.subscription.egressAuto')}</SelectItem>
                          <SelectItem value="custom">{t('settings.subscription.egressCustom')}</SelectItem>
                          <SelectItem value="direct">{t('settings.subscription.egressDirect')}</SelectItem>
                        </SelectContent>
                      </Select>
                      {uiEgressMode === 'custom' && (
                        <>
                          <Input
                            className="h-8 font-mono text-xs"
                            placeholder="http://127.0.0.1:7897"
                            value={uiEgressUrl}
                            onChange={(e) => setDraftEgressUrl(e.target.value)}
                          />
                          <Button
                            size="sm"
                            variant="outline"
                            className="h-8"
                            disabled={savingAdv || !uiEgressUrl.trim()}
                            onClick={() => void handleSaveCustomEgress()}
                          >
                            {t('subscription.saveEgress')}
                          </Button>
                        </>
                      )}
                    </div>
                  </div>

                  {/* 2. 当前客户端 SNI 白名单 */}
                  <div className="space-y-2 border-b border-border/60 pb-4">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Label className="text-xs font-semibold">{t('settings.subscription.sniHosts')}</Label>
                        <Hint text={t('settings.subscription.sniHostsHint')} />
                      </div>
                      {profile.default_mitm_hosts.length > 0 && (
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={savingAdv}
                          onClick={() =>
                            void patchSub(['profiles', profile.id, 'mitm_hosts'], profile.default_mitm_hosts, 'set')
                          }
                        >
                          <RotateCcw className="mr-1 h-3 w-3" />
                          {t('subscription.resetHosts')}
                        </Button>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {profile.mitm_hosts.map((host) => (
                        <span
                          key={host}
                          className="inline-flex items-center gap-1 rounded-md border bg-muted/40 px-2 py-0.5 font-mono text-xs"
                        >
                          <span>{host}</span>
                          <button
                            type="button"
                            disabled={savingAdv}
                            className="text-muted-foreground hover:text-destructive-ink disabled:opacity-40"
                            onClick={() =>
                              void patchSub(['profiles', profile.id, 'mitm_hosts'], [host], 'list_remove')
                            }
                            aria-label={`${t('settings.subscription.removeHost')} ${host}`}
                          >
                            <X className="h-3 w-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                    <div className="flex items-center gap-2">
                      <Input
                        className="h-8 max-w-sm font-mono text-xs"
                        placeholder={t('settings.subscription.hostPh')}
                        value={newHost}
                        onChange={(e) => setNewHost(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') void handleAddHost(profile)
                        }}
                      />
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-8"
                        disabled={savingAdv || !newHost.trim()}
                        onClick={() => void handleAddHost(profile)}
                      >
                        <Plus className="mr-1 h-3 w-3" />
                        {t('settings.subscription.addHost')}
                      </Button>
                    </div>
                    {profile.cli === 'codex' && (
                      <p className="text-2xs leading-relaxed text-muted-foreground">
                        {t('subscription.codexHostsNotice')}
                      </p>
                    )}
                  </div>

                  {/* 3. Orca / Shell 作用域环境变量 + 证书工具 */}
                  <div className="space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Terminal className="h-3.5 w-3.5 text-muted-foreground" />
                        <span className="text-xs font-semibold">{t('settings.subscription.step3Title')}</span>
                        <Hint text={t('settings.subscription.step3Desc')} />
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={preparing || remoteMode}
                        onClick={() => void handlePrepareCa()}
                      >
                        <RefreshCw className={cn('mr-1 h-3 w-3', preparing && 'animate-spin')} />
                        {t('settings.subscription.caPrepareBtn')}
                      </Button>
                    </div>

                    {subData?.combined_ca_path && (
                      <div className="flex flex-wrap items-center gap-2 text-2xs text-muted-foreground">
                        <code className="break-all font-mono text-[11px]">{subData.combined_ca_path}</code>
                        {subData.combined_ca_sha256 && (
                          <code className="font-mono text-[10px]">
                            sha256:{subData.combined_ca_sha256.slice(0, 12)}…
                          </code>
                        )}
                      </div>
                    )}

                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap gap-1">
                        {([
                          ['orca', 'Orca JSON'],
                          ['powershell', 'PowerShell'],
                          ['cmd', 'CMD'],
                          ['bash', 'Git Bash'],
                        ] as const).map(([k, label]) => (
                          <Button
                            key={k}
                            size="xs"
                            variant={envFmt === k ? 'default' : 'outline'}
                            onClick={() => setEnvFmt(k)}
                          >
                            {label}
                          </Button>
                        ))}
                      </div>
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={!envBlockText}
                        onClick={() => void doCopy(`env-${envFmt}`, envBlockText)}
                      >
                        {copiedKey === `env-${envFmt}` ? (
                          <Check className="mr-1 h-3 w-3 text-success-ink" />
                        ) : (
                          <Copy className="mr-1 h-3 w-3" />
                        )}
                        {t('common.copy')}
                      </Button>
                    </div>

                    <pre className="max-h-48 overflow-x-auto rounded-md border bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed select-all">
                      {envBlockText}
                    </pre>

                    {cliStatus?.installed && cliStatus.native_in_system_path && profile.snippets?.powershell_function && (
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-2xs font-medium text-foreground">
                            {t('subscription.psFunctionLabel')}
                          </span>
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() => void doCopy(
                              `psfn-${profile.id}`,
                              profile.snippets?.powershell_function ?? '',
                            )}
                          >
                            {copiedKey === `psfn-${profile.id}` ? (
                              <Check className="mr-1 h-3 w-3 text-success-ink" />
                            ) : (
                              <Copy className="mr-1 h-3 w-3" />
                            )}
                            {t('common.copy')}
                          </Button>
                        </div>
                        <p className="text-2xs text-muted-foreground">{t('subscription.psFunctionHint')}</p>
                        <pre className="max-h-32 overflow-x-auto rounded-md border bg-muted/40 p-2.5 font-mono text-[11px] leading-relaxed select-all">
                          {profile.snippets.powershell_function}
                        </pre>
                      </div>
                    )}
                  </div>
                </Section>
              )}
            </TabsContent>
          )
        })}
      </Tabs>

      {/* 唯一阻塞确认：发现本机已有非托管脚本，二次确认自动留 .maskit.bak 并启用 */}
      <Dialog open={conflictModal !== null} onOpenChange={(o) => !o && setConflictModal(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('settings.subscription.overwriteTitle')}</DialogTitle>
            <DialogDescription>{t('subscription.overwriteEnableDesc')}</DialogDescription>
          </DialogHeader>
          {conflictModal?.files && conflictModal.files.length > 0 && (
            <pre className="max-h-32 overflow-y-auto whitespace-pre-wrap break-all rounded-md border bg-muted/40 p-2 font-mono text-[11px]">
              {conflictModal.files.join('\n')}
            </pre>
          )}
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => setConflictModal(null)}
              disabled={togglingId !== null}
            >
              {t('common.cancel')}
            </Button>
            <Button
              disabled={togglingId !== null || typeof conflictModal?.riskAckVersion !== 'number'}
              loading={togglingId !== null}
              onClick={() => {
                if (!conflictModal) return
                void handleOneClickToggle(
                  conflictModal.profile,
                  true,
                  true,
                  conflictModal.riskAckVersion,
                )
              }}
            >
              {t('subscription.overwriteEnableBtn')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* D7：封号风险确认弹窗（阻断遮罩/外部交互关闭，无「不再提示」） */}
      <Dialog
        open={riskModal !== null}
        onOpenChange={(o) => {
          if (!o) closeRiskModal()
        }}
      >
        <DialogContent
          onPointerDownOutside={(e) => e.preventDefault()}
          onInteractOutside={(e) => e.preventDefault()}
        >
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-warning-ink" />
              {t('subscription.riskModalTitle')}
            </DialogTitle>
            <DialogDescription>
              {tf('subscription.riskModalDesc', {
                name: riskModal?.profile.name || riskModal?.profile.command_hint || '',
              })}
            </DialogDescription>
          </DialogHeader>
          <ul className="list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-muted-foreground">
            <li>{t('subscription.riskPoint1')}</li>
            <li>{t('subscription.riskPoint2')}</li>
            <li>{t('subscription.riskPoint3')}</li>
          </ul>
          <label className="flex cursor-pointer items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-xs leading-relaxed text-foreground">
            <input
              type="checkbox"
              className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-amber-600"
              checked={riskChecked}
              onChange={(e) => setRiskChecked(e.target.checked)}
            />
            <span>{t('subscription.riskCheckbox')}</span>
          </label>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={closeRiskModal}
              disabled={togglingId !== null}
            >
              {t('common.cancel')}
            </Button>
            <Button
              disabled={!riskChecked || togglingId !== null || riskAckVersion === null}
              loading={togglingId !== null}
              onClick={confirmRiskEnable}
            >
              {t('subscription.riskConfirmEnableBtn')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

/**
 * 官方订阅独立工作台（/subscription）：
 * - 由后端 `DEFAULT_SUBSCRIPTION_PROFILES` + `_SUBSCRIPTION_CLI_SPECS` 驱动多客户端标签页；
 * - 主流路径「一键启用 / 一键停用」自动串联：合并证书 + 受控 ~/.bin 封装备份写入/还原 + 5802 开关；
 * - 出口代理、SNI 白名单与 Orca/Shell 环境变量默认收进「高级设置」，保持日常视图轻量直观。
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
  KeyRound,
  Play,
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
  getConfig,
  getSubscriptionStatus,
  manageSubscriptionWrapper,
  patchConfig,
  prepareSubscriptionChannel,
  toggleSubscriptionProfile,
} from '@/api/settings'
import { getStatus, startProxy } from '@/api/proxy'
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
  source: 'toggle' | 'wrapper'
} | null

const DEFAULT_SUB_HOSTS = ['daily-cloudcode-pa.googleapis.com']

const DEFAULT_SUB_CFG: SubscriptionProxyConfig = {
  enabled: false,
  port: 5802,
  egress_mode: 'auto',
  egress_url: '',
  profiles: {
    antigravity: {
      enabled: true,
      mitm_hosts: DEFAULT_SUB_HOSTS,
    },
  },
}

const HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/

function buildFallbackProfiles(subCfg: SubscriptionProxyConfig): SubscriptionProfileDescriptor[] {
  const entries = Object.entries(subCfg.profiles ?? {})
  if (entries.length === 0) {
    return [
      {
        id: 'antigravity',
        name: 'Google Antigravity (agy)',
        vendor: 'Google',
        protocol: 'ccpa_gemini',
        cli: 'agy',
        command_hint: 'agy',
        summary_zh: 'Google Antigravity 官方 CLI（OAuth 登录 + CCPA 推理协议）',
        summary_en: 'Google Antigravity official CLI (OAuth + CCPA inference protocol)',
        enabled: true,
        active: Boolean(subCfg.enabled),
        mitm_hosts: DEFAULT_SUB_HOSTS,
        default_mitm_hosts: DEFAULT_SUB_HOSTS,
        has_cli_adapter: true,
        cli_status: null,
      },
    ]
  }
  return entries.map(([id, prof]) => ({
    id,
    name: id === 'antigravity' ? 'Google Antigravity (agy)' : id,
    vendor: id === 'antigravity' ? 'Google' : '',
    protocol: id === 'antigravity' ? 'ccpa_gemini' : '',
    cli: id === 'antigravity' ? 'agy' : '',
    command_hint: id === 'antigravity' ? 'agy' : id,
    summary_zh: '',
    summary_en: '',
    enabled: prof?.enabled !== false,
    active: Boolean(subCfg.enabled && prof?.enabled !== false),
    mitm_hosts: Array.isArray(prof?.mitm_hosts) ? prof.mitm_hosts : [],
    default_mitm_hosts: id === 'antigravity' ? DEFAULT_SUB_HOSTS : [],
    has_cli_adapter: id === 'antigravity',
    cli_status: null,
  }))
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
  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === selectedProfileId) ?? profiles[0],
    [profiles, selectedProfileId],
  )

  const [togglingId, setTogglingId] = useState<string | null>(null)
  const [savingAdv, setSavingAdv] = useState(false)
  const [startingProxy, setStartingProxy] = useState(false)
  const [preparing, setPreparing] = useState(false)
  const [wrapperBusy, setWrapperBusy] = useState(false)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [conflictModal, setConflictModal] = useState<ConflictModalState>(null)

  const [newHost, setNewHost] = useState('')
  const [draftMode, setDraftMode] = useState<'auto' | 'custom' | 'direct' | null>(null)
  const [draftEgressUrl, setDraftEgressUrl] = useState<string | null>(null)
  const [envFmt, setEnvFmt] = useState<EnvFormat>('orca')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const delayedRefreshRef = useRef<number | null>(null)

  useEffect(() => () => {
    if (delayedRefreshRef.current !== null) {
      window.clearTimeout(delayedRefreshRef.current)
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

  const listening5802 = Boolean(status?.subscription_port_listening ?? subData?.listening_5802)
  const proxyRunning = Boolean(status?.proxy_running ?? subData?.proxy_running)
  const fallbackMode = String(status?.fallback_mode ?? subData?.fallback_mode ?? '')
  const remoteMode = Boolean(subData?.remote_mode)
  const portNum = subCfg.port || 5802
  const egressMode = (subCfg.egress_mode || 'auto') as 'auto' | 'custom' | 'direct'
  const uiEgressMode = draftMode ?? egressMode
  const uiEgressUrl = draftEgressUrl ?? (subCfg.egress_url ?? '')
  const effectiveEgress = subData?.effective_egress || ''
  const egressSource = subData?.egress_source || 'direct'
  const egressReachable = subData?.egress_reachable ?? true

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

  const handleOneClickToggle = async (
    profile: SubscriptionProfileDescriptor,
    enable: boolean,
    overwriteExisting = false,
  ) => {
    if (togglingId) return
    setTogglingId(profile.id)
    try {
      const res = await toggleSubscriptionProfile({
        profile_id: profile.id,
        enabled: enable,
        confirm: true,
        ...(overwriteExisting ? { overwrite_existing: true } : {}),
      })
      if (!res.ok) {
        toast(errText(res.error), 'error')
        return
      }
      setConflictModal(null)
      if (enable) {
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
        setConflictModal({ profile, files: parse409Files(e), source: 'toggle' })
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

  const handleWrapperInstallOnly = async (
    profile: SubscriptionProfileDescriptor,
    overwriteExisting = false,
  ) => {
    if (!profile.cli || wrapperBusy) return
    setWrapperBusy(true)
    try {
      const res = await manageSubscriptionWrapper({
        action: 'install',
        cli: profile.cli,
        confirm: true,
        ...(overwriteExisting ? { overwrite_existing: true } : {}),
      })
      if (!res.ok) {
        toast(errText(res.error), 'error')
        return
      }
      setConflictModal(null)
      toast(t('settings.subscription.wrapperInstallOk'))
      scheduleSettledRefresh()
    } catch (e) {
      if (e instanceof ShieldApiError && e.status === 409 && e.code === 'existing_unmanaged_wrapper') {
        setConflictModal({ profile, files: parse409Files(e), source: 'wrapper' })
        return
      }
      if (e instanceof ShieldApiError) {
        toast(errText(e.code, e.message), 'error')
      } else {
        toast(`${t('settings.subscription.wrapperOpFail')}: ${String(e)}`, 'error')
      }
    } finally {
      setWrapperBusy(false)
    }
  }

  const handleStartMainProxy = async () => {
    if (startingProxy) return
    setStartingProxy(true)
    try {
      const r = await startProxy()
      if (!r.ok) {
        toast(r.message || r.error || t('layout.proxyStartFail'), 'error')
        return
      }
      toast(t('layout.proxyStartedToast'))
      scheduleSettledRefresh()
    } catch (e) {
      toast(tf('layout.opFail', { e: String(e) }), 'error')
    } finally {
      setStartingProxy(false)
    }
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

  const egressSourceLabel = (src: string) => {
    if (src === 'custom') return t('settings.subscription.egressSrcCustom')
    if (src === 'config_egress') return t('settings.subscription.egressSrcConfig')
    if (src === 'env_upstream') return t('settings.subscription.egressSrcEnv')
    if (src === 'system_proxy') return t('settings.subscription.egressSrcSystem')
    return t('settings.subscription.egressSrcDirect')
  }

  const channelStateBadge = () => {
    if (!subCfg.enabled) {
      return (
        <Badge variant="outline" className="text-2xs text-muted-foreground">
          {t('settings.subscription.stateDisabled')}
        </Badge>
      )
    }
    if (proxyRunning && listening5802) {
      return (
        <Badge variant="outline" className="gap-1 border-success/40 bg-success/10 text-2xs font-medium text-success-ink">
          <CheckCircle2 className="h-3 w-3" />
          {t('settings.subscription.stateListening')}
        </Badge>
      )
    }
    if (listening5802 && fallbackMode) {
      return (
        <Badge variant="outline" className="gap-1 border-warning/40 bg-warning/10 text-2xs font-medium text-warning-ink">
          <AlertTriangle className="h-3 w-3" />
          {fallbackMode === 'passthrough'
            ? t('settings.subscription.statePassthrough')
            : t('settings.subscription.stateErrorStandby')}
        </Badge>
      )
    }
    return (
      <Badge variant="outline" className="text-2xs text-muted-foreground">
        {t('settings.subscription.stateIdle')}
      </Badge>
    )
  }

  const envBlockText = (() => {
    if (!subData) return ''
    if (envFmt === 'orca') return JSON.stringify(subData.env_preview ?? {}, null, 2)
    return subData.snippets?.[envFmt] ?? ''
  })()

  const verifyCommandFor = (profile: SubscriptionProfileDescriptor) => {
    const cmd = profile.command_hint || profile.cli || profile.id
    return `${cmd} -p "${t('subscription.verifyProbePrompt')}"`
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title={t('subscription.pageTitle')}
        subtitle={t('subscription.pageSubtitle')}
        actions={
          <>
            {channelStateBadge()}
            {!proxyRunning && subCfg.enabled && (
              <Button size="sm" onClick={handleStartMainProxy} disabled={startingProxy}>
                <Play className="mr-1 h-3.5 w-3.5" />
                {t('subscription.startProxyNow')}
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              onClick={() => void subQuery.refetch()}
              disabled={subQuery.isFetching}
            >
              <RefreshCw className={cn('mr-1 h-3.5 w-3.5', subQuery.isFetching && 'animate-spin')} />
              {t('common.refresh')}
            </Button>
          </>
        }
      />

      {/* 通道运行摘要条 */}
      <Toolbar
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
      >
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">{t('subscription.endpointLabel')}</span>
            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
              127.0.0.1:{portNum}
            </code>
          </div>
          <div className="flex items-center gap-1.5">
            <span className="text-muted-foreground">{t('subscription.egressLabel')}</span>
            <span className="font-mono text-[11px]">
              {effectiveEgress || t('settings.subscription.egressSrcDirect')}
            </span>
            <span className="text-2xs text-muted-foreground">({egressSourceLabel(egressSource)})</span>
            {!egressReachable && (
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

      {/* 客户端标签页（由后端 DEFAULT_SUBSCRIPTION_PROFILES 表驱动） */}
      <Tabs
        value={activeProfile?.id ?? 'antigravity'}
        onValueChange={(v) => {
          setSelectedProfileId(v)
          setNewHost('')
        }}
        className="space-y-4"
      >
        <div className="flex flex-wrap items-center gap-2">
          <TabsList>
            {profiles.map((p) => (
              <TabsTrigger key={p.id} value={p.id} className="gap-2">
                <span
                  className={cn(
                    'h-2 w-2 rounded-full',
                    p.active ? 'bg-success' : 'bg-muted-foreground/40',
                  )}
                />
                <span>{p.name}</span>
                {p.protocol && (
                  <span className="rounded bg-muted px-1 py-0.2 font-mono text-[10px] text-muted-foreground">
                    {p.protocol}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
          <div className="flex items-center gap-1 rounded-md border border-dashed px-2.5 py-1 text-2xs text-muted-foreground">
            <span>{t('subscription.extensibleBadge')}</span>
            <Hint text={t('subscription.extensibleHint')} />
          </div>
        </div>

        {profiles.map((profile) => {
          const cliStatus = profile.cli_status ?? (profile.cli === 'agy' ? subData?.cli_status : null)
          const busy = togglingId === profile.id
          const wrapperReady = Boolean(cliStatus?.installed)
          const summaryText =
            (lang === 'en' ? profile.summary_en : profile.summary_zh)
            || t('settings.subscription.profileDesc')

          return (
            <TabsContent key={profile.id} value={profile.id} className="space-y-4">
              {/* 主工作区：一键启停 + 运行态与快速验证 */}
              <Section
                featureId="subscription-one-click-card"
                title={profile.name}
                icon={KeyRound}
                hint={t('settings.subscription.scopeNotice')}
                badge={
                  <div className="flex items-center gap-1.5">
                    {profile.vendor && (
                      <Badge variant="outline" className="text-2xs">
                        {profile.vendor}
                      </Badge>
                    )}
                    <Badge
                      variant="outline"
                      className={cn(
                        'text-2xs',
                        profile.active
                          ? 'border-success/40 bg-success/10 text-success-ink'
                          : 'text-muted-foreground',
                      )}
                    >
                      {profile.active
                        ? (wrapperReady ? t('settings.subscription.wrapperInstalled') : t('subscription.activeEnvBadge'))
                        : t('settings.subscription.stateDisabled')}
                    </Badge>
                  </div>
                }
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
                    <Button
                      size="sm"
                      className="shrink-0"
                      disabled={busy}
                      loading={busy}
                      onClick={() => void handleOneClickToggle(profile, true)}
                    >
                      {!busy && <ShieldCheck className="mr-1.5 h-3.5 w-3.5" />}
                      {t('subscription.oneClickEnable')}
                    </Button>
                  </div>
                ) : (
                  <div className="space-y-3">
                    <div className="flex flex-col gap-3 rounded-lg border border-success/30 bg-success/10 p-3.5 sm:flex-row sm:items-center sm:justify-between">
                      <div className="flex min-w-0 items-start gap-2.5">
                        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success-ink" />
                        <div className="min-w-0 space-y-1">
                          <p className="text-xs font-medium text-foreground">
                            {tf('subscription.activeBanner', { cmd: profile.command_hint || profile.id })}
                          </p>
                          <div className="flex flex-wrap items-center gap-1.5 text-2xs text-muted-foreground">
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
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2">
                        {profile.has_cli_adapter && !remoteMode && cliStatus?.native_binary && !wrapperReady && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={wrapperBusy || busy}
                            loading={wrapperBusy}
                            onClick={() => void handleWrapperInstallOnly(profile)}
                          >
                            {t('subscription.installWrapperFallback')}
                          </Button>
                        )}
                        {profile.has_cli_adapter && !remoteMode && wrapperReady && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={wrapperBusy || busy}
                            onClick={() => void handleWrapperInstallOnly(profile, true)}
                          >
                            <RefreshCw className={cn('mr-1 h-3 w-3', wrapperBusy && 'animate-spin')} />
                            {t('subscription.refreshWrapperBtn')}
                          </Button>
                        )}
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
                        <Button size="xs" variant="outline" onClick={handleStartMainProxy} disabled={startingProxy}>
                          {t('subscription.startProxyNow')}
                        </Button>
                      </div>
                    )}

                    {/* 原生 CLI 未找到或 PATH 优先级提醒 */}
                    {profile.has_cli_adapter && !remoteMode && cliStatus && !cliStatus.native_binary && (
                      <div className="rounded-md border border-border bg-muted/30 px-3 py-2 text-2xs text-muted-foreground">
                        {tf('subscription.nativeMissingNotice', { cli: profile.command_hint || profile.cli })}
                      </div>
                    )}
                    {cliStatus?.installed && (!cliStatus.wrapper_in_path || !cliStatus.precedes_native) && (
                      <div className="flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-2xs text-warning-ink">
                        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                        <span>{tf('settings.subscription.pathOrderWarn', { dir: cliStatus.target_dir })}</span>
                      </div>
                    )}

                    {/* 快捷验证命令 */}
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
                  </div>
                )}
              </Section>

              {/* 高级设置（默认折叠：5802 出口上游代理 + SNI 白名单 + 作用域 env 片段） */}
              {advancedOpen && (
                <Section
                  title={t('subscription.advancedToggle')}
                  icon={SlidersHorizontal}
                  className="animate-page-enter"
                >
                  {/* 1. 5802 出口上游代理 */}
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
                            className="text-muted-foreground hover:text-destructive-ink"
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
                        disabled={preparing}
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

                    {remoteMode && (
                      <div className="rounded-md border border-border bg-muted/30 px-2.5 py-2 text-2xs text-muted-foreground">
                        {t('settings.subscription.remoteModeNotice')}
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
              disabled={togglingId !== null || wrapperBusy}
            >
              {t('common.cancel')}
            </Button>
            <Button
              disabled={togglingId !== null || wrapperBusy}
              loading={togglingId !== null || wrapperBusy}
              onClick={() => {
                if (!conflictModal) return
                if (conflictModal.source === 'wrapper') {
                  void handleWrapperInstallOnly(conflictModal.profile, true)
                } else {
                  void handleOneClickToggle(conflictModal.profile, true, true)
                }
              }}
            >
              {t('subscription.overwriteEnableBtn')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

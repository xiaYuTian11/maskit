/**
 * 官方订阅显式代理通道（127.0.0.1:5802）设置卡。
 *
 * 与反代端口（18701..N）并行运行在同一个 mitmdump 进程中：
 * - 决定 #1：只作用于受控局部封装脚本与 Orca 作用域 env，不写系统代理或全局用户环境；
 * - 决定 #2：面板运行时暂停代理按 stop_mode 兜底（passthrough 走直连 CONNECT / error 503），
 *   软件退出则立即关闭 5802（严格 fail-closed）。
 */
import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Loader2,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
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
import { Switch } from '@/components/ui/switch'
import { Hint } from '@/components/common/Hint'
import {
  getSubscriptionStatus,
  manageSubscriptionWrapper,
  patchConfig,
  prepareSubscriptionChannel,
  type SaveConfigResponse,
} from '@/api/settings'
import { useI18n } from '@/lib/i18n'
import { ShieldApiError } from '@/lib/shield-fetch'
import { toast } from '@/lib/toast'
import { useVisibility } from '@/lib/useVisibility'
import { cn, copyText } from '@/lib/utils'
import type { ProxyStatus, ShieldConfig, SubscriptionProxyConfig } from '@/types/api'

interface SubscriptionChannelCardProps {
  cfg?: ShieldConfig
  status?: ProxyStatus
  save: (next: Partial<ShieldConfig> | (() => Promise<SaveConfigResponse>), msg?: string) => Promise<void>
  saving: boolean
}

type EnvFormat = 'orca' | 'powershell' | 'cmd' | 'bash'

type WrapperModalState =
  | { kind: 'confirm'; action: 'install' | 'uninstall' }
  | { kind: 'overwrite'; files: string[] }
  | null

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

export function SubscriptionChannelCard({ cfg, status, save, saving }: SubscriptionChannelCardProps) {
  const { t, tf } = useI18n()
  const { hidden } = useVisibility()
  const queryClient = useQueryClient()

  const [newHost, setNewHost] = useState('')
  const [draftMode, setDraftMode] = useState<'auto' | 'custom' | 'direct' | null>(null)
  const [draftEgressUrl, setDraftEgressUrl] = useState<string | null>(null)
  const [preparing, setPreparing] = useState(false)
  const [wrapperBusy, setWrapperBusy] = useState(false)
  const [wrapperModal, setWrapperModal] = useState<WrapperModalState>(null)
  const [envFmt, setEnvFmt] = useState<EnvFormat>('orca')
  const [copiedKey, setCopiedKey] = useState<string | null>(null)
  const delayedRefreshRef = useRef<number | null>(null)

  useEffect(() => () => {
    if (delayedRefreshRef.current !== null) {
      window.clearTimeout(delayedRefreshRef.current)
    }
  }, [])

  const subQuery = useQuery({
    queryKey: ['subscriptionStatus'],
    queryFn: getSubscriptionStatus,
    retry: false,
    refetchInterval: hidden ? false : 15000,
  })

  const subData = subQuery.data
  const subCfg: SubscriptionProxyConfig = cfg?.subscription_proxy ?? subData?.subscription_proxy ?? DEFAULT_SUB_CFG
  const agyProfile = subCfg.profiles?.antigravity ?? { enabled: true, mitm_hosts: DEFAULT_SUB_HOSTS }
  const hosts = Array.isArray(agyProfile.mitm_hosts) ? agyProfile.mitm_hosts : DEFAULT_SUB_HOSTS

  const enabled = Boolean(subCfg.enabled)
  const listening5802 = Boolean(status?.subscription_port_listening ?? subData?.listening_5802)
  const proxyRunning = Boolean(status?.proxy_running ?? subData?.proxy_running)
  const fallbackMode = String(status?.fallback_mode ?? subData?.fallback_mode ?? '')
  const remoteMode = Boolean(subData?.remote_mode)
  const portNum = subCfg.port || status?.proxy_port || 5802
  const egressMode = (subCfg.egress_mode || 'auto') as 'auto' | 'custom' | 'direct'
  const uiEgressMode = draftMode ?? egressMode
  const uiEgressUrl = draftEgressUrl ?? (subCfg.egress_url ?? '')
  const effectiveEgress = subData?.effective_egress || ''
  const egressSource = subData?.egress_source || 'direct'
  const egressReachable = subData?.egress_reachable ?? true
  const cliStatus = subData?.cli_status

  const refreshSubStatus = () => {
    void queryClient.invalidateQueries({ queryKey: ['subscriptionStatus'] })
    void queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
  }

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

  const patchSub = async (path: string[], value: unknown, op: 'set' | 'merge' | 'list_add' | 'list_remove' = 'set', msg?: string) => {
    await save(() => patchConfig({ key: 'subscription_proxy', op, path, value }), msg)
    refreshSubStatus()
    if (delayedRefreshRef.current !== null) {
      window.clearTimeout(delayedRefreshRef.current)
    }
    delayedRefreshRef.current = window.setTimeout(() => {
      delayedRefreshRef.current = null
      refreshSubStatus()
    }, 1800)
  }

  const handleSaveCustomEgress = async () => {
    if (saving) return
    const trimmed = uiEgressUrl.trim()
    if (!trimmed) return
    await patchSub([], { egress_mode: 'custom', egress_url: trimmed }, 'merge')
    const latest = queryClient.getQueryData<ShieldConfig>(['config'])
    if (latest?.subscription_proxy?.egress_mode === 'custom') {
      setDraftMode(null)
      setDraftEgressUrl(null)
    }
  }

  const handleAddHost = async () => {
    if (saving) return
    const raw = newHost.trim().toLowerCase()
    if (!raw) return
    if (!HOST_RE.test(raw)) {
      toast(t('settings.subscription.hostInvalid'), 'error')
      return
    }
    if (hosts.includes(raw)) {
      toast(t('settings.subscription.hostDuplicate'), 'error')
      return
    }
    await patchSub(['profiles', 'antigravity', 'mitm_hosts'], [raw], 'list_add')
    setNewHost('')
  }

  const handlePrepareCa = async () => {
    setPreparing(true)
    try {
      const res = await prepareSubscriptionChannel()
      if (!res.ok) {
        toast(res.error || t('settings.subscription.caPrepareFail'), 'error')
        return
      }
      toast(t('settings.subscription.caPrepareOk'))
      refreshSubStatus()
    } catch (e) {
      toast(`${t('settings.subscription.caPrepareFail')}: ${String(e)}`, 'error')
    } finally {
      setPreparing(false)
    }
  }

  const wrapperErrText = (code?: string, fallbackMsg?: string) => {
    if (code === 'remote_mode_forbidden') return t('settings.subscription.errRemoteMode')
    if (code === 'native_cli_not_found') return t('settings.subscription.errNativeNotFound')
    if (code === 'target_dir_outside_home' || code === 'invalid_target_dir' || code === 'target_dir_forbidden' || code === 'target_dir_not_allowed') {
      return t('settings.subscription.errTargetDir')
    }
    return code || fallbackMsg || t('settings.subscription.wrapperOpFail')
  }

  const runWrapperAction = async (action: 'install' | 'uninstall', overwriteExisting = false) => {
    setWrapperBusy(true)
    try {
      const res = await manageSubscriptionWrapper({
        action,
        cli: 'agy',
        confirm: true,
        ...(overwriteExisting ? { overwrite_existing: true } : {}),
      })
      if (!res.ok) {
        toast(wrapperErrText(res.error), 'error')
        setWrapperModal(null)
        return
      }
      setWrapperModal(null)
      toast(
        action === 'install'
          ? t('settings.subscription.wrapperInstallOk')
          : t('settings.subscription.wrapperUninstallOk'),
      )
      refreshSubStatus()
    } catch (e) {
      if (e instanceof ShieldApiError && e.status === 409 && e.code === 'existing_unmanaged_wrapper') {
        let files: string[] = []
        try {
          const parsed = JSON.parse(e.body) as { files?: unknown }
          if (Array.isArray(parsed.files)) {
            files = parsed.files.filter((x): x is string => typeof x === 'string')
          }
        } catch {
          // ignore malformed error body
        }
        setWrapperModal({ kind: 'overwrite', files })
        return
      }
      if (e instanceof ShieldApiError) {
        toast(wrapperErrText(e.code, e.message), 'error')
      } else {
        toast(`${t('settings.subscription.wrapperOpFail')}: ${String(e)}`, 'error')
      }
      setWrapperModal(null)
    } finally {
      setWrapperBusy(false)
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
    if (envFmt === 'orca') return JSON.stringify(subData.env_preview ?? {}, null, 2)
    return subData.snippets?.[envFmt] ?? ''
  })()

  const statusBadge = (() => {
    if (!enabled) {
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
  })()

  return (
    <Card id="subscription-channel" className="border bg-card shadow-card scroll-mt-6">
      <CardHeader className="pb-3">
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm font-semibold">
          <ShieldCheck className="h-4 w-4 text-muted-foreground" />
          <span>{t('settings.subscription.title')}</span>
          <Badge variant="outline" className="font-mono text-2xs">
            127.0.0.1:{portNum}
          </Badge>
          {statusBadge}
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t('settings.subscription.desc')}
        </p>

        {/* 总开关 */}
        <div className="flex items-center justify-between gap-3 border-b border-border px-1.5 py-2">
          <div className="flex min-w-0 items-center gap-1.5 text-[13px]">
            <span className="truncate font-medium">{t('settings.subscription.enabled')}</span>
            <Hint text={t('settings.subscription.enabledHint')} />
          </div>
          <Switch
            checked={enabled}
            disabled={saving}
            onCheckedChange={(v) => patchSub(['enabled'], v, 'set')}
            aria-label={t('settings.subscription.enabled')}
            className="scale-75"
          />
        </div>

        {/* 安全作用域与离线策略说明 */}
        <div className="rounded-lg border bg-muted/30 p-3 space-y-1 text-2xs leading-relaxed text-muted-foreground">
          <div>{t('settings.subscription.scopeNotice')}</div>
          <div>{t('settings.subscription.stopPolicyNotice')}</div>
        </div>

        {/* Profile（Google Antigravity）与 SNI 白名单 */}
        <div className="rounded-lg border bg-card p-3 space-y-3">
          <div className="flex items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex items-center gap-2 text-xs font-semibold text-foreground">
                <span>Google Antigravity (agy)</span>
                <Badge variant="outline" className="font-mono text-2xs">CCPA</Badge>
              </div>
              <p className="mt-0.5 text-2xs text-muted-foreground">
                {t('settings.subscription.profileDesc')}
              </p>
            </div>
            <Switch
              checked={Boolean(agyProfile.enabled)}
              disabled={saving || !enabled}
              onCheckedChange={(v) => patchSub(['profiles', 'antigravity', 'enabled'], v, 'set')}
              aria-label="Google Antigravity"
              className="scale-75"
            />
          </div>

          <div className="space-y-2 border-t border-border/60 pt-2.5">
            <div className="flex items-center gap-1.5 text-2xs font-medium text-muted-foreground">
              <span>{t('settings.subscription.sniHosts')}</span>
              <Hint text={t('settings.subscription.sniHostsHint')} />
            </div>
            <div className="flex flex-wrap gap-1.5">
              {hosts.map((host) => (
                <span
                  key={host}
                  className="inline-flex items-center gap-1 rounded-full border bg-muted/40 px-2.5 py-0.5 font-mono text-2xs text-foreground"
                >
                  <span>{host}</span>
                  <button
                    type="button"
                    disabled={saving || hosts.length <= 1}
                    title={t('settings.subscription.removeHost')}
                    onClick={() => patchSub(['profiles', 'antigravity', 'mitm_hosts'], [host], 'list_remove')}
                    className="rounded-full p-0.5 text-muted-foreground transition-colors hover:text-destructive-ink disabled:opacity-30"
                  >
                    <X className="h-3 w-3" />
                  </button>
                </span>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={newHost}
                onChange={(e) => setNewHost(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !saving && newHost.trim()) {
                    e.preventDefault()
                    void handleAddHost()
                  }
                }}
                placeholder={t('settings.subscription.hostPh')}
                className="h-7 max-w-xs font-mono text-xs"
              />
              <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={saving || !newHost.trim()} onClick={handleAddHost}>
                <Plus className="mr-1 h-3 w-3" />
                {t('settings.subscription.addHost')}
              </Button>
            </div>
          </div>
        </div>

        {/* 5802 出口上游 */}
        <div className="rounded-lg border bg-card p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Label className="flex items-center gap-1.5 text-xs font-semibold">
              <span>{t('settings.subscription.egressTitle')}</span>
              <Hint text={t('settings.subscription.egressHint')} />
            </Label>
            <Select
              value={uiEgressMode}
              disabled={saving}
              onValueChange={(v) => {
                if (v === 'custom') {
                  setDraftMode('custom')
                  setDraftEgressUrl(subCfg.egress_url ?? '')
                  return
                }
                setDraftMode(null)
                setDraftEgressUrl(null)
                void patchSub(['egress_mode'], v, 'set')
              }}
            >
              <SelectTrigger className="h-7 w-52 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">{t('settings.subscription.egressAuto')}</SelectItem>
                <SelectItem value="custom">{t('settings.subscription.egressCustom')}</SelectItem>
                <SelectItem value="direct">{t('settings.subscription.egressDirect')}</SelectItem>
              </SelectContent>
            </Select>
          </div>

          {uiEgressMode === 'custom' && (
            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={uiEgressUrl}
                onChange={(e) => setDraftEgressUrl(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !saving && uiEgressUrl.trim()) {
                    e.preventDefault()
                    void handleSaveCustomEgress()
                  }
                }}
                placeholder="http://127.0.0.1:7897"
                className="h-8 max-w-md font-mono text-xs"
                disabled={saving}
              />
              <Button
                size="sm"
                variant="outline"
                className="h-8 px-3 text-xs"
                disabled={saving || !uiEgressUrl.trim()}
                onClick={() => void handleSaveCustomEgress()}
              >
                {t('common.save')}
              </Button>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 text-2xs">
            <span className="text-muted-foreground">{t('settings.subscription.effectiveEgress')}:</span>
            <code className="rounded bg-muted/40 px-1.5 py-0.5 font-mono text-foreground">
              {effectiveEgress || t('settings.subscription.egressSrcDirect')}
            </code>
            <span className="text-muted-foreground">({egressSourceLabel(egressSource)})</span>
            <span className={cn('font-medium', egressReachable ? 'text-success-ink' : 'text-destructive-ink')}>
              {egressReachable ? t('settings.subscription.egressReachable') : t('settings.subscription.egressUnreachable')}
            </span>
          </div>
        </div>

        {/* Step 1: 合并根证书束 combined-ca.pem */}
        <div className="rounded-lg border bg-card p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <KeyRound className="h-3.5 w-3.5 text-muted-foreground" />
              <span className="text-xs font-semibold">{t('settings.subscription.step1Title')}</span>
              {subData?.combined_ca_exists ? (
                <Badge variant="outline" className="border-success/40 bg-success/10 text-2xs text-success-ink">
                  {t('settings.subscription.caReady')}
                </Badge>
              ) : (
                <Badge variant="outline" className="border-warning/40 bg-warning/10 text-2xs text-warning-ink">
                  {t('settings.subscription.caMissing')}
                </Badge>
              )}
            </div>
            <Button size="sm" variant="outline" className="h-7 px-2.5 text-xs" disabled={preparing} onClick={handlePrepareCa}>
              {preparing ? <Loader2 className="mr-1 h-3 w-3 animate-spin" /> : <RefreshCw className="mr-1 h-3 w-3" />}
              {t('settings.subscription.caPrepareBtn')}
            </Button>
          </div>
          <p className="text-2xs leading-relaxed text-muted-foreground">{t('settings.subscription.step1Desc')}</p>
          {subData?.combined_ca_path && (
            <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-2.5 py-1.5">
              <code className="min-w-0 flex-1 truncate font-mono text-2xs text-foreground" title={subData.combined_ca_path}>
                {subData.combined_ca_path}
              </code>
              {subData.combined_ca_sha256 && (
                <span className="shrink-0 font-mono text-2xs text-muted-foreground">
                  sha256:{subData.combined_ca_sha256.slice(0, 12)}
                </span>
              )}
              <Button
                size="2xs"
                variant="ghost"
                className="shrink-0 gap-1 px-2"
                onClick={() => void doCopy('ca_path', subData.combined_ca_path)}
              >
                {copiedKey === 'ca_path' ? <Check className="h-3 w-3 text-success-ink" /> : <Copy className="h-3 w-3" />}
                <span>{copiedKey === 'ca_path' ? t('detail.copied') : t('settings.clients.copy')}</span>
              </Button>
            </div>
          )}
        </div>

        {/* Step 2: 终端局部 CLI 封装脚本 */}
        <div className="rounded-lg border bg-card p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="h-3.5 w-3.5 text-muted-foreground" />
              <span className="text-xs font-semibold">{t('settings.subscription.step2Title')}</span>
              {cliStatus?.installed ? (
                <Badge variant="outline" className="border-success/40 bg-success/10 text-2xs text-success-ink">
                  {t('settings.subscription.wrapperInstalled')}
                </Badge>
              ) : (
                <Badge variant="outline" className="text-2xs text-muted-foreground">
                  {t('settings.subscription.wrapperNotInstalled')}
                </Badge>
              )}
              {cliStatus?.has_backup && (
                <Badge variant="outline" className="text-2xs text-muted-foreground">
                  .maskit.bak
                </Badge>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              <Button
                size="sm"
                variant="outline"
                className="h-7 px-2.5 text-xs"
                disabled={remoteMode || wrapperBusy || !cliStatus?.native_binary}
                onClick={() => setWrapperModal({ kind: 'confirm', action: 'install' })}
              >
                {cliStatus?.installed
                  ? t('settings.subscription.wrapperReinstall')
                  : t('settings.subscription.wrapperInstall')}
              </Button>
              {(cliStatus?.installed || cliStatus?.has_backup || cliStatus?.registry_recorded) && (
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 px-2.5 text-xs text-destructive-ink hover:text-destructive-ink"
                  disabled={remoteMode || wrapperBusy}
                  onClick={() => setWrapperModal({ kind: 'confirm', action: 'uninstall' })}
                >
                  <Trash2 className="mr-1 h-3 w-3" />
                  {t('settings.subscription.wrapperUninstall')}
                </Button>
              )}
            </div>
          </div>
          <p className="text-2xs leading-relaxed text-muted-foreground">{t('settings.subscription.step2Desc')}</p>

          <div className="grid gap-2 text-2xs sm:grid-cols-2">
            <div className="rounded-md border bg-muted/20 px-2.5 py-1.5">
              <div className="text-muted-foreground">{t('settings.subscription.nativeBinary')}</div>
              <div className="mt-0.5 truncate font-mono text-foreground" title={cliStatus?.native_binary || ''}>
                {cliStatus?.native_binary || t('settings.subscription.nativeNotFound')}
              </div>
            </div>
            <div className="rounded-md border bg-muted/20 px-2.5 py-1.5">
              <div className="text-muted-foreground">{t('settings.subscription.targetDir')}</div>
              <div className="mt-0.5 truncate font-mono text-foreground" title={cliStatus?.target_dir || ''}>
                {cliStatus?.target_dir || '—'}
              </div>
            </div>
          </div>

          {remoteMode && (
            <div className="text-2xs text-warning-ink">{t('settings.subscription.remoteModeNotice')}</div>
          )}
          {!remoteMode && cliStatus?.native_binary && (!cliStatus.wrapper_in_path || !cliStatus.precedes_native) && (
            <div className="rounded-md border border-warning/30 bg-warning/10 px-2.5 py-1.5 text-2xs text-warning-ink">
              {tf('settings.subscription.pathOrderWarn', { dir: cliStatus.target_dir })}
            </div>
          )}
        </div>

        {/* Step 3: Orca / 终端作用域环境变量片段 */}
        <div className="rounded-lg border bg-card p-3 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold">{t('settings.subscription.step3Title')}</span>
            <div className="flex flex-wrap items-center gap-1">
              {(
                [
                  ['orca', 'Orca JSON'],
                  ['powershell', 'PowerShell'],
                  ['cmd', 'CMD'],
                  ['bash', 'Git Bash / Zsh'],
                ] as [EnvFormat, string][]
              ).map(([k, label]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setEnvFmt(k)}
                  className={cn(
                    'rounded-md border px-2 py-0.5 text-2xs font-medium transition-colors',
                    envFmt === k
                      ? 'border-primary/40 bg-primary/10 text-foreground'
                      : 'border-border bg-muted/20 text-muted-foreground hover:text-foreground',
                  )}
                >
                  {label}
                </button>
              ))}
              <Button
                size="2xs"
                variant="outline"
                className="ml-1 gap-1 px-2"
                disabled={!envBlockText}
                onClick={() => void doCopy(`env:${envFmt}`, envBlockText)}
              >
                {copiedKey === `env:${envFmt}` ? <Check className="h-3 w-3 text-success-ink" /> : <Copy className="h-3 w-3" />}
                <span>{copiedKey === `env:${envFmt}` ? t('detail.copied') : t('settings.clients.copy')}</span>
              </Button>
            </div>
          </div>
          <p className="text-2xs leading-relaxed text-muted-foreground">{t('settings.subscription.step3Desc')}</p>
          {subData && !subData.combined_ca_exists && (
            <div className="flex items-center gap-1.5 rounded-md border border-warning/30 bg-warning/10 px-2.5 py-1.5 text-2xs text-warning-ink">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
              <span>{t('settings.subscription.step3CaMissingWarn')}</span>
            </div>
          )}
          <pre className="max-h-44 overflow-auto rounded-md border bg-muted/30 p-2.5 font-mono text-2xs leading-relaxed text-foreground">
            {envBlockText || '—'}
          </pre>
        </div>
      </CardContent>

      {/* 二次确认弹窗：封装安装/卸载 & 未托管脚本覆盖 */}
      <Dialog open={wrapperModal !== null} onOpenChange={(v) => !v && !wrapperBusy && setWrapperModal(null)}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-sm font-semibold">
              {wrapperModal?.kind === 'overwrite' && <AlertTriangle className="h-4 w-4 text-warning-ink" />}
              <span>
                {wrapperModal?.kind === 'overwrite'
                  ? t('settings.subscription.overwriteTitle')
                  : wrapperModal?.action === 'uninstall'
                    ? t('settings.subscription.confirmUninstallTitle')
                    : t('settings.subscription.confirmInstallTitle')}
              </span>
            </DialogTitle>
            <DialogDescription className="pt-2 text-xs leading-relaxed text-muted-foreground">
              {wrapperModal?.kind === 'overwrite'
                ? t('settings.subscription.overwriteDesc')
                : wrapperModal?.action === 'uninstall'
                  ? t('settings.subscription.confirmUninstallDesc')
                  : t('settings.subscription.confirmInstallDesc')}
            </DialogDescription>
          </DialogHeader>

          {wrapperModal?.kind === 'overwrite' && wrapperModal.files.length > 0 && (
            <div className="max-h-32 overflow-auto rounded-md border bg-muted/30 p-2 font-mono text-2xs text-foreground space-y-1">
              {wrapperModal.files.map((f) => (
                <div key={f} className="truncate" title={f}>{f}</div>
              ))}
            </div>
          )}

          <DialogFooter className="gap-2 sm:gap-0">
            <Button variant="outline" size="sm" disabled={wrapperBusy} onClick={() => setWrapperModal(null)}>
              {t('common.cancel')}
            </Button>
            {wrapperModal?.kind === 'overwrite' ? (
              <Button
                size="sm"
                disabled={wrapperBusy}
                onClick={() => void runWrapperAction('install', true)}
              >
                {wrapperBusy && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
                {t('settings.subscription.overwriteConfirmBtn')}
              </Button>
            ) : (
              <Button
                size="sm"
                variant={wrapperModal?.action === 'uninstall' ? 'destructive' : 'default'}
                disabled={wrapperBusy}
                onClick={() => wrapperModal && void runWrapperAction(wrapperModal.action, false)}
              >
                {wrapperBusy && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
                {wrapperModal?.action === 'uninstall'
                  ? t('settings.subscription.wrapperUninstall')
                  : t('settings.subscription.wrapperInstall')}
              </Button>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  )
}

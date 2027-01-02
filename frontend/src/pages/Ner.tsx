/**
 * 语义实体识别（NER）独立页：
 * - 总开关与运行状态（缺模型 / 缺依赖 / 已就绪）
 * - 识别后端卡片列表（注册表驱动，新增后端只改 ner_engine.NER_BACKENDS）
 * - 按需下载模型（没有模型时不允许开启，先弹窗引导下载并展示进度）
 * - 运行参数（单请求预算 / 严格模式）
 * - 运行诊断（降级原因计数 / 缓存命中率 / 治理器实际生效值）
 *
 * 为什么独立成页：原先这些控件全塞在「高级设置 → 代理行为」的三列卡片里
 * （约 160 行条件渲染、Select + 下载按钮 + 预算输入挤在 1/3 宽度内）。
 * 后端数量按注册表扩展后，设置页那张卡已承载不了「多后端对比与切换」这件事。
 */
import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, CheckCircle2, Download, Layers, Sparkles } from 'lucide-react'

import { getStatus } from '@/api/proxy'
import { getConfig, saveConfig, installNerBackend } from '@/api/settings'
import type { ShieldConfig } from '@/types/api'
import { PageHeader } from '@/components/patterns/PageHeader'
import { Section } from '@/components/patterns/Section'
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
import { Switch } from '@/components/ui/switch'
import { Hint } from '@/components/common/Hint'
import { useI18n } from '@/lib/i18n'
import { useVisibility } from '@/lib/useVisibility'
import { toast } from '@/lib/toast'
import { cn } from '@/lib/utils'

/**
 * 降级原因 → i18n 键。键名必须与 `engine/ner_engine.py` / `transparent.py` 的
 * `_warn_once` / `record_skip` 调用点逐字一致；未登记的键回退到原始键名，
 * 宁可粗糙也不能让降级在界面上消失。
 */
const NER_SKIP_ITEMS: { key: string; labelKey: string }[] = [
  { key: 'too_long', labelKey: 'settings.sw.nerSkipTooLong' },
  { key: 'budget_exhausted', labelKey: 'settings.sw.nerSkipBudget' },
  { key: 'cancelled', labelKey: 'settings.sw.nerSkipCancelled' },
  { key: 'infer_failed', labelKey: 'settings.sw.nerSkipInfer' },
  { key: 'deadline', labelKey: 'settings.sw.nerSkipDeadline' },
  { key: 'model_unavailable', labelKey: 'settings.sw.nerSkipModelUnavailable' },
  { key: 'init_failed', labelKey: 'settings.sw.nerSkipInit' },
  { key: 'model_missing', labelKey: 'settings.sw.nerSkipModelMissing' },
  { key: 'om_compose', labelKey: 'settings.sw.nerSkipCompose' },
  { key: 'runtime', labelKey: 'settings.sw.nerSkipRuntime' },
  { key: 'global_throttled', labelKey: 'settings.sw.nerSkipGlobalThrottled' },
  { key: 'rpc_unavailable', labelKey: 'settings.sw.nerSkipRpcUnavailable' },
  { key: 'sem_timeout', labelKey: 'settings.sw.nerSkipSemTimeout' },
  { key: 'signed_blocks_skipped', labelKey: 'settings.sw.nerSkipSignedBlocks' },
  { key: 'known_scan', labelKey: 'settings.sw.nerSkipKnownScan' },
  { key: 'zh_names', labelKey: 'settings.sw.nerSkipZhNames' },
  { key: 'zh_names_truncated', labelKey: 'settings.sw.nerSkipZhNamesTruncated' },
  { key: 'short_name_no_context', labelKey: 'settings.sw.nerSkipShortName' },
  { key: 'short_org_no_context', labelKey: 'settings.sw.nerSkipShortOrg' },
]

export default function NerPage() {
  const { lang, t, tf } = useI18n()
  const queryClient = useQueryClient()
  const { hidden } = useVisibility()
  const [busyKey, setBusyKey] = useState('')
  const [downloadTarget, setDownloadTarget] = useState('')
  const [enableAfterInstall, setEnableAfterInstall] = useState(false)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [startingInstall, setStartingInstall] = useState(false)
  const [installError, setInstallError] = useState('')
  const observedActiveRef = useRef(false)

  const { data: cfg } = useQuery({
    queryKey: ['config'],
    queryFn: getConfig,
    refetchInterval: hidden ? false : 120000,
  })
  const { data: status } = useQuery({
    queryKey: ['proxyStatus'],
    queryFn: getStatus,
    refetchInterval: (query) => {
      if (hidden) return false
      // 模型按需下载期间加快轮询（1s）以展示进度，平时保持 10s。
      const st = query.state.data
      return st?.ner?.install?.active ? 1000 : 10000
    },
  })

  const enabled = !!cfg?.ner_enabled
  const ner = status?.ner
  const backends = ner?.backends ?? []
  // 后端展示字段：中文为底色，英文优先取注册表里的 `*_en`，缺省回退中文
  const localize = (zh?: string, en?: string) => (lang === 'en' ? (en || zh || '') : (zh || en || ''))
  const backendName = (b: { id: string; name: string; name_en?: string }) => localize(b.name, b.name_en) || b.id
  const requested = cfg?.ner_backend || ner?.requested_backend || 'builtin'
  const active = ner?.backend || requested
  const fallback = ner?.backend_fallback || ''
  const install = ner?.install
  const installActive = !!install?.active
  const activeInstallBackend = installActive ? (install?.backend || '') : ''
  const installPct = (() => {
    if (!install || !install.active) return null
    if (!install.total || install.total <= 0) return null
    return Math.max(0, Math.min(100, Math.round((install.bytes / install.total) * 100)))
  })()
  // 引擎保留最近一次安装结果（含失败原因）；刷新/重进页面后也要把原因显示出来，
  // 不能只认「本页观察到 active→终态」的那一次跳变，否则失败原因会静默消失。
  const lastInstallFailed = !!install && !install.active && install.ok === false
  const lastFailedBackend = lastInstallFailed ? (install?.backend || '') : ''
  const shownInstallError = startingInstall
    ? ''
    : (installError || (lastInstallFailed && (!downloadTarget || lastFailedBackend === downloadTarget)
      ? (install?.error || '')
      : ''))
  // 手动安装指引用：优先当前弹窗目标，其次上次失败的/正在用的后端。
  const manualBackend = backends.find((b) => b.id === (downloadTarget || lastFailedBackend || active))

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ['config'] })
    queryClient.invalidateQueries({ queryKey: ['proxyStatus'] })
  }

  /** 保存单个配置项；与设置页同语义：warnings 必须展示，成功提示统一。 */
  const save = async (patch: Partial<ShieldConfig>, key: string, msg?: string) => {
    if (busyKey) return
    setBusyKey(key)
    try {
      const r = await saveConfig(patch)
      if (!r.ok) {
        toast(r.error || t('settings.toast.saveFailed'), 'error')
        return
      }
      if (r.warnings?.length) r.warnings.forEach((w) => toast(w, 'error'))
      if (r.config) queryClient.setQueryData(['config'], r.config)
      refresh()
      toast(msg || t('settings.toast.saved'))
    } catch (e) {
      toast(`${t('settings.toast.saveFailed')}：${String(e)}`, 'error')
    } finally {
      setBusyKey('')
    }
  }

  /** 启动后台下载（接口返回 202；进度由 /api/status 的 ner.install 轮询）。 */
  const startInstall = async (backend: string, enableAfter: boolean) => {
    if (startingInstall || installActive) return
    setStartingInstall(true)
    setInstallError('')
    try {
      const res = await installNerBackend(backend)
      if (!res.ok) throw new Error(res.error || 'unknown error')
      const st = res.install || res.status
      if (st?.active) {
        observedActiveRef.current = true
        setDownloadTarget(backend)
        if (enableAfter) setEnableAfterInstall(true)
        toast(t('ner.backends.installStarted'), 'default')
      }
      refresh()
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      setInstallError(msg)
      toast(tf('ner.download.toastFailed', { error: msg }), 'error')
    } finally {
      setStartingInstall(false)
    }
  }

  // 下载完成/失败的处理：主动观察过 active=true 之后，转入终态只处理一次。
  useEffect(() => {
    if (!install) return
    if (install.active) {
      observedActiveRef.current = true
      return
    }
    if (!observedActiveRef.current || install.ok == null) return
    observedActiveRef.current = false
    if (install.ok) {
      setInstallError('')
      if (enableAfterInstall) {
        setEnableAfterInstall(false)
        setDialogOpen(false)
        setDownloadTarget('')
        void save({ ner_enabled: true }, 'ner-enabled', t('ner.download.toastDone'))
      } else {
        toast(t('ner.backends.installDone'), 'success')
        refresh()
      }
    } else {
      const err = install.error || 'unknown error'
      setInstallError(err)
      toast(tf('ner.backends.installFailed', { error: err }), 'error')
    }
    // 只在安装状态进入终态时触发；save/refresh 每次渲染新建，不纳入依赖避免重复执行
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [install?.active, install?.ok, install?.finished_at])

  /** 开启开关前检查当前后端模型是否已安装；未安装先弹窗引导下载。 */
  const handleToggle = (next: boolean) => {
    if (!next) {
      void save({ ner_enabled: false }, 'ner-enabled')
      return
    }
    const target = backends.find((b) => b.id === active)
    // 后端列表尚未加载完成时不放行，避免绕过「未安装必须先下载」的校验。
    if (!target) return
    if (!target.installed) {
      setDownloadTarget(target.id)
      setEnableAfterInstall(true)
      setInstallError('')
      setDialogOpen(true)
      return
    }
    void save({ ner_enabled: true }, 'ner-enabled')
  }

  // 状态徽章：关闭 / 不可用（带原因）/ 就绪（首次请求时加载）/ 运行中
  const stateBadge = (() => {
    if (!enabled) {
      return { cls: 'border-border bg-muted/40 text-muted-foreground', label: t('ner.status.disabled') }
    }
    if (!ner?.available) {
      return { cls: 'border-warning/40 bg-warning/10 text-warning-ink', label: t('ner.status.unavailable') }
    }
    if (!ner.initialized) {
      return { cls: 'border-border bg-muted/40 text-muted-foreground', label: t('ner.status.idle') }
    }
    return { cls: 'border-success/40 bg-success/10 text-success-ink', label: t('ner.status.ready') }
  })()

  const skips = ner?.skips || {}
  const skipParts = Object.keys(skips)
    .filter((k) => Number(skips[k] || 0) > 0)
    .map((k) => {
      const labelKey = NER_SKIP_ITEMS.find((it) => it.key === k)?.labelKey
      const label = (labelKey && t(labelKey)) || k
      return tf('settings.sw.nerSkipItem', { label, n: Number(skips[k]) })
    })

  const cache = ner?.cache || {}
  const hitRate = cache.hit_rate == null ? null : Math.round(Number(cache.hit_rate) * 100)

  const dialogInstalling = installActive && install?.backend === downloadTarget
  const anotherInstalling = installActive && !dialogInstalling
  const phaseText = (() => {
    if (!install) return t('ner.download.preparing')
    if (install.phase === 'verify') return t('ner.download.verify')
    if (install.phase === 'extract') return t('ner.download.extract')
    if (install.phase === 'replace') return t('ner.download.replace')
    if (install.total > 0 && installPct != null) {
      return tf('ner.download.progress', {
        pct: String(installPct),
        mb: (install.bytes / 1048576).toFixed(1),
        total: (install.total / 1048576).toFixed(0),
      })
    }
    return tf('ner.download.progressUnknown', { mb: (install.bytes / 1048576).toFixed(1) })
  })()

  return (
    <div className="space-y-5">
      <PageHeader
        title={t('nav.ner')}
        subtitle={t('ner.subtitle')}
        actions={
          <div className="flex items-center gap-2">
            <Badge variant="outline" className={cn('rounded-full px-2.5 text-2xs', stateBadge.cls)}>
              {stateBadge.label}
            </Badge>
            <Label htmlFor="ner-enabled" className="text-xs text-muted-foreground">
              {t('ner.enable')}
            </Label>
            <Switch
              id="ner-enabled"
              checked={enabled}
              disabled={!!busyKey}
              onCheckedChange={(v) => handleToggle(v)}
            />
          </div>
        }
      />

      {/* 开启但不可用时必须给出原因：否则用户只看到「开了没效果」 */}
      {enabled && ner && !ner.available && (
        <div className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning-ink">
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <span>{tf('settings.sw.nerUnavailable', { reason: ner.reason || '—' })}</span>
        </div>
      )}

      <Section
        title={t('ner.backends.title')}
        icon={Layers}
        hint={t('ner.backends.hint')}
        desc={enabled ? tf('ner.backends.descEnabled', { name: (() => { const b = backends.find((x) => x.id === active); return b ? backendName(b) : active })() }) : t('ner.backends.descDisabled')}
      >
        {backends.length === 0 ? (
          <p className="text-xs text-muted-foreground">{t('settings.sw.nerBackendLoading')}</p>
        ) : (
          <div className="grid gap-3 md:grid-cols-2">
            {backends.map((b) => {
              const isActive = b.id === active
              const isRequested = b.id === requested
              const busy = activeInstallBackend === b.id
              const startingThis = startingInstall && downloadTarget === b.id
              return (
                <div
                  key={b.id}
                  className={cn(
                    'flex flex-col gap-2 rounded-lg border p-3.5 transition-colors',
                    isActive ? 'border-success/40 bg-success/5' : 'border-border bg-muted/20',
                  )}
                >
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="text-sm font-medium text-foreground">{backendName(b)}</span>
                    {b.recommended && (
                      <Badge variant="outline" className="rounded-full border-primary/40 bg-primary/10 px-2 text-2xs text-primary-ink">
                        {t('ner.backends.recommended')}
                      </Badge>
                    )}
                    {isActive && (
                      <Badge variant="outline" className="rounded-full border-success/40 bg-success/10 px-2 text-2xs text-success-ink">
                        {t('ner.backends.inUse')}
                      </Badge>
                    )}
                    {!b.installed && (
                      <Badge variant="outline" className="rounded-full border-warning/40 bg-warning/10 px-2 text-2xs text-warning-ink">
                        {t('settings.sw.nerBackendMissing')}
                      </Badge>
                    )}
                  </div>
                  {localize(b.desc, b.desc_en) && <p className="text-xs text-muted-foreground">{localize(b.desc, b.desc_en)}</p>}
                  <dl className="grid grid-cols-2 gap-x-3 gap-y-1 text-2xs text-muted-foreground">
                    {localize(b.languages, b.languages_en) && (
                      <div className="flex gap-1">
                        <dt>{t('ner.backends.languages')}</dt>
                        <dd className="text-foreground/80">{localize(b.languages, b.languages_en)}</dd>
                      </div>
                    )}
                    {b.size && (
                      <div className="flex gap-1">
                        <dt>{t('ner.backends.size')}</dt>
                        <dd className="text-foreground/80">{b.size}</dd>
                      </div>
                    )}
                  </dl>
                  <p className="truncate font-mono text-2xs text-muted-foreground" title={b.dir || ''}>
                    {b.dir}
                  </p>
                  {busy && (
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn('h-full rounded-full bg-primary transition-all', installPct == null && 'w-1/3 animate-pulse')}
                        style={installPct == null ? undefined : { width: `${installPct}%` }}
                      />
                    </div>
                  )}
                  <div className="mt-auto flex flex-wrap items-center gap-2 pt-1">
                    <Button
                      size="sm"
                      variant={isRequested ? 'secondary' : 'default'}
                      disabled={isActive || !b.installed || !!busyKey || installActive}
                      onClick={() => void save({ ner_backend: b.id as 'builtin' | 'astrlink' }, `use-${b.id}`)}
                    >
                      {isActive ? t('ner.backends.active') : t('ner.backends.use')}
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={installActive || startingInstall}
                      loading={busy || startingThis}
                      onClick={() => {
                        setInstallError('')
                        setDownloadTarget(b.id)
                        setEnableAfterInstall(false)
                        void startInstall(b.id, false)
                      }}
                    >
                      {!(busy || startingThis) && <Download className="h-3.5 w-3.5" />}
                      {busy
                        ? (installPct != null
                          ? tf('ner.backends.downloading', { pct: String(installPct) })
                          : t('settings.sw.nerBackendInstalling'))
                        : t('settings.sw.nerBackendDownload')}
                    </Button>
                  </div>
                </div>
              )
            })}
          </div>
        )}
        {fallback && <p className="text-2xs leading-snug text-warning-ink">{fallback}</p>}
      </Section>

      <Section title={t('ner.runtime.title')} icon={Sparkles} hint={t('ner.runtime.hint')}>
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <Label className="flex items-center gap-1 text-xs">
              {t('settings.sw.nerBudget')}
              <Hint text={t('settings.sw.nerBudgetTooltip')} />
            </Label>
            <Input
              type="number"
              min={1}
              max={120}
              step={1}
              className="h-8 w-24 text-xs"
              // key 与设置页同因：defaultValue 只在挂载时生效，首帧 cfg 为 undefined 时会被兜底值粘住
              key={`nerbudget-${String((cfg as Record<string, unknown> | undefined)?.ner_req_budget_s ?? 10)}`}
              defaultValue={String((cfg as Record<string, unknown> | undefined)?.ner_req_budget_s ?? 10)}
              onBlur={(e) => {
                const raw = e.target.value.trim()
                const parsed = Number(raw)
                const current = Number((cfg as Record<string, unknown> | undefined)?.ner_req_budget_s ?? 10)
                if (raw === '' || !Number.isFinite(parsed) || parsed <= 0) {
                  e.target.value = String(current)
                  toast(t('settings.toast.nerBudgetInvalid'), 'error')
                  return
                }
                const v = Math.min(120, Math.max(1, Math.round(parsed)))
                e.target.value = String(v)
                if (v !== current) void save({ ner_req_budget_s: v }, 'ner-budget', t('settings.toast.nerBudgetUpdated'))
              }}
            />
            <span className="text-2xs text-muted-foreground">
              {ner?.budget_env_override
                ? tf('settings.sw.nerBudgetEnvFixed', { s: String(ner?.req_budget_s ?? '') })
                : t('settings.sw.nerBudgetHint')}
            </span>
          </div>

          <label className="flex cursor-pointer items-center justify-between gap-2 rounded-md border-b border-border px-1.5 py-2.5 transition-colors last:border-0 hover:bg-muted/60">
            <span className="flex min-w-0 items-center gap-1.5 text-body">
              <span className="truncate">{t('settings.sw.nerRequireComplete')}</span>
              <Hint text={t('settings.sw.nerRequireCompleteDesc')} />
            </span>
            <Switch
              checked={!!cfg?.ner_require_complete}
              disabled={!enabled || !!busyKey}
              onCheckedChange={(v) => void save({ ner_require_complete: v }, 'ner-require-complete')}
              className="shrink-0"
            />
          </label>
          {!!cfg?.ner_require_complete && (
            <p className="text-2xs leading-snug text-warning-ink">{t('settings.sw.nerRequireCompleteLongSession')}</p>
          )}

          {/* 自定义姓名字段标签词。原先在设置页的语义识别区块里；该区块整体搬到本页后
              （远端 0.23.5），这个输入框必须跟着搬，否则配置项没有入口。 */}
          {enabled && (
            <div className="pt-1">
              <Label className="flex items-center gap-1 text-xs">
                {t('settings.sw.nerContextWords')}
                <Hint text={t('settings.sw.nerContextWordsTooltip')} />
              </Label>
              <Input
                className="mt-1 h-8 text-xs"
                key={`nerctx-${JSON.stringify(cfg?.ner_context_words ?? [])}`}
                defaultValue={(cfg?.ner_context_words ?? []).join('，')}
                disabled={!!busyKey}
                onBlur={(e) => {
                  const rawTokens = e.target.value
                    .split(/[,，;；\s]+/)
                    .map((w) => w.trim())
                    .filter(Boolean)
                  const words: string[] = []
                  let ignored = 0
                  for (const tok of rawTokens) {
                    if (!/^[A-Za-z\u4e00-\u9fff]{1,12}$/.test(tok)) {
                      ignored += 1
                      continue
                    }
                    if (!words.includes(tok) && words.length < 200) {
                      words.push(tok)
                    }
                  }
                  e.target.value = words.join('，')
                  if (ignored > 0) {
                    toast(tf('settings.toast.nerContextFiltered', { n: String(ignored) }), 'default')
                  }
                  const current = cfg?.ner_context_words ?? []
                  if (JSON.stringify(words) !== JSON.stringify(current)) {
                    void save({ ner_context_words: words }, 'ner-context-words', t('settings.toast.nerContextUpdated'))
                  }
                }}
              />
            </div>
          )}

          {ner?.governor?.budget_ms_per_s != null && (
            <p className="text-2xs leading-snug text-muted-foreground">
              {tf('settings.sw.nerGovernorLine', {
                cores: String(ner.governor?.cpu_cores ?? '—'),
                conc: String(ner.governor?.concurrency ?? '—'),
                threads: String(ner.governor?.cpu_threads ?? '—'),
                budget: String(ner.governor?.budget_ms_per_s ?? '—'),
              })}
            </p>
          )}
        </div>
      </Section>

      <Section title={t('ner.diagnostics.title')} icon={CheckCircle2} hint={t('ner.diagnostics.hint')}>
        <div className="space-y-2 text-xs">
          <p className="text-muted-foreground">
            {cache.hit == null && cache.miss == null
              ? t('ner.diagnostics.cacheEmpty')
              : tf('ner.diagnostics.cacheLine', {
                hit: String(cache.hit ?? 0),
                miss: String(cache.miss ?? 0),
                rate: hitRate == null ? '—' : `${hitRate}%`,
              })}
          </p>
          {skipParts.length > 0 ? (
            <p className="leading-snug text-warning-ink">
              {tf('settings.sw.nerSkips', { detail: skipParts.join(' / ') })}
            </p>
          ) : (
            <p className="text-muted-foreground">{t('ner.diagnostics.noSkips')}</p>
          )}
        </div>
      </Section>

      {/* 没下载模型就不允许开启：先弹窗确认下载（约 77MB），完成后自动开启 */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Download className="h-4 w-4" />
              {t('ner.download.title')}
            </DialogTitle>
            <DialogDescription>
              {downloadTarget === 'builtin' ? t('ner.download.desc') : t('ner.download.descAstr')}
            </DialogDescription>
          </DialogHeader>
          {dialogInstalling ? (
            <div className="space-y-2 rounded-md border border-border bg-muted/20 p-3">
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="text-foreground/90">{phaseText}</span>
                {installPct != null && <span className="font-mono text-muted-foreground">{installPct}%</span>}
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-muted">
                <div
                  className={cn('h-full rounded-full bg-primary transition-all', installPct == null && 'w-1/3 animate-pulse')}
                  style={installPct == null ? undefined : { width: `${installPct}%` }}
                />
              </div>
              <p className="text-2xs leading-snug text-muted-foreground">{t('ner.download.backgroundHint')}</p>
            </div>
          ) : shownInstallError ? (
            <div className="space-y-2">
              <div className="flex items-start gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span className="break-all">{tf('ner.download.failed', { error: shownInstallError })}</span>
              </div>
              {manualBackend && (manualBackend.download_files?.length ?? 0) > 0 && (
                <details className="rounded-md border border-border bg-muted/20 px-3 py-2 text-2xs text-muted-foreground">
                  <summary className="cursor-pointer select-none text-xs font-medium text-foreground/80">
                    {t('ner.download.manualTitle')}
                  </summary>
                  <div className="mt-2 space-y-2 leading-snug">
                    <p>{t('ner.download.manualIntro')}</p>
                    <div>
                      <p className="text-foreground/80">{t('ner.download.manualFiles')}</p>
                      <ul className="mt-1 space-y-1.5">
                        {(manualBackend.download_files ?? []).map((f) => (
                          <li key={f.name} className="break-all">
                            <a className="text-primary underline underline-offset-2" href={f.url} target="_blank" rel="noreferrer">
                              {f.name || f.url}
                            </a>
                            {f.size > 0 && (
                              <span className="ml-1 text-muted-foreground">({(f.size / 1048576).toFixed(1)} MB)</span>
                            )}
                            {f.sha256 && (
                              <span className="block font-mono text-2xs text-muted-foreground/90">
                                {tf('ner.download.manualSha', { sha: f.sha256 })}
                              </span>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                    <div>
                      <p className="text-foreground/80">
                        {manualBackend.download_kind === 'zip' ? t('ner.download.manualExtract') : t('ner.download.manualPlace')}
                      </p>
                      <p className="mt-1 break-all rounded bg-background/60 px-2 py-1 font-mono text-2xs text-foreground/90">
                        {manualBackend.dir}
                      </p>
                    </div>
                    <p>{tf('ner.download.manualFilesHint', { files: (manualBackend.files ?? []).join(', ') })}</p>
                    <p>{t('ner.download.manualDone')}</p>
                  </div>
                </details>
              )}
            </div>
          ) : anotherInstalling ? (
            <p className="text-xs text-warning-ink">{t('ner.download.anotherRunning')}</p>
          ) : (
            <p className="text-2xs text-muted-foreground">{t('ner.download.needBeforeEnable')}</p>
          )}
          <DialogFooter>
            {dialogInstalling ? (
              <Button variant="outline" size="sm" onClick={() => setDialogOpen(false)}>
                {t('ner.download.later')}
              </Button>
            ) : (
              <>
                <Button variant="outline" size="sm" onClick={() => setDialogOpen(false)}>
                  {t('ner.download.cancel')}
                </Button>
                <Button
                  size="sm"
                  disabled={startingInstall || anotherInstalling || !downloadTarget}
                  loading={startingInstall}
                  onClick={() => void startInstall(downloadTarget, enableAfterInstall)}
                >
                  {!startingInstall && <Download className="h-3.5 w-3.5" />}
                  {shownInstallError ? t('ner.download.retry') : t('ner.download.confirm')}
                </Button>
              </>
            )}
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}

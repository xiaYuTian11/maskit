/**
 * 关于 / 在线更新卡片。
 *
 * 交互原则：
 * - 检查失败（断网、服务器挂）不弹错误框打断人，只在卡片内显示一行灰字。
 *   更新是锦上添花，不该让它变成打扰。
 * - 下载期间必须有进度：45MB 的包在慢网上要几分钟，没反馈用户会以为卡死然后强杀，
 *   而强杀正好发生在 NSIS 替换文件的窗口期就会把安装装坏。
 * - 版本号从引擎 /api/status 取真实值，不写死在前端（写死必然和实际产物脱节）。
 */
import { useEffect, useRef, useState } from 'react'
import { Download, RefreshCw, CheckCircle2, Loader2, Shield, Terminal, ExternalLink, AlertTriangle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { toast } from '@/lib/toast'
import { useI18n } from '@/lib/i18n'
import { isTauri } from '@/lib/shield-fetch'
import { cn } from '@/lib/utils'
import { checkUpdate, getShellVersion, installUpdate, onUpdateProgress, type UpdateCheck } from '@/lib/tauri'
import { Logo } from '@/components/brand/Logo'
import dayjs from 'dayjs'

function fmtMB(n: number): string {
  return (n / 1024 / 1024).toFixed(1) + ' MB'
}

export function AboutUpdateCard({ version, dataRoot, running, autoInstall, updateSource, includeBeta, onSaveUpdateSource, onSaveIncludeBeta }: { version?: string; dataRoot?: string; running?: boolean; autoInstall?: boolean; updateSource?: string; includeBeta?: boolean; onSaveUpdateSource?: (v: string) => void; onSaveIncludeBeta?: (v: boolean) => Promise<boolean> }) {
  const { t, tf } = useI18n()
  // 引擎版本（面板 /api/status）取不到时兜底显示客户端（壳）版本，并标出来源——
  // 否则用户报障发来的截图里只有一个数字，无法区分它是引擎还是壳。
  const [shellVersion, setShellVersion] = useState('')
  useEffect(() => {
    getShellVersion().then(setShellVersion)
  }, [])
  const shownVersion = version || shellVersion
  const versionFromShell = !version && !!shellVersion
  const [checking, setChecking] = useState(false)
  const [result, setResult] = useState<UpdateCheck | null>(null)
  // 检查请求的代次：切 Beta 开关或重复点检查时，旧请求可能更晚返回，
  // 把已经作废的结果写回卡片（用户看到的是上一个通道的版本）。
  // 用代次而不是布尔取消标记，是因为两次请求可能同时在途。
  const checkSeqRef = useRef(0)
  // 用户看到的 Beta 通道意图：以父组件配置为初值，本地即时切换以便立刻清旧结果。
  const [betaDraft, setBetaDraft] = useState<boolean>(!!includeBeta)
  // 开关状态始终跟随「已落盘配置」：保存失败会回滚本地 draft，外部（另一个标签页
  // 或重新拉取）改了配置也会回流覆盖，避免开关长期偏离真实值。保存进行中不回流，
  // 否则父组件旧值会在请求返回前把用户刚点的位置弹回去。
  const [savingBeta, setSavingBeta] = useState(false)
  // 刚保存成功、但父组件的配置还没回流时，prop 仍是旧值。若这时让 effect 覆盖
  // draft，开关会先跳到用户点的位置、再被弹回旧值、等配置回来才又跳过去（闪烁且
  // 看起来像保存失败）。所以记下「已保存但尚未回流」的值，只有 prop 追上它才清空。
  const pendingBetaRef = useRef<boolean | null>(null)
  useEffect(() => {
    if (savingBeta) return
    if (pendingBetaRef.current !== null) {
      if (!!includeBeta === pendingBetaRef.current) pendingBetaRef.current = null
      return
    }
    setBetaDraft(!!includeBeta)
  }, [includeBeta, savingBeta])
  const [installing, setInstalling] = useState(false)
  const [progress, setProgress] = useState<{ got: number; total: number | null } | null>(null)
  // 更新检查源的本地草稿：边打字边保存会把半截 URL 写进配置，所以只在点「保存」时提交。
  // srcTouched 防止保存后配置回流把用户正在编辑的内容覆盖掉。
  const [srcDraft, setSrcDraft] = useState('')
  const srcTouched = useRef(false)
  const unlistenRef = useRef<(() => void) | null>(null)
  // 自动安装的延迟 timer：组件卸载或再次触发时必须清理，否则旧 timer 在卸载后
  // 仍会拉起下载流程
  const installTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null)
  const autoInstallStarted = useRef(false)

  useEffect(() => {
    if (!srcTouched.current) setSrcDraft(updateSource || '')
  }, [updateSource])

  useEffect(() => {
    return () => {
      if (installTimerRef.current) clearTimeout(installTimerRef.current)
      unlistenRef.current?.()
    }
  }, [])

  // 顶栏点「更新到 vX」时带 autoInstall=true 跳进来：自动检查 + 发现有新版即开始下载。
  // 只对这次「带 install=1 的进入」生效：后续手动检查、切通道都不再自动安装，
  // 否则用户关掉 Beta 顺手查一下，就会被装上一个自己没确认过的版本。
  useEffect(() => {
    if (!autoInstall || autoInstallStarted.current) return
    autoInstallStarted.current = true
    ;(async () => { await doCheck({ allowAutoInstall: true }) })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoInstall])

  const doCheck = async (opts?: { beta?: boolean; allowAutoInstall?: boolean }) => {
    const beta = opts?.beta ?? betaDraft
    const seq = ++checkSeqRef.current
    setChecking(true)
    setResult(null)
    try {
      const r = await checkUpdate(version, beta)
      // 作废的响应（期间切了通道 / 又点了一次检查）不得写回，否则会出现
      // 「Beta 已关闭但卡片仍显示预发布版本」这种互相矛盾的界面。
      if (seq !== checkSeqRef.current) return
      setResult(r)
      if (r.ok && !r.has_update) toast(t('about.upToDate'))
      if (r.ok && r.has_update && opts?.allowAutoInstall && isTauri()) {
        installTimerRef.current = setTimeout(() => doInstall(r), 300)
      }
      // r.ok === false 只在卡片里显示，不弹 toast：网络不好不是用户的错
    } catch (e) {
      if (seq !== checkSeqRef.current) return
      setResult({ ok: false, has_update: false, error: String(e) })
    } finally {
      if (seq === checkSeqRef.current) setChecking(false)
    }
  }

  /**
   * 切换 Beta 通道：先落盘，成功后才按新通道重查。
   *
   * 两个坑必须一起堵：
   *  1. 乐观切换 + 保存失败 → 开关停在用户点的位置，而配置里还是旧值，
   *     此后每次检查都按错误通道走，直到下次进设置页才被配置回流纠正。
   *     所以失败时**回滚 draft** 并明确提示，且不发检查请求。
   *  2. 切换时必须作废在途检查并清掉旧结果与自动安装 timer：否则关闭 Beta 后
   *     卡片仍留着上一次的预发布版本和「下载并安装」按钮，或旧 timer 直接把
   *     Beta 包装上——都与刚保存的偏好相反。
   */
  const toggleBeta = async (next: boolean) => {
    if (savingBeta) return
    const prev = betaDraft
    setBetaDraft(next)
    checkSeqRef.current += 1
    setChecking(false)
    setResult(null)
    if (installTimerRef.current) {
      clearTimeout(installTimerRef.current)
      installTimerRef.current = null
    }
    if (!onSaveIncludeBeta) {
      void doCheck({ beta: next })
      return
    }
    setSavingBeta(true)
    let ok = false
    try {
      ok = await onSaveIncludeBeta(next)
    } catch {
      ok = false
    } finally {
      setSavingBeta(false)
    }
    if (!ok) {
      pendingBetaRef.current = null
      setBetaDraft(prev)
      toast(t('about.betaSaveFail'), 'error')
      return
    }
    pendingBetaRef.current = next
    void doCheck({ beta: next })
  }

  const doInstall = async (target?: UpdateCheck | null) => {
    const want = target ?? result
    setInstalling(true)
    setProgress({ got: 0, total: null })
    try {
      // 失败后再次点安装（未卸载组件）时先解绑旧监听：直接覆盖会让旧 unlisten
      // 永远丢失，产生重复进度回调与泄漏
      unlistenRef.current?.()
      unlistenRef.current = await onUpdateProgress((p) => {
        if (p.event === 'started') setProgress({ got: 0, total: null })
        if (p.event === 'progress') setProgress((s) => ({
          // downloaded 累计值单调递增，取 max 防止事件乱序导致进度回退
          got: Math.max(s?.got ?? 0, p.downloaded ?? 0),
          total: p.total ?? s?.total ?? null,
        }))
        if (p.event === 'finished') setProgress((s) => (s ? { ...s, got: s.total ?? s.got } : s))
      })
      // 安装完成后应用会自动重启，这个 Promise 通常不会 resolve。
      // 版本与清单地址必须与用户看到的那次检查一致，Rust 侧会核对。
      await installUpdate(want?.version, want?.manifest_url)
    } catch (e) {
      setInstalling(false)
      setProgress(null)
      toast(tf('about.checkFail', { e: String(e) }), 'error')
    }
  }

  const pct = progress?.total && progress.total > 0 ? Math.min(100, Math.round(((progress.got || 0) / progress.total) * 100)) : null

  const saveSource = () => {
    if (!onSaveUpdateSource) return
    srcTouched.current = false
    onSaveUpdateSource(srcDraft.trim())
  }

  return (
    <Card className="border bg-card shadow-card">
      <CardHeader className="flex-row items-center gap-3 space-y-0">
        <Logo className="h-10 w-10 shrink-0" />
        <div className="min-w-0">
          <CardTitle className="flex items-center gap-2 text-sm font-semibold">Data Maskit <Badge variant="outline" className="font-mono text-xs" title={versionFromShell ? t('common.versionFromShell') : undefined}>v{shownVersion || '—'}</Badge></CardTitle>
          <p className="mt-0.5 text-2xs text-muted-foreground">{t('about.subtitle')}</p>
          {dataRoot && <p className="mt-0.5 truncate text-2xs text-muted-foreground">{dataRoot}</p>}
        </div>
        {running != null && (
          <Badge variant="outline" className={cn('ml-auto shrink-0 text-xs', running ? 'border-success/30 text-success-ink' : 'text-muted-foreground')}>
            <Shield className="mr-1 h-3 w-3" />
            {running ? t('common.running') : t('common.stopped')}
          </Badge>
        )}
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex items-center justify-between text-xs">
          <span className="text-muted-foreground">{t('about.currentVersion')}</span>
          <code className="font-mono text-foreground">{`v${shownVersion || '—'}`}</code>
        </div>
        {versionFromShell && (
          <p className="text-2xs text-muted-foreground">{t('common.versionFromShell')}</p>
        )}

        {installing ? (
          <div className="space-y-2 rounded-lg border bg-muted/30 p-3">
            <div className="flex items-center gap-2 text-xs">
              <Loader2 className="h-3.5 w-3.5 animate-spin text-primary-ink" />
              <span>{tf('about.downloading', { v: result?.version ?? '' })}</span>
              <span className="ml-auto font-mono tabular-nums text-muted-foreground">
                {progress ? fmtMB(progress.got) : ''}
                {progress?.total ? ` / ${fmtMB(progress.total)}` : ''}
              </span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
              {/* 总大小未知时用**不确定态动画**，不能给个静态宽度。
                  总大小未知时不能伪造固定百分比；不确定态应使用独立动画，避免误导进度。 */}
              {pct != null ? (
                <div
                  className="h-full rounded-full bg-primary transition-[width] duration-300"
                  style={{ width: `${pct}%` }}
                />
              ) : (
                <div className="h-full w-1/3 animate-[indeterminate_1.2s_ease-in-out_infinite] rounded-full bg-primary" />
              )}
            </div>
            <p className="text-2xs text-muted-foreground">
              {t('about.autoInstallHint')}
            </p>
          </div>
        ) : result?.has_update ? (
          <div className="space-y-2 rounded-lg border border-primary/40 bg-primary/5 p-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <Download className="h-3.5 w-3.5 text-primary-ink" />
              <span className="font-semibold">{tf('about.newVersion', { v: result.version ?? '' })}</span>
              {result.pub_date && dayjs(result.pub_date).isValid() && (
                <span className="text-muted-foreground">
                  {dayjs(result.pub_date).format('YYYY-MM-DD')}
                </span>
              )}
            </div>
            {result.prerelease && (
              <Badge variant="outline" className="border-warning/40 text-2xs text-warning-ink">
                {t('about.betaBadge')}
              </Badge>
            )}
            {result.notes && (
              <p className="whitespace-pre-wrap text-2xs leading-relaxed text-muted-foreground">{result.notes}</p>
            )}
            {isTauri() ? (
              <Button size="sm" className="" onClick={() => doInstall()}>
                <Download className="mr-1.5 h-3.5 w-3.5" /> {t('about.downloadInstall')}
              </Button>
            ) : (
              <div className="space-y-2.5 border-t border-border pt-2.5">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
                  <Terminal className="h-3.5 w-3.5 text-primary-ink" />
                  <span>{t('about.dockerUpdateTitle')}</span>
                </div>
                <div className="space-y-1.5 rounded-md bg-muted/60 p-2.5 font-mono text-2xs text-foreground select-all">
                  <div className="text-2xs text-muted-foreground"># Docker Compose:</div>
                  {result.prerelease && result.version && (
                    <div className="text-muted-foreground"># image: ghcr.io/xiayutian11/maskit:{result.version}</div>
                  )}
                  <div>docker compose pull && docker compose up -d</div>
                  <div className="mt-1.5 text-2xs text-muted-foreground"># Docker CLI:</div>
                  <div>{`docker pull ghcr.io/xiayutian11/maskit:${result.prerelease && result.version ? result.version : 'latest'}`}</div>
                </div>
                <div className="flex items-start gap-1.5 rounded-md border border-warning/20 bg-warning/10 p-2 text-2xs text-warning-ink">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                  <span>{t('about.dockerPersistWarning')}</span>
                </div>
                {result.version && (
                  <a
                    href={`https://github.com/xiaYuTian11/maskit/releases/tag/v${result.version}`}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-xs text-primary-ink hover:underline"
                  >
                    <span>{t('about.dockerReleaseLink')}</span>
                    <ExternalLink className="h-3 w-3" />
                  </a>
                )}
              </div>
            )}
          </div>
        ) : result?.ok && !result.has_update ? (
          <p className="flex items-center gap-1.5 text-xs text-success-ink">
            <CheckCircle2 className="h-3.5 w-3.5" /> {t('about.upToDate')}
          </p>
        ) : result && !result.ok ? (
          <p className="text-xs text-muted-foreground">
            {tf('about.checkFail', { e: result.error || t('about.networkUnreachable') })}
          </p>
        ) : null}

        {!installing && (
          <Button size="sm" variant="outline" className="" onClick={() => doCheck()} disabled={checking}>
            {checking ? (
              <><Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" /> {t('about.checking')}</>
            ) : (
              <><RefreshCw className="mr-1.5 h-3.5 w-3.5" /> {t('about.check')}</>
            )}
          </Button>
        )}

        {/* Beta 通道偏好：默认关闭。关闭时只认正式版清单，且「已装 Beta 版本」
            不会被提示降级到更低的正式版（版本比较用完整 SemVer）。 */}
        {!installing && onSaveIncludeBeta && (
          <div className="flex items-start justify-between gap-3 border-t border-border pt-3">
            <div className="min-w-0">
              <div className="text-xs font-medium text-foreground">{t('about.betaChannel')}</div>
              <p className="mt-0.5 text-2xs text-muted-foreground">{t('about.betaChannelHint')}</p>
            </div>
            <Switch
              checked={betaDraft}
              disabled={checking || savingBeta}
              onCheckedChange={(v) => { void toggleBeta(v) }}
              aria-label={t('about.betaChannel')}
            />
          </div>
        )}

        {/* 更新检查源：只有 Web / Docker 部署用得到（桌面版走 Tauri Updater）。
            国内/内网服务器连不上 GitHub 时，填镜像或自建中转即可让「检查更新」恢复。 */}
        {!installing && !isTauri() && onSaveUpdateSource && (
          <div className="space-y-1.5 border-t border-border pt-3">
            <label className="text-xs text-muted-foreground">{t('about.updateSource')}</label>
            <div className="flex items-center gap-2">
              <Input
                className="h-8 font-mono text-xs"
                value={srcDraft}
                onChange={(e) => { srcTouched.current = true; setSrcDraft(e.target.value) }}
                onKeyDown={(e) => { if (e.key === 'Enter') saveSource() }}
                placeholder={t('about.updateSourcePh')}
              />
              <Button size="sm" variant="outline" className="shrink-0" onClick={saveSource}>
                {t('common.save')}
              </Button>
            </div>
            <p className="text-2xs text-muted-foreground">{t('about.updateSourceHint')}</p>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

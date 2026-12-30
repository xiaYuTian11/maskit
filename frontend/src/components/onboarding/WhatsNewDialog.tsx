import { useEffect, useMemo, useRef, useState } from 'react'
import { ArrowRight, Check, FileLock2, KeyRound, ListChecks, Palette, RotateCcw, ScanText, Search, Sparkles, X } from 'lucide-react'
import { useLocation, useNavigate } from 'react-router-dom'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { useI18n } from '@/lib/i18n'
import type { UiHints } from '@/api/onboarding'
import {
  compareVersions,
  consumePendingSpotlight,
  countUnseenFeatures,
  getNextUnseenFeature,
  getUnreadHighlights,
  hadFirstSeenBeforeLoad,
  itemsUpToVersion,
  latestWhatsNewVersion,
  markFeatureSeen,
  markFeaturesSeen,
  readSeenFeatures,
  readSeenVersion,
  reconcileUiHints,
  shouldAutoOpenWhatsNew,
  triggerFeatureSpotlight,
  WHATS_NEW_ITEMS,
  writeSeenVersion,
  type FeatureHighlight,
  type SpotlightPayload,
} from '@/lib/whatsNew'
import { ONBOARDING_STORAGE_KEY } from '@/components/onboarding/OnboardingWizard'

type WhatsNewDialogProps = {
  open?: boolean
  onOpenChange?: (open: boolean) => void
  currentVersion?: string
  firstRun?: boolean
  uiHints?: Partial<UiHints>
}

function FeatureIcon({ kind }: { kind: FeatureHighlight['icon'] }) {
  if (kind === 'subscription') return <KeyRound className="h-4 w-4 text-primary-ink" />
  if (kind === 'files') return <FileLock2 className="h-4 w-4 text-primary-ink" />
  if (kind === 'appearance') return <Palette className="h-4 w-4 text-primary-ink" />
  if (kind === 'search') return <Search className="h-4 w-4 text-primary-ink" />
  return <ScanText className="h-4 w-4 text-primary-ink" />
}

/** 版本升级后的轻量「新功能亮点」引导窗，支持多步导览串联、已读持久去重与全端同步。 */
export function WhatsNewDialog({
  open,
  onOpenChange,
  currentVersion,
  firstRun,
  uiHints,
}: WhatsNewDialogProps) {
  const { t, tf } = useI18n()
  const navigate = useNavigate()
  const [internalOpen, setInternalOpen] = useState(false)
  const [items, setItems] = useState<FeatureHighlight[]>(WHATS_NEW_ITEMS)
  const [tourIds, setTourIds] = useState<string[]>([])
  const [seenFeatures, setSeenFeatures] = useState<Set<string>>(() => readSeenFeatures())
  const autoCheckedRef = useRef(false)
  const isOpen = open ?? internalOpen
  const cleanCurrent = String(currentVersion || '').trim().replace(/^v/i, '')

  useEffect(() => {
    const syncSeen = () => setSeenFeatures(readSeenFeatures())
    window.addEventListener('maskit:feature_seen', syncSeen)
    return () => window.removeEventListener('maskit:feature_seen', syncSeen)
  }, [])

  useEffect(() => {
    if (autoCheckedRef.current || !currentVersion || firstRun === undefined) return
    autoCheckedRef.current = true
    const synced = reconcileUiHints(uiHints, ONBOARDING_STORAGE_KEY)
    setSeenFeatures(synced.seenFeatures)
    const hasFirstSeenAt = hadFirstSeenBeforeLoad()
    const decision = shouldAutoOpenWhatsNew({
      currentVersion,
      seenVersion: synced.seenVersion,
      seenFeatures: synced.seenFeatures,
      isFirstRun: firstRun,
      onboardingCompleted: synced.onboardingCompleted,
      hasFirstSeenAt,
    })
    if (decision.seedVersion) {
      writeSeenVersion(decision.seedVersion)
      return
    }
    if (decision.open) {
      const unread = getUnreadHighlights(synced.seenVersion, synced.seenFeatures, cleanCurrent || undefined)
      if (unread.length === 0) return
      setItems(unread)
      setTourIds(unread.map((i) => i.id))
      setInternalOpen(true)
    }
  }, [currentVersion, firstRun, uiHints, cleanCurrent])

  useEffect(() => {
    if (!open) return
    const currentSeen = readSeenFeatures()
    setSeenFeatures(currentSeen)
    const pool = itemsUpToVersion(cleanCurrent || undefined)
    const unread = pool.filter((item) => !currentSeen.has(item.id))
    const viewed = pool.filter((item) => currentSeen.has(item.id))
    setItems([...unread, ...viewed])
    setTourIds(unread.map((i) => i.id))
  }, [open, cleanCurrent])

  const targetAckVersion = () => {
    const latest = latestWhatsNewVersion()
    return cleanCurrent && compareVersions(cleanCurrent, latest) > 0 ? cleanCurrent : latest
  }

  const ackVersion = () => {
    const target = targetAckVersion()
    const curSeen = readSeenVersion()
    if (curSeen && compareVersions(curSeen, target) >= 0) return
    writeSeenVersion(target)
  }

  const closeOnly = () => {
    ackVersion()
    setInternalOpen(false)
    onOpenChange?.(false)
  }

  const markAllReadAndClose = () => {
    const pool = itemsUpToVersion(cleanCurrent || undefined)
    const next = markFeaturesSeen(pool.map((i) => i.id))
    setSeenFeatures(next)
    ackVersion()
    setInternalOpen(false)
    onOpenChange?.(false)
  }

  const visitFeature = (item: FeatureHighlight) => {
    const alreadySeen = seenFeatures.has(item.id)
    const nextSeen = markFeatureSeen(item.id)
    setSeenFeatures(nextSeen)
    const remaining = getUnreadHighlights(readSeenVersion(), nextSeen, cleanCurrent || undefined)
    if (remaining.length === 0) {
      ackVersion()
    }
    setInternalOpen(false)
    onOpenChange?.(false)
    navigate(item.route)
    const activeTourIds = alreadySeen ? [item.id] : (tourIds.length > 0 ? tourIds : [item.id])
    triggerFeatureSpotlight({
      featureId: item.id,
      targetId: item.targetId,
      route: item.route,
      title: t(item.titleKey),
      desc: t(item.descKey),
      tourIds: activeTourIds,
      currentVersion: cleanCurrent || undefined,
    })
  }

  const displayVersion = (cleanCurrent || latestWhatsNewVersion())
  const unseenCount = useMemo(
    () => items.filter((item) => !seenFeatures.has(item.id)).length,
    [items, seenFeatures],
  )
  const allViewed = items.length > 0 && unseenCount === 0

  return (
    <Dialog open={isOpen} onOpenChange={(nextOpen) => (nextOpen ? onOpenChange?.(true) : closeOnly())}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <span className="rounded-lg bg-primary/10 p-2 text-primary-ink">
              <Sparkles className="h-5 w-5" />
            </span>
            <span>{t('whatsNew.title')}</span>
            <Badge variant="secondary" className="font-mono text-[10px]">
              v{displayVersion}
            </Badge>
          </DialogTitle>
          <DialogDescription>
            {allViewed ? t('whatsNew.allViewedNote') : tf('whatsNew.subtitle', { v: displayVersion })}
          </DialogDescription>
        </DialogHeader>

        <div className="max-h-[60vh] space-y-3 overflow-y-auto py-1 pr-0.5">
          {items.map((item) => {
            const seen = seenFeatures.has(item.id)
            return (
              <div
                key={item.id}
                className={
                  seen
                    ? 'flex flex-col gap-3 rounded-xl border border-border/50 bg-muted/10 p-4 opacity-80 sm:flex-row sm:items-center sm:justify-between'
                    : 'flex flex-col gap-3 rounded-xl border border-border/80 bg-muted/25 p-4 sm:flex-row sm:items-center sm:justify-between'
                }
              >
                <div className="flex min-w-0 items-start gap-3">
                  <span className={seen ? 'mt-0.5 shrink-0 rounded-lg bg-muted p-2 opacity-75' : 'mt-0.5 shrink-0 rounded-lg bg-primary/10 p-2'}>
                    <FeatureIcon kind={item.icon} />
                  </span>
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-semibold">{t(item.titleKey)}</h3>
                      {seen ? (
                        <span className="inline-flex items-center gap-1 rounded bg-muted px-1.5 py-px text-[10px] font-medium text-muted-foreground">
                          <Check className="h-2.5 w-2.5" />
                          {t('whatsNew.seenBadge')}
                        </span>
                      ) : (
                        <span className="rounded bg-primary/15 px-1.5 py-px text-[9.5px] font-semibold uppercase text-primary-ink">
                          {t('whatsNew.badge')}
                        </span>
                      )}
                    </div>
                    <p className="text-xs leading-5 text-muted-foreground">{t(item.descKey)}</p>
                  </div>
                </div>
                <Button
                  type="button"
                  variant={seen ? 'ghost' : 'outline'}
                  size="sm"
                  className="shrink-0 gap-1"
                  onClick={() => visitFeature(item)}
                >
                  {seen ? (
                    <>
                      <RotateCcw className="h-3.5 w-3.5" />
                      {t('whatsNew.revisit')}
                    </>
                  ) : (
                    <>
                      {t('whatsNew.goTo')}
                      <ArrowRight className="h-3.5 w-3.5" />
                    </>
                  )}
                </Button>
              </div>
            )
          })}
        </div>

        <DialogFooter className="flex-row flex-wrap items-center justify-between gap-2 sm:justify-between">
          {unseenCount > 0 ? (
            <>
              <Button variant="ghost" size="sm" onClick={closeOnly}>
                {t('whatsNew.gotIt')}
              </Button>
              <Button size="sm" onClick={markAllReadAndClose}>
                <Check className="mr-1.5 h-3.5 w-3.5" />
                {t('whatsNew.markAllRead')}
              </Button>
            </>
          ) : (
            <div className="flex w-full justify-end">
              <Button size="sm" onClick={closeOnly}>
                {t('whatsNew.done')}
              </Button>
            </div>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** 跨路由目标元素高亮与多步分步引导栏：剩余未看项不自动消失，支持一键跳至下一项或返回清单。 */
export function FeatureSpotlight({
  onOpenList,
  suppressed = false,
}: {
  onOpenList?: () => void
  suppressed?: boolean
}) {
  const { t, tf } = useI18n()
  const location = useLocation()
  const navigate = useNavigate()
  const [banner, setBanner] = useState<SpotlightPayload | null>(null)
  const [seenFeatures, setSeenFeatures] = useState<Set<string>>(() => readSeenFeatures())
  const activeElRef = useRef<HTMLElement | null>(null)
  const targetPathRef = useRef<string | null>(null)
  const dismissTimerRef = useRef<number | null>(null)
  const pollTimerRef = useRef<number | null>(null)

  const clearSpotlight = () => {
    if (dismissTimerRef.current !== null) {
      window.clearTimeout(dismissTimerRef.current)
      dismissTimerRef.current = null
    }
    if (pollTimerRef.current !== null) {
      window.clearInterval(pollTimerRef.current)
      pollTimerRef.current = null
    }
    if (activeElRef.current) {
      activeElRef.current.classList.remove('feature-spotlight')
      activeElRef.current = null
    }
    targetPathRef.current = null
    setBanner(null)
  }

  // 首次引导或亮点清单弹窗打开期间收起残留 Spotlight，避免两套引导浮层叠在一起抢焦点
  useEffect(() => {
    if (suppressed) clearSpotlight()
  }, [suppressed])

  const startLocate = (payload: SpotlightPayload) => {
    clearSpotlight()
    const currentSeen = readSeenFeatures()
    setSeenFeatures(currentSeen)
    const hasMore = Boolean(
      getNextUnseenFeature(currentSeen, payload.featureId, payload.tourIds, payload.currentVersion),
    )
    targetPathRef.current = payload.route ? payload.route.split('?')[0] : null
    // 先展示导览栏，确保能力未启用降级或慢加载时仍可操作「下一项 / 全部清单」
    setBanner(payload)
    const deadline = Date.now() + 5000
    const scheduleAutoDismiss = () => {
      if (hasMore || dismissTimerRef.current !== null) return
      dismissTimerRef.current = window.setTimeout(clearSpotlight, 6500)
    }
    const tryAttach = () => {
      const el = document.querySelector<HTMLElement>(`[data-feature-id="${payload.targetId}"]`)
      if (el) {
        if (pollTimerRef.current !== null) {
          window.clearInterval(pollTimerRef.current)
          pollTimerRef.current = null
        }
        el.scrollIntoView({ behavior: 'smooth', block: 'center' })
        el.classList.add('feature-spotlight')
        activeElRef.current = el
        scheduleAutoDismiss()
        return true
      }
      if (Date.now() >= deadline && pollTimerRef.current !== null) {
        window.clearInterval(pollTimerRef.current)
        pollTimerRef.current = null
        scheduleAutoDismiss()
      }
      return false
    }
    if (!tryAttach()) {
      pollTimerRef.current = window.setInterval(tryAttach, 100)
    }
  }

  useEffect(() => {
    const syncSeen = () => setSeenFeatures(readSeenFeatures())
    window.addEventListener('maskit:feature_seen', syncSeen)
    const pending = consumePendingSpotlight()
    if (pending) startLocate(pending)
    const onEvent = (e: Event) => {
      consumePendingSpotlight()
      const detail = (e as CustomEvent<SpotlightPayload>).detail
      if (detail?.targetId) startLocate(detail)
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') clearSpotlight()
    }
    window.addEventListener('maskit:spotlight', onEvent)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('maskit:feature_seen', syncSeen)
      window.removeEventListener('maskit:spotlight', onEvent)
      window.removeEventListener('keydown', onKeyDown)
      clearSpotlight()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // 路由切换离开当前目标页时自动清理上一页残留的高亮样式或挂起中的轮询
  useEffect(() => {
    const pending = consumePendingSpotlight()
    if (pending) {
      startLocate(pending)
    } else if (activeElRef.current && !document.body.contains(activeElRef.current)) {
      clearSpotlight()
    } else if (
      !activeElRef.current &&
      targetPathRef.current &&
      location.pathname !== targetPathRef.current
    ) {
      clearSpotlight()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname, location.search])

  if (!banner) return null

  const nextFeature = getNextUnseenFeature(
    seenFeatures,
    banner.featureId,
    banner.tourIds,
    banner.currentVersion,
  )
  const remainingCount = countUnseenFeatures(seenFeatures, banner.currentVersion)
  const tourIds = banner.tourIds ?? []
  const stepIndex = banner.featureId ? tourIds.indexOf(banner.featureId) + 1 : 0
  const showSteps = tourIds.length > 1 && stepIndex > 0

  const goNext = () => {
    if (!nextFeature) return
    const nextSeen = markFeatureSeen(nextFeature.id)
    setSeenFeatures(nextSeen)
    const curVer = banner.currentVersion
    const remaining = getUnreadHighlights(readSeenVersion(), nextSeen, curVer)
    if (remaining.length === 0) {
      const latest = latestWhatsNewVersion()
      const target = curVer && compareVersions(curVer, latest) > 0 ? curVer : latest
      writeSeenVersion(target)
    }
    const preservedTourIds = banner.tourIds
    clearSpotlight()
    navigate(nextFeature.route)
    triggerFeatureSpotlight({
      featureId: nextFeature.id,
      targetId: nextFeature.targetId,
      route: nextFeature.route,
      title: t(nextFeature.titleKey),
      desc: t(nextFeature.descKey),
      tourIds: preservedTourIds,
      currentVersion: curVer,
    })
  }

  const openAllList = () => {
    clearSpotlight()
    onOpenList?.()
  }

  return (
    <div className="toolbar-surface pointer-events-auto fixed bottom-5 left-1/2 z-50 flex w-[min(520px,calc(100vw-2rem))] -translate-x-1/2 flex-col gap-2.5 rounded-xl border border-primary/40 bg-popover p-3.5 shadow-xl">
      <div className="flex items-start gap-3">
        <span className="mt-0.5 shrink-0 rounded-lg bg-primary/15 p-1.5 text-primary-ink">
          <Sparkles className="h-4 w-4" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[13px] font-semibold">{banner.title}</span>
            {showSteps && (
              <span className="rounded-full bg-primary/15 px-2 py-px font-mono text-[10px] font-semibold text-primary-ink">
                {tf('whatsNew.spotlightStep', { idx: stepIndex, total: tourIds.length })}
              </span>
            )}
            {remainingCount > 0 && (
              <span className="text-[11px] font-medium text-primary-ink">
                {tf('whatsNew.remainingHint', { n: remainingCount })}
              </span>
            )}
          </div>
          <p className="mt-0.5 text-[12px] leading-5 text-muted-foreground">{banner.desc}</p>
        </div>
        <button
          type="button"
          onClick={clearSpotlight}
          title={t('whatsNew.closeSpotlight')}
          aria-label={t('whatsNew.closeSpotlight')}
          className="shrink-0 rounded p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
      {(nextFeature || onOpenList) && (
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border/60 pt-2">
          {onOpenList && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
              onClick={openAllList}
            >
              <ListChecks className="h-3.5 w-3.5" />
              {t('whatsNew.viewList')}
            </Button>
          )}
          {nextFeature ? (
            <Button
              type="button"
              size="sm"
              className="h-7 gap-1 px-2.5 text-xs"
              onClick={goNext}
            >
              {tf('whatsNew.nextFeature', { title: t(nextFeature.titleKey) })}
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          ) : (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1 px-2.5 text-xs"
              onClick={clearSpotlight}
            >
              <Check className="h-3.5 w-3.5" />
              {t('whatsNew.finishGuide')}
            </Button>
          )}
        </div>
      )}
    </div>
  )
}

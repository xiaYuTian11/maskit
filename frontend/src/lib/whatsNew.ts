/**
 * 版本更新亮点与新功能聚焦引导状态管理。
 *
 * 设计口径（克制、完整、全端不重复弹出）：
 * - 全新安装用户优先走首次引导（OnboardingWizard），不叠弹新功能框，而是静默种下当前版本；
 * - 多条新功能时，点击其中一项「去看看」只把该项标为已看、不提前把整版标为全已读，
 *   并在 Spotlight 胶囊提供「下一项」「返回清单」串联定位，直到看完或用户主动点「知道了」；
 * - 侧栏、设置页子 Tab、帮助按钮徽标在新功能查看后即永久消除；
 * - 状态同时保存在本地 localStorage 与后端 DATA_ROOT/onboarding-hints.json，确保桌面端、
 *   浏览器 WebUI 与 Docker 部署切换 Origin 后也不会反复弹出已看过的功能引导。
 */
import { saveUiHints, type UiHints } from '@/api/onboarding'

export const WHATS_NEW_SEEN_VERSION_KEY = 'maskit_whats_new_seen_version'
export const WHATS_NEW_SEEN_FEATURES_KEY = 'maskit_whats_new_seen_features'

// 在 AppLayout / SponsorNudge 的 useEffect 写入 maskit_first_seen_at 之前快照本值，
// 消除「全新安装首帧先写 first_seen_at → WhatsNewDialog 误以为老用户而叠弹」的竞态。
const HAD_FIRST_SEEN_BEFORE_LOAD = (() => {
  try {
    return typeof localStorage !== 'undefined' && Boolean(localStorage.getItem('maskit_first_seen_at'))
  } catch {
    return false
  }
})()

export function hadFirstSeenBeforeLoad(): boolean {
  return HAD_FIRST_SEEN_BEFORE_LOAD
}

/** 综合判断当前是否处于全新首次安装：
 *  `default_config()` / `config.example.json` 预填了 3 条示例上游，`upstreams.length === 0` 在新装下恒为 false，
 *  因此必须结合 `wizard_recommended` 与本地/后端引导痕迹识别真正的新装用户，避免老用户升级时误弹。 */
export function isFirstInstallRun(
  status: {
    upstreams?: unknown[]
    wizard_recommended?: boolean
    ui_hints?: Partial<UiHints>
  },
  onboardingStorageKey = 'maskit_onboarding_completed',
): boolean {
  if ((status.upstreams?.length ?? 0) === 0) return true
  if (!status.wizard_recommended) return false
  if (status.ui_hints?.onboarding_completed) return false
  if (status.ui_hints?.whats_new_seen_version) return false
  if ((status.ui_hints?.whats_new_seen_features?.length ?? 0) > 0) return false
  if (readSeenVersion()) return false
  if (readSeenFeatures().size > 0) return false
  if (HAD_FIRST_SEEN_BEFORE_LOAD) return false
  try {
    if (typeof localStorage !== 'undefined' && localStorage.getItem(onboardingStorageKey) === '1') {
      return false
    }
  } catch {
    // 忽略受限存储异常
  }
  return true
}

export interface FeatureHighlight {
  id: string
  since: string
  route: string
  navId?: string
  settingsTab?: string
  targetId: string
  icon: 'files' | 'visual' | 'subscription' | 'appearance' | 'search'
  titleKey: string
  descKey: string
}

export interface SpotlightPayload {
  featureId?: string
  targetId: string
  route?: string
  title: string
  desc: string
  tourIds?: string[]
  currentVersion?: string
}

export const WHATS_NEW_ITEMS: FeatureHighlight[] = [
  {
    id: 'liquid-glass-appearance',
    since: '0.25.0-beta.3',
    route: '/settings?tab=appearance',
    navId: 'settings',
    settingsTab: 'appearance',
    targetId: 'settings-appearance-card',
    icon: 'appearance',
    titleKey: 'whatsNew.item.appearance.title',
    descKey: 'whatsNew.item.appearance.desc',
  },
  {
    id: 'adv-settings-search',
    since: '0.25.0-beta.3',
    route: '/settings?tab=advanced',
    navId: 'settings',
    settingsTab: 'advanced',
    targetId: 'adv-settings-search-card',
    icon: 'search',
    titleKey: 'whatsNew.item.advSearch.title',
    descKey: 'whatsNew.item.advSearch.desc',
  },
  {
    id: 'subscription-channel',
    since: '0.22.1',
    route: '/subscription',
    navId: 'subscription',
    targetId: 'subscription-one-click-card',
    icon: 'subscription',
    titleKey: 'whatsNew.item.subscription.title',
    descKey: 'whatsNew.item.subscription.desc',
  },
  {
    id: 'files-workbench',
    since: '0.22.0',
    route: '/files',
    navId: 'files',
    targetId: 'files-dropzone',
    icon: 'files',
    titleKey: 'whatsNew.item.files.title',
    descKey: 'whatsNew.item.files.desc',
  },
  {
    id: 'visual-masking',
    since: '0.22.0',
    route: '/settings?tab=advanced',
    navId: 'settings',
    settingsTab: 'advanced',
    targetId: 'settings-visual-masking',
    icon: 'visual',
    titleKey: 'whatsNew.item.visual.title',
    descKey: 'whatsNew.item.visual.desc',
  },
]

function parseSemver(ver: string): { core: [number, number, number, number]; pre: (string | number)[] } {
  const trimmed = String(ver || '').trim().replace(/^v/i, '')
  const dashIdx = trimmed.indexOf('-')
  const coreStr = dashIdx >= 0 ? trimmed.slice(0, dashIdx) : trimmed
  const preStr = dashIdx >= 0 ? trimmed.slice(dashIdx + 1) : ''
  const parts = coreStr.split('.').slice(0, 4).map((x) => parseInt(x, 10) || 0)
  const core: [number, number, number, number] = [
    parts[0] ?? 0,
    parts[1] ?? 0,
    parts[2] ?? 0,
    parts[3] ?? 0,
  ]
  const pre = preStr
    ? preStr.split('.').map((seg) => (/^\d+$/.test(seg) ? parseInt(seg, 10) : seg.toLowerCase()))
    : []
  return { core, pre }
}

export function compareVersions(a: string, b: string): number {
  const pa = parseSemver(a)
  const pb = parseSemver(b)
  for (let i = 0; i < 4; i++) {
    if (pa.core[i] > pb.core[i]) return 1
    if (pa.core[i] < pb.core[i]) return -1
  }
  const aIsRelease = pa.pre.length === 0
  const bIsRelease = pb.pre.length === 0
  if (aIsRelease !== bIsRelease) return aIsRelease ? 1 : -1
  const len = Math.max(pa.pre.length, pb.pre.length)
  for (let i = 0; i < len; i++) {
    if (i >= pa.pre.length) return -1
    if (i >= pb.pre.length) return 1
    const sa = pa.pre[i]
    const sb = pb.pre[i]
    if (sa === sb) continue
    if (typeof sa === 'number' && typeof sb === 'number') return sa > sb ? 1 : -1
    if (typeof sa === 'number') return -1
    if (typeof sb === 'number') return 1
    return sa > sb ? 1 : -1
  }
  return 0
}

export function latestWhatsNewVersion(): string {
  let latest = '0.0.0'
  for (const item of WHATS_NEW_ITEMS) {
    if (compareVersions(item.since, latest) > 0) latest = item.since
  }
  return latest
}

export function itemsUpToVersion(maxVersion?: string): FeatureHighlight[] {
  const cleanMax = String(maxVersion || '').trim().replace(/^v/i, '')
  if (!cleanMax) return WHATS_NEW_ITEMS
  return WHATS_NEW_ITEMS.filter((item) => compareVersions(item.since, cleanMax) <= 0)
}

export function getUnreadHighlights(
  seenVersion: string | null,
  seenFeatures?: ReadonlySet<string>,
  maxVersion?: string,
): FeatureHighlight[] {
  const pool = itemsUpToVersion(maxVersion)
  return pool.filter((item) => {
    const newerThanSeenVer = !seenVersion || compareVersions(item.since, seenVersion) > 0
    return newerThanSeenVer && !(seenFeatures?.has(item.id) ?? false)
  })
}

export function shouldAutoOpenWhatsNew(opts: {
  currentVersion: string
  seenVersion: string | null
  seenFeatures?: ReadonlySet<string>
  isFirstRun: boolean
  onboardingCompleted: boolean
  hasFirstSeenAt: boolean
}): { open: boolean; seedVersion?: string } {
  const cur = String(opts.currentVersion || '').trim().replace(/^v/i, '')
  if (!cur) return { open: false }
  const latest = latestWhatsNewVersion()
  const seen = opts.seenVersion ? opts.seenVersion.trim().replace(/^v/i, '') : null
  const unread = getUnreadHighlights(seen, opts.seenFeatures, cur)

  if (!seen) {
    // 全新安装（未配上游且无历史使用痕迹）：不抢首次安装引导的注意力，直接记录当前版本
    if (opts.isFirstRun && !opts.onboardingCompleted && !opts.hasFirstSeenAt) {
      return { open: false, seedVersion: cur }
    }
    if (compareVersions(cur, latest) >= 0) {
      return unread.length > 0 ? { open: true } : { open: false, seedVersion: cur }
    }
    return { open: false, seedVersion: cur }
  }

  if (compareVersions(latest, seen) > 0 && compareVersions(cur, seen) >= 0) {
    return unread.length > 0 ? { open: true } : { open: false, seedVersion: cur }
  }
  return { open: false }
}

export function readSeenVersion(): string | null {
  try {
    if (typeof localStorage === 'undefined') return null
    const val = localStorage.getItem(WHATS_NEW_SEEN_VERSION_KEY)
    return val ? val.trim() : null
  } catch {
    return null
  }
}

export function writeSeenVersion(version: string, opts?: { syncBackend?: boolean }): void {
  const clean = String(version || '').trim().replace(/^v/i, '')
  if (!clean) return
  try {
    if (typeof localStorage !== 'undefined') {
      const existing = readSeenVersion()
      const next = existing && compareVersions(existing, clean) > 0 ? existing : clean
      localStorage.setItem(WHATS_NEW_SEEN_VERSION_KEY, next)
    }
  } catch {
    // 受限 WebView 下允许忽略持久化异常
  }
  if (opts?.syncBackend !== false) {
    void saveUiHints({ whats_new_seen_version: clean }).catch(() => {})
  }
}

export function readSeenFeatures(): Set<string> {
  try {
    if (typeof localStorage === 'undefined') return new Set()
    const raw = localStorage.getItem(WHATS_NEW_SEEN_FEATURES_KEY)
    if (!raw) return new Set()
    const parsed = JSON.parse(raw) as unknown
    if (Array.isArray(parsed)) {
      return new Set(parsed.filter((x): x is string => typeof x === 'string'))
    }
    return new Set()
  } catch {
    return new Set()
  }
}

export function isFeatureSeen(featureId: string): boolean {
  return readSeenFeatures().has(featureId)
}

function writeSeenFeaturesSet(set: Set<string>, dispatch = true): void {
  try {
    if (typeof localStorage !== 'undefined') {
      localStorage.setItem(WHATS_NEW_SEEN_FEATURES_KEY, JSON.stringify([...set]))
    }
    if (dispatch && typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('maskit:feature_seen', { detail: { ids: [...set] } }))
    }
  } catch {
    // 忽略受限存储异常
  }
}

export function markFeaturesSeen(featureIds: string[], opts?: { syncBackend?: boolean }): Set<string> {
  const set = readSeenFeatures()
  let changed = false
  for (const id of featureIds) {
    if (id && !set.has(id)) {
      set.add(id)
      changed = true
    }
  }
  if (!changed) return set
  writeSeenFeaturesSet(set, true)
  if (opts?.syncBackend !== false) {
    void saveUiHints({ whats_new_seen_features: [...set] }).catch(() => {})
  }
  return set
}

export function markFeatureSeen(featureId: string, opts?: { syncBackend?: boolean }): Set<string> {
  return markFeaturesSeen([featureId], opts)
}

/** 双向合并本地 localStorage 与引擎后端的 UI 引导已读状态，实现跨桌面端 / WebUI / Docker 持久化同步。 */
export function reconcileUiHints(
  backend?: Partial<UiHints> | null,
  onboardingStorageKey = 'maskit_onboarding_completed',
  opts?: { syncOnboarding?: boolean },
): {
  seenVersion: string | null
  seenFeatures: Set<string>
  onboardingCompleted: boolean
  backendPatch: Partial<UiHints> | null
} {
  const localVer = readSeenVersion()
  const backVer = backend?.whats_new_seen_version
    ? String(backend.whats_new_seen_version).trim().replace(/^v/i, '')
    : ''
  let mergedVer: string | null = localVer || backVer || null
  if (localVer && backVer) {
    mergedVer = compareVersions(localVer, backVer) >= 0 ? localVer : backVer
  }
  if (mergedVer && mergedVer !== (localVer || '')) {
    writeSeenVersion(mergedVer, { syncBackend: false })
  }

  const localFeats = readSeenFeatures()
  const backFeats = new Set(
    Array.isArray(backend?.whats_new_seen_features)
      ? backend.whats_new_seen_features.filter((x): x is string => typeof x === 'string')
      : [],
  )
  const mergedFeats = new Set<string>([...localFeats, ...backFeats])
  if (mergedFeats.size > localFeats.size) {
    writeSeenFeaturesSet(mergedFeats, true)
  }

  let localOnboarding = false
  try {
    if (typeof localStorage !== 'undefined') {
      localOnboarding = localStorage.getItem(onboardingStorageKey) === '1'
    }
  } catch {
    localOnboarding = false
  }
  const backOnboarding = Boolean(backend?.onboarding_completed)
  const onboardingCompleted = localOnboarding || backOnboarding
  const syncOnboarding = opts?.syncOnboarding !== false
  if (syncOnboarding && backOnboarding && !localOnboarding) {
    try {
      if (typeof localStorage !== 'undefined') {
        localStorage.setItem(onboardingStorageKey, '1')
      }
    } catch {
      // 忽略
    }
  }

  const patch: Partial<UiHints> = {}
  if (mergedVer && (!backVer || compareVersions(mergedVer, backVer) > 0)) {
    patch.whats_new_seen_version = mergedVer
  }
  if ([...mergedFeats].some((id) => !backFeats.has(id))) {
    patch.whats_new_seen_features = [...mergedFeats]
  }
  if (syncOnboarding && localOnboarding && !backOnboarding) {
    patch.onboarding_completed = true
  }

  return {
    seenVersion: mergedVer,
    seenFeatures: mergedFeats,
    onboardingCompleted,
    backendPatch: Object.keys(patch).length > 0 ? patch : null,
  }
}

export function hasUnseenNavFeature(navId: string, seenFeatures: ReadonlySet<string>): boolean {
  return WHATS_NEW_ITEMS.some((item) => item.navId === navId && !seenFeatures.has(item.id))
}

export function hasUnseenSettingsTabFeature(tab: string, seenFeatures: ReadonlySet<string>): boolean {
  return WHATS_NEW_ITEMS.some((item) => item.settingsTab === tab && !seenFeatures.has(item.id))
}

export function countUnseenFeatures(seenFeatures: ReadonlySet<string>, maxVersion?: string): number {
  return itemsUpToVersion(maxVersion).filter((item) => !seenFeatures.has(item.id)).length
}

/** 选定当前亮点之后的下一个尚未查看的功能项（优先按本次导览顺序往后找，找不到再从头补齐）。 */
export function getNextUnseenFeature(
  seenFeatures: ReadonlySet<string>,
  afterId?: string,
  tourIds?: string[],
  maxVersion?: string,
): FeatureHighlight | null {
  const items = itemsUpToVersion(maxVersion)
  const byId = new Map(items.map((x) => [x.id, x]))
  const ordered: FeatureHighlight[] =
    tourIds && tourIds.length > 0
      ? [
          ...tourIds.map((id) => byId.get(id)).filter((x): x is FeatureHighlight => Boolean(x)),
          ...items.filter((x) => !tourIds.includes(x.id)),
        ]
      : items
  const idx = afterId ? ordered.findIndex((x) => x.id === afterId) : -1
  const rotated = idx >= 0 ? [...ordered.slice(idx + 1), ...ordered.slice(0, idx)] : ordered
  return rotated.find((item) => !seenFeatures.has(item.id)) ?? null
}

let pendingSpotlight: SpotlightPayload | null = null

export function triggerFeatureSpotlight(payload: SpotlightPayload): void {
  pendingSpotlight = payload
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('maskit:spotlight', { detail: payload }))
  }
}

export function consumePendingSpotlight(): SpotlightPayload | null {
  const cur = pendingSpotlight
  pendingSpotlight = null
  return cur
}

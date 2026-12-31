/**
 * 全局壁纸与液态玻璃外观配置（6 套明暗配对预设 + 共享参数常量）
 *
 * 设计取舍：
 * - 纯前端偏好（localStorage），不进后端 config.json；
 * - 按明暗主题分立 6 套离线矢量微光壁纸（暗色 3 套 + 浅色 3 套），并支持切换明暗时自动配对：
 *   - 暗色：深海流光 (ambient) / 极光夜幕 (aurora) / 黑曜琥珀 (cyber)
 *   - 浅色：冰川晨雾 (glacier) / 晴空柔光 (daylight) / 暖瓷微曦 (porcelain)
 * - 默认保持零实时模糊的「静谧微光」画布（降低 WebView2 待机功耗）；用户选预设或传图即刻开启通透液态玻璃；
 * - 与顶栏 AppearancePopover 和设置页 BackgroundCard 共用同一组 BLUR/OPACITY 常量，彻底消除口径分裂。
 */

export const DEFAULT_OPACITY = 0
/** 用户主动选预设/传图时给的默认背景可见度 */
export const PRESET_OPACITY = 65
export const DEFAULT_BLUR = 0
export const DEFAULT_CARD_OPACITY = 78

export const BLUR_MIN = 0
export const BLUR_MAX = 32
export const OPACITY_MIN = 5
export const OPACITY_MAX = 100
export const CARD_OPACITY_MIN = 40
export const CARD_OPACITY_MAX = 96

const LEGACY_BG_MIGRATED_KEY = 'shield_bg_migrated_v2'

export type PresetTheme = 'dark' | 'light'

export interface PresetWallpaper {
  id: string
  theme: PresetTheme
  labelKey: string
  dataUrl: string
}

const makeSvg = (svg: string) => `data:image/svg+xml;utf8,${encodeURIComponent(svg.trim())}`

/** 暗色预设 1：深海流光（冷调蓝青+靛紫弥散，通透不发闷） */
export const DEFAULT_WALLPAPER_DATA_URL = makeSvg(`
<svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
  <defs>
    <radialGradient id="neb-blue" cx="18%" cy="18%" r="65%">
      <stop offset="0%" stop-color="#2563eb" stop-opacity="0.62"/>
      <stop offset="42%" stop-color="#0284c7" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="#0284c7" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="neb-indigo" cx="82%" cy="22%" r="62%">
      <stop offset="0%" stop-color="#4f46e5" stop-opacity="0.54"/>
      <stop offset="48%" stop-color="#6366f1" stop-opacity="0.18"/>
      <stop offset="100%" stop-color="#4f46e5" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="neb-teal" cx="76%" cy="84%" r="58%">
      <stop offset="0%" stop-color="#0d9488" stop-opacity="0.44"/>
      <stop offset="50%" stop-color="#14b8a6" stop-opacity="0.14"/>
      <stop offset="100%" stop-color="#0d9488" stop-opacity="0"/>
    </radialGradient>
    <radialGradient id="neb-cyan" cx="22%" cy="80%" r="55%">
      <stop offset="0%" stop-color="#1d4ed8" stop-opacity="0.40"/>
      <stop offset="60%" stop-color="#38bdf8" stop-opacity="0.12"/>
      <stop offset="100%" stop-color="#1d4ed8" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="100%" height="100%" fill="#0b101d"/>
  <rect width="100%" height="100%" fill="url(#neb-blue)"/>
  <rect width="100%" height="100%" fill="url(#neb-indigo)"/>
  <rect width="100%" height="100%" fill="url(#neb-cyan)"/>
  <rect width="100%" height="100%" fill="url(#neb-teal)"/>
</svg>
`)

export const PRESET_WALLPAPERS: PresetWallpaper[] = [
  {
    id: 'ambient',
    theme: 'dark',
    labelKey: 'settings.bg.presetAmbient',
    dataUrl: DEFAULT_WALLPAPER_DATA_URL,
  },
  {
    id: 'aurora',
    theme: 'dark',
    labelKey: 'settings.bg.presetAurora',
    dataUrl: makeSvg(`
      <svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
        <defs>
          <radialGradient id="aur-green" cx="28%" cy="22%" r="68%">
            <stop offset="0%" stop-color="#059669" stop-opacity="0.60"/>
            <stop offset="38%" stop-color="#10b981" stop-opacity="0.24"/>
            <stop offset="100%" stop-color="#059669" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="aur-cyan" cx="76%" cy="28%" r="65%">
            <stop offset="0%" stop-color="#0284c7" stop-opacity="0.58"/>
            <stop offset="44%" stop-color="#38bdf8" stop-opacity="0.20"/>
            <stop offset="100%" stop-color="#0284c7" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="aur-violet" cx="52%" cy="84%" r="62%">
            <stop offset="0%" stop-color="#4338ca" stop-opacity="0.46"/>
            <stop offset="52%" stop-color="#6366f1" stop-opacity="0.14"/>
            <stop offset="100%" stop-color="#4338ca" stop-opacity="0"/>
          </radialGradient>
        </defs>
        <rect width="100%" height="100%" fill="#081119"/>
        <rect width="100%" height="100%" fill="url(#aur-green)"/>
        <rect width="100%" height="100%" fill="url(#aur-cyan)"/>
        <rect width="100%" height="100%" fill="url(#aur-violet)"/>
      </svg>
    `),
  },
  {
    id: 'cyber',
    theme: 'dark',
    labelKey: 'settings.bg.presetCyber',
    dataUrl: makeSvg(`
      <svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
        <defs>
          <radialGradient id="ob-gold" cx="74%" cy="24%" r="64%">
            <stop offset="0%" stop-color="#b45309" stop-opacity="0.48"/>
            <stop offset="42%" stop-color="#d97706" stop-opacity="0.18"/>
            <stop offset="100%" stop-color="#b45309" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="ob-purple" cx="26%" cy="68%" r="60%">
            <stop offset="0%" stop-color="#6d28d9" stop-opacity="0.42"/>
            <stop offset="48%" stop-color="#7c3aed" stop-opacity="0.14"/>
            <stop offset="100%" stop-color="#6d28d9" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="ob-slate" cx="46%" cy="18%" r="55%">
            <stop offset="0%" stop-color="#475569" stop-opacity="0.38"/>
            <stop offset="100%" stop-color="#334155" stop-opacity="0"/>
          </radialGradient>
        </defs>
        <rect width="100%" height="100%" fill="#110f12"/>
        <rect width="100%" height="100%" fill="url(#ob-slate)"/>
        <rect width="100%" height="100%" fill="url(#ob-gold)"/>
        <rect width="100%" height="100%" fill="url(#ob-purple)"/>
      </svg>
    `),
  },
  // ── 浅色专属液态玻璃预设（彻底告别浅色模式套黑底图发脏）──
  {
    id: 'glacier',
    theme: 'light',
    labelKey: 'settings.bg.presetGlacier',
    dataUrl: makeSvg(`
      <svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
        <defs>
          <radialGradient id="gl-sky" cx="20%" cy="18%" r="68%">
            <stop offset="0%" stop-color="#7dd3fc" stop-opacity="0.58"/>
            <stop offset="50%" stop-color="#bae6fd" stop-opacity="0.28"/>
            <stop offset="100%" stop-color="#e0f2fe" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="gl-peri" cx="80%" cy="22%" r="62%">
            <stop offset="0%" stop-color="#a5b4fc" stop-opacity="0.46"/>
            <stop offset="55%" stop-color="#c7d2fe" stop-opacity="0.20"/>
            <stop offset="100%" stop-color="#e0e7ff" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="gl-mint" cx="72%" cy="84%" r="58%">
            <stop offset="0%" stop-color="#99f6e4" stop-opacity="0.45"/>
            <stop offset="60%" stop-color="#ccfbf1" stop-opacity="0.18"/>
            <stop offset="100%" stop-color="#f0fdfa" stop-opacity="0"/>
          </radialGradient>
        </defs>
        <rect width="100%" height="100%" fill="#f2f6fb"/>
        <rect width="100%" height="100%" fill="url(#gl-sky)"/>
        <rect width="100%" height="100%" fill="url(#gl-peri)"/>
        <rect width="100%" height="100%" fill="url(#gl-mint)"/>
      </svg>
    `),
  },
  {
    id: 'daylight',
    theme: 'light',
    labelKey: 'settings.bg.presetDaylight',
    dataUrl: makeSvg(`
      <svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
        <defs>
          <radialGradient id="dl-azure" cx="26%" cy="24%" r="65%">
            <stop offset="0%" stop-color="#93c5fd" stop-opacity="0.52"/>
            <stop offset="55%" stop-color="#dbeafe" stop-opacity="0.26"/>
            <stop offset="100%" stop-color="#eff6ff" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="dl-sun" cx="78%" cy="20%" r="58%">
            <stop offset="0%" stop-color="#fde68a" stop-opacity="0.40"/>
            <stop offset="55%" stop-color="#fef3c7" stop-opacity="0.18"/>
            <stop offset="100%" stop-color="#fffbeb" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="dl-ice" cx="56%" cy="85%" r="62%">
            <stop offset="0%" stop-color="#a5f3fc" stop-opacity="0.38"/>
            <stop offset="60%" stop-color="#e0f2fe" stop-opacity="0.14"/>
            <stop offset="100%" stop-color="#f0f9ff" stop-opacity="0"/>
          </radialGradient>
        </defs>
        <rect width="100%" height="100%" fill="#f5f8fc"/>
        <rect width="100%" height="100%" fill="url(#dl-azure)"/>
        <rect width="100%" height="100%" fill="url(#dl-sun)"/>
        <rect width="100%" height="100%" fill="url(#dl-ice)"/>
      </svg>
    `),
  },
  {
    id: 'porcelain',
    theme: 'light',
    labelKey: 'settings.bg.presetPorcelain',
    dataUrl: makeSvg(`
      <svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080" viewBox="0 0 1920 1080" fill="none">
        <defs>
          <radialGradient id="pc-apricot" cx="22%" cy="22%" r="64%">
            <stop offset="0%" stop-color="#fed7aa" stop-opacity="0.54"/>
            <stop offset="55%" stop-color="#ffedd5" stop-opacity="0.22"/>
            <stop offset="100%" stop-color="#fff7ed" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="pc-blush" cx="76%" cy="28%" r="60%">
            <stop offset="0%" stop-color="#fecdd3" stop-opacity="0.46"/>
            <stop offset="55%" stop-color="#ffe4e6" stop-opacity="0.18"/>
            <stop offset="100%" stop-color="#fff1f2" stop-opacity="0"/>
          </radialGradient>
          <radialGradient id="pc-lav" cx="56%" cy="84%" r="60%">
            <stop offset="0%" stop-color="#ddd6fe" stop-opacity="0.44"/>
            <stop offset="60%" stop-color="#ede9fe" stop-opacity="0.16"/>
            <stop offset="100%" stop-color="#f5f3ff" stop-opacity="0"/>
          </radialGradient>
        </defs>
        <rect width="100%" height="100%" fill="#f9f7f4"/>
        <rect width="100%" height="100%" fill="url(#pc-apricot)"/>
        <rect width="100%" height="100%" fill="url(#pc-blush)"/>
        <rect width="100%" height="100%" fill="url(#pc-lav)"/>
      </svg>
    `),
  },
]

export const PRESET_PAIRS: Record<string, string> = {
  ambient: 'glacier',
  aurora: 'daylight',
  cyber: 'porcelain',
  glacier: 'ambient',
  daylight: 'aurora',
  porcelain: 'cyber',
}

/**
 * 明暗主题切换时，如果用户当前正在使用内置预设且主题不匹配，自动配对到对应明/暗孪生预设。
 * 自定义上传图片或纯实底状态返回 null（保持用户原样）。
 */
export function pairPresetForTheme(currentBgImage: string, nextTheme: PresetTheme): string | null {
  if (!currentBgImage) return null
  const hit = PRESET_WALLPAPERS.find((p) => p.dataUrl === currentBgImage)
  if (!hit || hit.theme === nextTheme) return null
  const targetId = PRESET_PAIRS[hit.id]
  const target = PRESET_WALLPAPERS.find((p) => p.id === targetId)
  return target ? target.dataUrl : null
}

/**
 * 获取当前存储的壁纸设置
 */
export function getStoredWallpaperConfig() {
  try {
    const savedImg = localStorage.getItem('shield_bg_image')
    const savedOpacity = localStorage.getItem('shield_bg_opacity')
    const savedBlur = localStorage.getItem('shield_bg_blur')
    const savedCardOpacity = localStorage.getItem('shield_card_opacity')

    const isInitial = savedImg === null && savedOpacity === null

    const migrated = localStorage.getItem(LEGACY_BG_MIGRATED_KEY) === '1'
    if (!migrated) {
      try {
        localStorage.setItem(LEGACY_BG_MIGRATED_KEY, '1')
      } catch {
        /* ignore */
      }
      const isBuiltinPreset = (savedImg ?? '').startsWith('data:image/svg+xml')
      const legacyDefaultBg = isBuiltinPreset && Number(savedOpacity ?? 0) === 60
      if (legacyDefaultBg) {
        try {
          localStorage.removeItem('shield_bg_image')
          localStorage.removeItem('shield_bg_opacity')
          localStorage.removeItem('shield_card_opacity')
          localStorage.removeItem('shield_bg_blur')
        } catch {
          /* ignore */
        }
        return {
          bgImage: '',
          bgOpacity: DEFAULT_OPACITY,
          bgBlur: DEFAULT_BLUR,
          cardOpacity: DEFAULT_CARD_OPACITY,
        }
      }
    }

    const bgImage = isInitial ? '' : (savedImg || '')
    const bgOpacity = isInitial
      ? DEFAULT_OPACITY
      : (savedOpacity !== null ? Number(savedOpacity) : 0)
    const bgBlur = savedBlur !== null ? Math.min(BLUR_MAX, Math.max(BLUR_MIN, Number(savedBlur))) : DEFAULT_BLUR
    const cardOpacity =
      savedCardOpacity !== null
        ? Math.min(100, Math.max(CARD_OPACITY_MIN, Number(savedCardOpacity)))
        : DEFAULT_CARD_OPACITY

    return { bgImage, bgOpacity, bgBlur, cardOpacity }
  } catch {
    return {
      bgImage: '',
      bgOpacity: DEFAULT_OPACITY,
      bgBlur: DEFAULT_BLUR,
      cardOpacity: DEFAULT_CARD_OPACITY,
    }
  }
}

/** 写入壁纸外观偏好并逐项派发 StorageEvent（与 BackgroundCard 和顶栏 AppearancePopover 双向同步） */
export function writeWallpaperPatch(patch: {
  bgImage?: string
  bgOpacity?: number
  bgBlur?: number
  cardOpacity?: number
}) {
  const entries: Array<[string, string]> = []
  if (patch.bgImage !== undefined) {
    try {
      if (patch.bgImage) localStorage.setItem('shield_bg_image', patch.bgImage)
      else localStorage.removeItem('shield_bg_image')
    } catch { /* ignore */ }
    entries.push(['shield_bg_image', patch.bgImage])
  }
  if (patch.bgOpacity !== undefined) {
    try { localStorage.setItem('shield_bg_opacity', String(patch.bgOpacity)) } catch { /* ignore */ }
    entries.push(['shield_bg_opacity', String(patch.bgOpacity)])
  }
  if (patch.bgBlur !== undefined) {
    try { localStorage.setItem('shield_bg_blur', String(patch.bgBlur)) } catch { /* ignore */ }
    entries.push(['shield_bg_blur', String(patch.bgBlur)])
  }
  if (patch.cardOpacity !== undefined) {
    try { localStorage.setItem('shield_card_opacity', String(patch.cardOpacity)) } catch { /* ignore */ }
    entries.push(['shield_card_opacity', String(patch.cardOpacity)])
  }
  for (const [key, newValue] of entries) {
    window.dispatchEvent(new StorageEvent('storage', { key, newValue }))
  }
}

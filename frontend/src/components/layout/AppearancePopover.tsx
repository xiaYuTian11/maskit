/**
 * 顶栏「外观与偏好」非模态实时预览浮层。
 * 整合【浅/深主题】+【中/EN 语言】+【纯净微光 / 6 套明暗配对液态玻璃预设】+【统一常量滑块】。
 */
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Check, Languages, Moon, Palette, Settings2, Sparkles, Sun } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { SegmentedControl } from '@/components/ui/segmented-control'
import { cn } from '@/lib/utils'
import { useI18n } from '@/lib/i18n'
import {
  BLUR_MAX,
  BLUR_MIN,
  CARD_OPACITY_MAX,
  CARD_OPACITY_MIN,
  DEFAULT_BLUR,
  DEFAULT_CARD_OPACITY,
  DEFAULT_OPACITY,
  OPACITY_MAX,
  OPACITY_MIN,
  PRESET_OPACITY,
  PRESET_WALLPAPERS,
  getStoredWallpaperConfig,
  writeWallpaperPatch,
} from '@/lib/wallpaper'

export interface AppearancePopoverProps {
  dark?: boolean
  onToggleTheme?: (nextDark: boolean) => void
}

export function AppearancePopover({ dark, onToggleTheme }: AppearancePopoverProps) {
  const { t, lang, setLang } = useI18n()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const [cfg, setCfg] = useState(() => getStoredWallpaperConfig())

  const isDark = dark ?? (typeof document !== 'undefined' && document.documentElement.getAttribute('data-theme') === 'dark')

  useEffect(() => {
    if (!open) return
    setCfg(getStoredWallpaperConfig())
    const onPointerDown = (e: PointerEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation()
        setOpen(false)
      }
    }
    const onStorage = (e: StorageEvent) => {
      if (
        e.key === 'shield_bg_image' ||
        e.key === 'shield_bg_opacity' ||
        e.key === 'shield_bg_blur' ||
        e.key === 'shield_card_opacity'
      ) {
        setCfg(getStoredWallpaperConfig())
      }
    }
    document.addEventListener('pointerdown', onPointerDown)
    document.addEventListener('keydown', onKeyDown, true)
    window.addEventListener('storage', onStorage)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown, true)
      window.removeEventListener('storage', onStorage)
    }
  }, [open])

  const applyPatch = (patch: Parameters<typeof writeWallpaperPatch>[0]) => {
    writeWallpaperPatch(patch)
    setCfg(getStoredWallpaperConfig())
  }

  const applyPreset = (dataUrl: string) => {
    const nextOpacity = cfg.bgOpacity > 0 ? cfg.bgOpacity : PRESET_OPACITY
    applyPatch({
      bgImage: dataUrl,
      bgOpacity: nextOpacity,
      bgBlur: cfg.bgBlur || 14,
      cardOpacity: cfg.cardOpacity < 50 || cfg.cardOpacity > 92 ? 76 : cfg.cardOpacity,
    })
  }

  const applyPureSolid = () => {
    applyPatch({
      bgImage: '',
      bgOpacity: DEFAULT_OPACITY,
      bgBlur: DEFAULT_BLUR,
      cardOpacity: DEFAULT_CARD_OPACITY,
    })
  }

  const hasBg = Boolean(cfg.bgImage && cfg.bgOpacity > 0)
  // 当前主题对应的 3 套预设排在前面，视觉与当前模式天然匹配
  const themePresets = PRESET_WALLPAPERS.filter((p) => p.theme === (isDark ? 'dark' : 'light'))

  return (
    <div ref={rootRef} className="relative">
      <Button
        size="sm"
        variant="ghost"
        onClick={() => setOpen((v) => !v)}
        title={t('appearance.trigger')}
        aria-label={t('appearance.trigger')}
        aria-expanded={open}
        className={cn(
          'h-8 w-8 rounded-full px-0 text-muted-foreground hover:text-foreground',
          open && 'bg-accent text-foreground',
        )}
      >
        <Palette className="h-4 w-4" />
      </Button>

      {open && (
        <div
          role="dialog"
          aria-label={t('appearance.title')}
          className="glass-overlay anim-popover-in absolute right-0 top-[calc(100%+10px)] z-[70] w-[320px] rounded-2xl border border-border/70 p-4 shadow-popover"
        >
          <div className="flex items-center gap-2.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-primary/12 text-primary-ink">
              <Sparkles className="h-3.5 w-3.5" />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold leading-tight text-foreground">{t('appearance.title')}</div>
            </div>
          </div>

          {/* 主题与语言合一控制 */}
          <div className="mt-3 grid grid-cols-2 gap-2.5 border-b border-border/50 pb-3">
            {onToggleTheme && (
              <div className="space-y-1">
                <div className="text-micro font-medium text-muted-foreground">{t('appearance.theme')}</div>
                <SegmentedControl
                  size="sm"
                  className="w-full"
                  ariaLabel={t('appearance.theme')}
                  value={isDark ? 'dark' : 'light'}
                  onChange={(v) => onToggleTheme(v === 'dark')}
                  options={[
                    { value: 'light', label: <Sun className="h-3.5 w-3.5" />, title: t('layout.toggleTheme') },
                    { value: 'dark', label: <Moon className="h-3.5 w-3.5" />, title: t('layout.toggleTheme') },
                  ]}
                />
              </div>
            )}
            <div className={cn('space-y-1', !onToggleTheme && 'col-span-2')}>
              <div className="flex items-center gap-1 text-micro font-medium text-muted-foreground">
                <Languages className="h-3 w-3" />
                <span>{t('appearance.language')}</span>
              </div>
              <SegmentedControl
                size="sm"
                className="w-full"
                ariaLabel={t('appearance.language')}
                value={lang}
                onChange={(v) => setLang(v)}
                options={[
                  { value: 'zh', label: '中文' },
                  { value: 'en', label: 'EN' },
                ]}
              />
            </div>
          </div>

          {/* 纯净微光 + 当前主题 3 套配对预设（2×2 网格，英文不截断） */}
          <div className="mt-3 grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={applyPureSolid}
              className={cn(
                'group relative flex flex-col overflow-hidden rounded-xl border text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50',
                !hasBg ? 'border-primary ring-2 ring-primary/20' : 'border-border/70 hover:border-primary/45',
              )}
            >
              <span
                className="block h-10 w-full"
                style={{
                  backgroundImage: isDark
                    ? 'radial-gradient(circle at 25% 15%, rgba(56,130,246,0.22), transparent 65%), linear-gradient(180deg, #161b26 0%, #0f131b 100%)'
                    : 'radial-gradient(circle at 25% 15%, rgba(59,130,246,0.14), transparent 65%), linear-gradient(180deg, #f8fafc 0%, #eef2f7 100%)',
                }}
              />
              <span className="w-full bg-card px-2 py-1.5">
                <span className="block truncate text-2xs font-semibold text-foreground">{t('appearance.pureSolid')}</span>
              </span>
              {!hasBg && (
                <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-primary text-primary-foreground">
                  <Check className="h-2.5 w-2.5" />
                </span>
              )}
            </button>

            {themePresets.map((preset) => {
              const active = hasBg && cfg.bgImage === preset.dataUrl
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset.dataUrl)}
                  className={cn(
                    'group relative flex flex-col overflow-hidden rounded-xl border text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50',
                    active ? 'border-primary ring-2 ring-primary/20' : 'border-border/70 hover:border-primary/45',
                  )}
                >
                  <span
                    className="block h-10 w-full bg-cover bg-center transition-transform duration-300 group-hover:scale-105"
                    style={{ backgroundImage: `url("${preset.dataUrl}")` }}
                  />
                  <span className="w-full bg-card px-2 py-1.5">
                    <span className="block truncate text-2xs font-semibold text-foreground">{t(preset.labelKey)}</span>
                  </span>
                  {active && (
                    <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-primary text-primary-foreground shadow">
                      <Check className="h-2.5 w-2.5" />
                    </span>
                  )}
                </button>
              )
            })}
          </div>

          {/* 实时调节滑块（与 BackgroundCard 共用常量） */}
          <div className="mt-3 space-y-2.5 border-t border-border/50 pt-3">
            <label className="block">
              <span className="flex items-center justify-between text-xs font-medium text-foreground">
                <span>{t('appearance.bgOpacity')}</span>
                <span className="font-mono text-2xs tabular-nums text-muted-foreground">{cfg.bgOpacity}%</span>
              </span>
              <input
                type="range"
                min={OPACITY_MIN}
                max={OPACITY_MAX}
                step={5}
                value={cfg.bgOpacity || PRESET_OPACITY}
                onChange={(e) => {
                  const v = Number(e.target.value)
                  applyPatch({
                    bgOpacity: v,
                    ...(cfg.bgImage ? {} : { bgImage: themePresets[0].dataUrl }),
                  })
                }}
                className="glass-range mt-1.5 w-full"
                aria-label={t('appearance.bgOpacity')}
              />
            </label>

            <label className="block">
              <span className="flex items-center justify-between text-xs font-medium text-foreground">
                <span>{t('appearance.bgBlur')}</span>
                <span className="font-mono text-2xs tabular-nums text-muted-foreground">{cfg.bgBlur}px</span>
              </span>
              <input
                type="range"
                min={BLUR_MIN}
                max={BLUR_MAX}
                step={2}
                value={cfg.bgBlur}
                disabled={!hasBg}
                onChange={(e) => applyPatch({ bgBlur: Number(e.target.value) })}
                className="glass-range mt-1.5 w-full disabled:opacity-40"
                aria-label={t('appearance.bgBlur')}
              />
            </label>

            <label className="block">
              <span className="flex items-center justify-between text-xs font-medium text-foreground">
                <span>{t('appearance.cardOpacity')}</span>
                <span className="font-mono text-2xs tabular-nums text-muted-foreground">{cfg.cardOpacity}%</span>
              </span>
              <input
                type="range"
                min={CARD_OPACITY_MIN}
                max={CARD_OPACITY_MAX}
                step={2}
                value={cfg.cardOpacity}
                onChange={(e) => applyPatch({ cardOpacity: Number(e.target.value) })}
                className="glass-range mt-1.5 w-full"
                aria-label={t('appearance.cardOpacity')}
              />
            </label>
          </div>

          <Button
            size="xs"
            variant="ghost"
            className="mt-2.5 w-full justify-center gap-1.5 text-xs text-primary-ink hover:text-primary-ink"
            onClick={() => {
              setOpen(false)
              navigate('/settings?tab=appearance')
            }}
          >
            <Settings2 className="h-3.5 w-3.5" />
            {t('appearance.moreSettings')}
          </Button>
        </div>
      )}
    </div>
  )
}

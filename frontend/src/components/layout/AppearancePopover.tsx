/**
 * 顶栏「外观与玻璃质感」非模态实时预览浮层。
 *
 * 为什么不用模态 Dialog：调壁纸和通透度时需要实时看到底层壁纸与主界面卡片的变化，
 * 模态遮罩会把整屏盖住，用户等于「盲调」。
 *
 * 与设置页 `BackgroundCard` 共享同一组 localStorage 键，并在每次写入后派发对应 key 的
 * `StorageEvent`，因此：
 * - AppLayout 监听这 4 个 key → 背景、模糊度、卡片透明度立即刷新；
 * - BackgroundCard 同样监听 storage → 设置页滑块与选中预设状态也同步更新，双向不打架。
 */
import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Check, Image, Palette, Settings2, Sparkles } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { useI18n } from '@/lib/i18n'
import {
  DEFAULT_BLUR,
  DEFAULT_CARD_OPACITY,
  DEFAULT_OPACITY,
  PRESET_OPACITY,
  PRESET_WALLPAPERS,
  getStoredWallpaperConfig,
  writeWallpaperPatch,
} from '@/lib/wallpaper'

export function AppearancePopover() {
  const { t } = useI18n()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const rootRef = useRef<HTMLDivElement | null>(null)
  const [cfg, setCfg] = useState(() => getStoredWallpaperConfig())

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
      bgBlur: cfg.bgBlur || 12,
      cardOpacity: cfg.cardOpacity < 45 || cfg.cardOpacity > 90 ? 72 : cfg.cardOpacity,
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
          className="glass-overlay anim-popover-in absolute right-0 top-[calc(100%+10px)] z-[70] w-[308px] rounded-2xl border border-border/70 p-4 shadow-popover"
        >
          <div className="flex items-start gap-2.5">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-primary/12 text-primary-ink">
              <Sparkles className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="text-[13px] font-semibold leading-tight text-foreground">{t('appearance.title')}</div>
              <p className="mt-1 text-2xs leading-relaxed text-muted-foreground">{t('appearance.desc')}</p>
            </div>
          </div>

          {/* 纯净实底 + 4 套预设（2x3 网格） */}
          <div className="mt-3 grid grid-cols-2 gap-2">
            <button
              type="button"
              onClick={applyPureSolid}
              className={cn(
                'group relative flex flex-col overflow-hidden rounded-xl border text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50',
                !hasBg ? 'border-primary ring-2 ring-primary/20' : 'border-border hover:border-primary/45',
              )}
            >
              <span className="flex h-11 w-full items-center justify-center bg-gradient-to-br from-muted to-muted-foreground/20 text-muted-foreground">
                <Image className="h-4 w-4" />
              </span>
              <span className="w-full bg-card px-2 py-1.5">
                <span className="block truncate text-2xs font-semibold text-foreground">{t('appearance.pureSolid')}</span>
                <span className="block truncate text-[10px] text-muted-foreground">{t('appearance.pureSolidDesc')}</span>
              </span>
              {!hasBg && (
                <span className="absolute right-1.5 top-1.5 flex h-4 w-4 items-center justify-center rounded-full bg-primary text-primary-foreground">
                  <Check className="h-2.5 w-2.5" />
                </span>
              )}
            </button>

            {PRESET_WALLPAPERS.map((preset) => {
              const active = hasBg && cfg.bgImage === preset.dataUrl
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset.dataUrl)}
                  className={cn(
                    'group relative flex flex-col overflow-hidden rounded-xl border text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50',
                    active ? 'border-primary ring-2 ring-primary/20' : 'border-border hover:border-primary/45',
                  )}
                >
                  <span
                    className="block h-11 w-full bg-cover bg-center transition-transform duration-300 group-hover:scale-105"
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

          {/* 实时调节滑块 */}
          <div className="mt-3.5 space-y-3 border-t border-border/60 pt-3">
            <label className="block">
              <span className="flex items-center justify-between text-xs font-medium text-foreground">
                <span>{t('appearance.bgOpacity')}</span>
                <span className="font-mono text-2xs tabular-nums text-muted-foreground">{cfg.bgOpacity}%</span>
              </span>
              <input
                type="range"
                min={5}
                max={100}
                step={5}
                value={cfg.bgOpacity || PRESET_OPACITY}
                onChange={(e) => {
                  const v = Number(e.target.value)
                  applyPatch({
                    bgOpacity: v,
                    ...(cfg.bgImage ? {} : { bgImage: PRESET_WALLPAPERS[0].dataUrl }),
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
                min={0}
                max={40}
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
                min={30}
                max={100}
                step={2}
                value={cfg.cardOpacity}
                onChange={(e) => applyPatch({ cardOpacity: Number(e.target.value) })}
                className="glass-range mt-1.5 w-full"
                aria-label={t('appearance.cardOpacity')}
              />
              <span className="mt-1 block text-[10px] text-muted-foreground">{t('appearance.cardOpacityHint')}</span>
            </label>
          </div>

          <Button
            size="xs"
            variant="ghost"
            className="mt-3 w-full justify-center gap-1.5 text-xs text-primary-ink hover:text-primary-ink"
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

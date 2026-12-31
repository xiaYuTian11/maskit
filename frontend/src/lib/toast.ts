/**
 * 轻量 Toast 反馈层（无外部依赖，模块级函数随时可调用，组件挂载前/非 React 上下文均可用）
 * 全局单例挂载点：#shield-toast-host
 *
 * 能力：
 * - 分级语义（success / error / warning / info / default）配图标与柔和边框色；
 * - 相同内容自动去重合并（显示 ×N 计数并重置计时，不刷屏）；
 * - 最多同时展示 4 条；手动关闭按钮；悬停/聚焦暂停自动消失；
 * - message 一律通过 textContent 写入，杜绝 XSS。
 */

export type ToastKind = 'default' | 'error' | 'success' | 'warning' | 'info'

export interface ToastOptions {
  kind?: ToastKind
  duration?: number
}

const MAX_VISIBLE = 4

const KIND_STYLES: Record<
  ToastKind,
  { accent: string; iconBg: string; iconSvg: string }
> = {
  success: {
    accent: 'border-success/30',
    iconBg: 'bg-success/15 text-success-ink',
    iconSvg:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
  },
  error: {
    accent: 'border-destructive/35',
    iconBg: 'bg-destructive/15 text-destructive-ink',
    iconSvg:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>',
  },
  warning: {
    accent: 'border-warning/35',
    iconBg: 'bg-warning/15 text-warning-ink',
    iconSvg:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  },
  info: {
    accent: 'border-primary/30',
    iconBg: 'bg-primary/15 text-primary-ink',
    iconSvg:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
  },
  default: {
    accent: 'border-border/80',
    iconBg: 'bg-muted text-foreground',
    iconSvg:
      '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>',
  },
}

const CLOSE_SVG =
  '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>'

interface ToastItem {
  id: number
  message: string
  kind: ToastKind
  count: number
  duration: number
  remaining: number
  startedAt: number
  el: HTMLDivElement
  textEl: HTMLDivElement
  countEl: HTMLSpanElement
  timer: ReturnType<typeof setTimeout> | null
  closing: boolean
}

let host: HTMLElement | null = null
let nextId = 1
const items: ToastItem[] = []

// 迁至右下角避免遮挡顶栏启停胶囊与外观浮层，并读取应用内语言设置。
function ensureHost(): HTMLElement {
  if (!host || !host.isConnected) {
    host = document.createElement('div')
    host.id = 'shield-toast-host'
    host.setAttribute('role', 'region')
    host.setAttribute('aria-live', 'polite')
    host.className =
      'fixed bottom-5 right-5 z-[200] flex w-[calc(100vw-2rem)] max-w-[360px] flex-col gap-2 pointer-events-none'
    document.body.appendChild(host)
  }
  return host
}

function defaultDuration(kind: ToastKind): number {
  switch (kind) {
    case 'error':
      return 6000
    case 'warning':
      return 4800
    default:
      return 3500
  }
}

function clearTimer(item: ToastItem) {
  if (item.timer !== null) {
    clearTimeout(item.timer)
    item.timer = null
  }
}

function schedule(item: ToastItem, delay: number) {
  clearTimer(item)
  const wait = Math.max(200, delay)
  item.remaining = wait
  item.startedAt = Date.now()
  item.timer = setTimeout(() => dismiss(item), wait)
}

function dismiss(item: ToastItem) {
  if (item.closing) return
  item.closing = true
  clearTimer(item)
  const idx = items.indexOf(item)
  if (idx >= 0) items.splice(idx, 1)
  item.el.style.animation = 'toast-out 0.18s ease forwards'
  item.el.style.transition = 'max-height 180ms ease, margin 180ms ease, padding 180ms ease, opacity 180ms ease'
  item.el.style.maxHeight = `${item.el.offsetHeight}px`
  item.el.style.overflow = 'hidden'
  item.el.style.pointerEvents = 'none'
  requestAnimationFrame(() => {
    item.el.style.maxHeight = '0px'
    item.el.style.paddingTop = '0px'
    item.el.style.paddingBottom = '0px'
    item.el.style.opacity = '0'
  })
  setTimeout(() => {
    item.el.remove()
  }, 200)
}

function pause(item: ToastItem) {
  if (item.closing || item.timer === null) return
  const elapsed = Date.now() - item.startedAt
  item.remaining = Math.max(0, item.remaining - elapsed)
  clearTimer(item)
}

function resume(item: ToastItem) {
  if (item.closing || item.timer !== null) return
  schedule(item, Math.max(item.remaining, 1400))
}

function trimOverflow() {
  while (items.length > MAX_VISIBLE) {
    const victim = items.find((it) => it.kind !== 'error') || items[0]
    dismiss(victim)
  }
}

function createItemEl(item: ToastItem, closeLabel: string): HTMLDivElement {
  const style = KIND_STYLES[item.kind] || KIND_STYLES.default
  const el = document.createElement('div')
  el.className = `glass-overlay pointer-events-auto flex items-start gap-3 rounded-xl border ${style.accent} px-3.5 py-3 text-[13px] leading-relaxed text-popover-foreground shadow-popover`
  el.style.animation = 'toast-in 0.2s cubic-bezier(0.16, 1, 0.3, 1)'
  if (item.kind === 'error') el.setAttribute('role', 'alert')

  const iconWrap = document.createElement('span')
  iconWrap.className = `mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full ${style.iconBg}`
  iconWrap.setAttribute('aria-hidden', 'true')
  iconWrap.innerHTML = style.iconSvg
  el.appendChild(iconWrap)

  const textEl = document.createElement('div')
  textEl.className = 'min-w-0 flex-1 break-words whitespace-pre-line py-0.5'
  textEl.textContent = item.message
  el.appendChild(textEl)

  const countEl = document.createElement('span')
  countEl.className =
    'mt-0.5 hidden shrink-0 rounded-full bg-foreground/10 px-1.5 py-0.5 text-2xs font-semibold tabular-nums text-muted-foreground'
  countEl.style.display = 'none'
  el.appendChild(countEl)

  const btn = document.createElement('button')
  btn.type = 'button'
  btn.setAttribute('aria-label', closeLabel)
  btn.className =
    '-mr-1 -mt-0.5 inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40'
  btn.innerHTML = CLOSE_SVG
  btn.addEventListener('click', (e) => {
    e.stopPropagation()
    dismiss(item)
  })
  el.appendChild(btn)

  el.addEventListener('mouseenter', () => pause(item))
  el.addEventListener('mouseleave', () => resume(item))
  el.addEventListener('focusin', () => pause(item))
  el.addEventListener('focusout', () => resume(item))
  return el
}

export function toast(
  message: string,
  kindOrOptions: ToastKind | ToastOptions = 'success',
  duration?: number,
) {
  if (typeof document === 'undefined') return
  const options: ToastOptions =
    typeof kindOrOptions === 'string' ? { kind: kindOrOptions, duration } : kindOrOptions || {}
  const kind: ToastKind = options.kind || 'success'
  const wait = options.duration ?? defaultDuration(kind)
  const text = String(message ?? '')
  if (!text.trim()) return

  // 去重合并：相同文案与级别正在展示时，只重置计时并累计次数（不新建卡片、不重播动画）
  const existing = items.find((it) => it.kind === kind && it.message === text)
  if (existing) {
    existing.count += 1
    existing.countEl.textContent = `×${existing.count}`
    existing.countEl.style.display = ''
    existing.duration = wait
    schedule(existing, wait)
    return
  }

  const appLang = (() => {
    try {
      return document.documentElement.lang || localStorage.getItem('shield_lang') || ''
    } catch {
      return ''
    }
  })()
  const closeLabel = appLang.toLowerCase().startsWith('en') ? 'Close notification' : '关闭提示'

  const item: ToastItem = {
    id: nextId++,
    message: text,
    kind,
    count: 1,
    duration: wait,
    remaining: wait,
    startedAt: Date.now(),
    el: null as unknown as HTMLDivElement,
    textEl: null as unknown as HTMLDivElement,
    countEl: null as unknown as HTMLSpanElement,
    timer: null,
    closing: false,
  }
  const el = createItemEl(item, closeLabel)
  item.el = el
  item.textEl = el.children[1] as HTMLDivElement
  item.countEl = el.children[2] as HTMLSpanElement

  items.push(item)
  // 新消息插到队列最上方（最新优先），只插入新节点，不动已有 DOM 节点（避免已有卡片重播动画）
  const h = ensureHost()
  if (h.firstChild) h.insertBefore(el, h.firstChild)
  else h.appendChild(el)

  schedule(item, wait)
  trimOverflow()
}

import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

/** shadcn/ui 类名合并工具 */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/**
 * 复制文本到剪贴板（带回退）。
 * WebView2 下 navigator.clipboard 在某些安全上下文下不可用，
 * 回退到 document.execCommand('copy')。
 *
 * 回退返回 false 表示复制**没有生效**（焦点被抢、权限被拒等），必须抛错，
 * 否则调用方会把失败当成功提示「已复制」（issue #38）。
 */
export async function copyText(text: string): Promise<void> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
      return
    }
  } catch {
    // 回退到 execCommand
  }
  const ta = document.createElement('textarea')
  ta.value = text
  ta.style.position = 'fixed'
  ta.style.opacity = '0'
  document.body.appendChild(ta)
  ta.focus()
  ta.select()
  let ok = false
  try {
    ok = document.execCommand('copy')
  } finally {
    document.body.removeChild(ta)
  }
  if (!ok) throw new Error('copy_failed')
}

/**
 * 大数字自适应压缩与进位格式化：
 * - 默认阈值 1,000,000（百万以下保持完整千分位，如 42,935）；
 * - 超出阈值按中英体系自适应进位（中文：万/亿；英文：M/B）；
 * - 返回 compact（简写文本）、full（完整千分位文本）、isCompact（是否被压缩，用于按需展示 Tooltip）。
 */
export function formatCompactNumber(
  val: number | string,
  unitSystem: 'cjk' | 'si' = 'cjk',
  threshold = 1_000_000,
): { compact: string; full: string; isCompact: boolean } {
  const n = typeof val === 'number' ? val : Number(val)
  if (isNaN(n)) {
    const s = String(val ?? '')
    return { compact: s, full: s, isCompact: false }
  }

  const full = n.toLocaleString()
  if (Math.abs(n) < threshold) {
    return { compact: full, full, isCompact: false }
  }

  const trim = (x: number, digits = 2) => x.toFixed(digits).replace(/\.?0+$/, '')
  let compact = full

  if (unitSystem === 'cjk') {
    if (n >= 1e8) {
      compact = `${trim(n / 1e8, 2)}亿`
    } else if (n >= 1e4) {
      compact = `${trim(n / 1e4, 1)}万`
    }
  } else {
    if (n >= 1e9) {
      compact = `${trim(n / 1e9, 2)}B`
    } else if (n >= 1e6) {
      compact = `${trim(n / 1e6, 2)}M`
    } else if (n >= 1e3) {
      compact = `${trim(n / 1e3, 1)}k`
    }
  }

  return { compact, full, isCompact: true }
}

/**
 * Token 用量快速紧凑格式化（适用于模型排行、小字号提示行等空间紧凑场景）：
 * - < 1,000: 原样输出
 * - 1,000 ~ 999,999: 如 12.5k
 * - 1,000,000 ~ 999,999,999: 如 3.2M (英文) 或 320.5万 / 3.2亿 (中文)
 * - ≥ 1,000,000,000: 如 7.61B (英文) 或 76.14亿 (中文)
 */
export function formatTokensShort(n: number, unitSystem: 'cjk' | 'si' = 'cjk'): string {
  if (!n || n < 1000) return String(n || 0)
  const trim = (x: number, digits = 1) => x.toFixed(digits).replace(/\.?0+$/, '')

  if (unitSystem === 'cjk') {
    if (n >= 1e8) return `${trim(n / 1e8, 2)}亿`
    if (n >= 1e4) return `${trim(n / 1e4, 1)}万`
    return `${trim(n / 1000, 1)}k`
  }

  if (n >= 1e9) return `${trim(n / 1e9, 2)}B`
  if (n >= 1e6) return `${trim(n / 1e6, 2)}M`
  return `${trim(n / 1000, 1)}k`
}

/** 字节紧凑格式化：147624.4 -> 144.2 KB */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || isNaN(bytes)) return '—'
  if (bytes < 1024) return `${bytes.toFixed(0)} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

/**
 * 百分比格式化（防伪 100% 满格展示）：
 * - 接收 0 ~ 1 之间的比率（如 0.9995）
 * - rate == null 或 isNaN(rate) 时返回 '—'
 * - 真实达到 100%（rate >= 1 且未被 isNotFull 显式标记）时才显示 '100.0%'
 * - 未完全达到 100%（rate < 1 或 isNotFull 为 true）时，若四舍五入进位为 100.0%，
 *   封顶显示为 '99.9%'（对应 digits 位数），杜绝「分子 < 分母却显示 100.0%」的视觉误解
 */
export function formatPercent(
  rate: number | null | undefined,
  digits = 1,
  options?: { isNotFull?: boolean },
): string {
  if (rate == null || isNaN(rate)) return '—'
  if (rate <= 0) return `${(0).toFixed(digits)}%`

  const isNotFull = options?.isNotFull ?? (rate < 1)
  if (!isNotFull && rate >= 1) return `${(100).toFixed(digits)}%`

  const p = rate * 100
  const s = p.toFixed(digits)
  if (isNotFull && Number(s) >= 100) {
    // 实际未满（如 2056/2057），但四舍五入进位到了 100.0%，封顶显示为 99.9%
    const cap = 100 - Math.pow(10, -digits)
    return `${cap.toFixed(digits)}%`
  }
  return `${s}%`
}

/**
 * 版本号归一化：剥掉 tag 形态的 `v` 前缀，得到与 package.json / Cargo.toml /
 * 引擎 `panel.__version__` 一致的纯 semver（如 `0.11.0`）。
 *
 * 为什么需要：更新检查的三条来源形态不一致 —— Tauri Updater 的 `update.version`
 * （来自 latest.json）是纯 semver，而 GitHub API 的 `tag_name` 是 `v0.11.0`。
 * 界面模板统一写成 `v{v}`，不归一化就会出现「更新到 vv0.11.0」（实测）。
 * Release 链接需要 tag 形态，由调用方显式拼 `v`。
 *
 * 空值/空白 → undefined（不返回空串，避免调用方把它当有效版本渲染成 `v`）。
 */
export function normalizeVersion(v?: string | null): string | undefined {
  const s = String(v ?? '').trim().replace(/^v/i, '')
  return s || undefined
}

/**
 * 完整 SemVer 2.0 优先级比较（含预发布标识），返回值语义同 Array#sort 比较器。
 *
 * 为什么不能用「按 `.` 切开再 parseInt」：那种写法会把 `0.22.0-beta.1` 的
 * `0-beta` 解析成 0，于是 `0.22.0-beta.1` 与 `0.22.0` 判为相等、
 * `0.23.0-beta.1` 与 `0.22.9` 的相对关系也失真。后果是具体的：
 *  - 用户在 Beta 通道装过 `0.23.0-beta.1` 后关掉 Beta，稳定源 `0.22.x`
 *    会被误判成「有新版」→ 顶栏提示「更新到 v0.22.9」，点下去就是**降级**；
 *  - Beta 通道里 `0.23.0-beta.2` 与 `0.23.0-beta.10` 会排成后者更小，
 *    选不到真正的最新预发布。
 *
 * 规则（SemVer §11）：主次修订按数值比；有预发布 < 无预发布；预发布逐段比，
 * 纯数字段按数值比且小于字母数字段，字母数字段按 ASCII 字典序，段数少者更小。
 * 非法版本返回 0（调用方应先用 normalizeVersion 判空，不要让脏值参与排序）。
 */
export function compareSemver(a?: string | null, b?: string | null): number {
  const parse = (raw?: string | null) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
      String(raw ?? '').trim(),
    )
    if (!m) return null
    return {
      core: [Number(m[1]), Number(m[2]), Number(m[3])] as const,
      pre: m[4] ? m[4].split('.') : ([] as string[]),
    }
  }
  const pa = parse(a)
  const pb = parse(b)
  if (!pa || !pb) return 0
  for (let i = 0; i < 3; i++) {
    if (pa.core[i] !== pb.core[i]) return pa.core[i] < pb.core[i] ? -1 : 1
  }
  if (!pa.pre.length && !pb.pre.length) return 0
  if (!pa.pre.length) return 1
  if (!pb.pre.length) return -1
  for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
    const x = pa.pre[i]
    const y = pb.pre[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    const xn = /^\d+$/.test(x)
    const yn = /^\d+$/.test(y)
    if (xn && yn) {
      const d = Number(x) - Number(y)
      if (d) return d < 0 ? -1 : 1
    } else if (xn) {
      return -1
    } else if (yn) {
      return 1
    } else if (x !== y) {
      return x < y ? -1 : 1
    }
  }
  return 0
}


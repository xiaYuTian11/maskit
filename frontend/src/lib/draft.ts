import { useEffect, useState } from 'react'
import type React from 'react'
import { isTauri } from '@/lib/shield-fetch'

/**
 * 界面草稿与路由记忆（配合桌面壳「托盘闲置释放 WebView2」使用）。
 *
 * 为什么放 localStorage 而不是内存或 sessionStorage：
 * - Tauri 的 WebView2 user-data-folder 是持久化在磁盘上的，窗口 `destroy()` 销毁后
 *   localStorage 仍保留，下一次唤起重建窗口、加载页面时能立即读回；
 * - sessionStorage 绑定单个 WebView 实例的生命周期，窗口一销毁就没了，不能用。
 *
 * 安全与边界约束：
 * - **只接纯本地未提交的输入框文本**（如搜索词、待添加域名草稿）；
 * - **绝不接** API Key / Token / 密码输入框，也绝不覆盖服务端已保存的 `cfg` 配置；
 * - 默认 30 分钟过期、空串自动删除键，所有 localStorage 读写包 try/catch 不抛异常。
 */

const LAST_ROUTE_KEY = 'maskit.ui.lastRoute'
const DEFAULT_DRAFT_TTL_MS = 30 * 60 * 1000
const LAST_ROUTE_TTL_MS = 24 * 60 * 60 * 1000

interface DraftEnvelope {
  v: string
  ts: number
}

export function loadDraft(key: string, maxAgeMs = DEFAULT_DRAFT_TTL_MS): string | null {
  try {
    const raw = window.localStorage.getItem(key)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<DraftEnvelope> | null
    if (!parsed || typeof parsed.v !== 'string' || typeof parsed.ts !== 'number') {
      window.localStorage.removeItem(key)
      return null
    }
    if (Date.now() - parsed.ts > maxAgeMs) {
      window.localStorage.removeItem(key)
      return null
    }
    return parsed.v
  } catch {
    return null
  }
}

export function saveDraft(key: string, value: string): void {
  try {
    if (!value) {
      window.localStorage.removeItem(key)
      return
    }
    const env: DraftEnvelope = { v: value, ts: Date.now() }
    window.localStorage.setItem(key, JSON.stringify(env))
  } catch {
    // 存储不可用或配额满时静默忽略，不影响正常输入
  }
}

/**
 * 与 useState<string> 用法完全兼容的草稿 state：组件卸载（或 WebView2 被销毁重建）后
 * 只要在有效期内重新挂载，即恢复上次未提交文本；清空为空串时自动清理 localStorage。
 */
export function useDraftState(
  key: string,
  initial = '',
  maxAgeMs = DEFAULT_DRAFT_TTL_MS,
): [string, React.Dispatch<React.SetStateAction<string>>] {
  const [value, setValue] = useState<string>(() => loadDraft(key, maxAgeMs) ?? initial)
  useEffect(() => {
    saveDraft(key, value)
  }, [key, value])
  return [value, setValue]
}

function isSafeInternalRoute(path: unknown): path is string {
  return (
    typeof path === 'string' &&
    path.startsWith('/') &&
    !path.startsWith('//') &&
    path.length <= 512
  )
}

/** 桌面端路由变化时记录最后所在页面（含 ?tab= 等 query），供窗口销毁重建后恢复 */
export function rememberLastRoute(pathname: string, search: string): void {
  if (!isTauri()) return
  const p = `${pathname}${search || ''}`
  if (!isSafeInternalRoute(p)) return
  try {
    window.localStorage.setItem(LAST_ROUTE_KEY, JSON.stringify({ p, ts: Date.now() }))
  } catch {
    // 忽略
  }
}

/**
 * 窗口重建后首次挂载前调用：恢复上次所在页面。
 * 只在当前 URL 没带明确路由 hash（空或 '#/'）且 URL 自身无 query 参数时恢复，
 * 绝不覆盖外部深链（例如 `#/logs?...`）或带特殊参数的启动跳转。
 */
export function restoreLastRoute(): void {
  if (!isTauri()) return
  try {
    const hash = window.location.hash
    if (hash && hash !== '#' && hash !== '#/') return
    if (window.location.search) return
    const raw = window.localStorage.getItem(LAST_ROUTE_KEY)
    if (!raw) return
    const parsed = JSON.parse(raw) as { p?: unknown; ts?: unknown } | null
    if (!parsed || typeof parsed.ts !== 'number' || Date.now() - parsed.ts > LAST_ROUTE_TTL_MS) {
      window.localStorage.removeItem(LAST_ROUTE_KEY)
      return
    }
    if (!isSafeInternalRoute(parsed.p) || parsed.p === '/') return
    window.history.replaceState(null, '', `${window.location.pathname}${window.location.search}#${parsed.p}`)
  } catch {
    // 恢复失败保持默认首页，绝不阻塞应用启动
  }
}

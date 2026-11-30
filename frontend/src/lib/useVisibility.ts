import { useState, useEffect } from 'react'
import { useQueryClient } from '@tanstack/react-query'

/**
 * 同步根节点可见性标记类：隐藏（托盘/最小化/后台标签页）时冻结全局 CSS 动画与过渡，
 * 跨 Windows WebView2、macOS WKWebView、Linux WebKitGTK 及容器浏览器一致生效。
 */
export function syncDocumentVisibilityClass(): boolean {
  if (typeof document === 'undefined') return false
  const isHidden = Boolean(document.hidden)
  document.documentElement.classList.toggle('is-page-hidden', isHidden)
  return isHidden
}

/**
 * 页面可见性钩子
 * - hidden：页面是否隐藏（最小化 / 切到其他标签页）
 * - 页面从隐藏变为可见时，自动触发 queryClient.invalidateQueries() 刷新当前活跃查询
 * - 用法：
 *   const { hidden } = useVisibility()
 *   useQuery({
 *     queryKey: ['recentLogs'],
 *     queryFn: getLogs,
 *     refetchInterval: hidden ? false : 5000,
 *   })
 */
export function useVisibility() {
  const [hidden, setHidden] = useState(() => (typeof document !== 'undefined' ? document.hidden : false))
  const queryClient = useQueryClient()

  useEffect(() => {
    const handle = () => {
      const isHidden = syncDocumentVisibilityClass()
      setHidden(isHidden)
      if (!isHidden) {
        // 重新可见时立即唤醒并刷新活跃查询，无需修改 queryKey 污染缓存
        queryClient.invalidateQueries()
      }
    }
    syncDocumentVisibilityClass()
    document.addEventListener('visibilitychange', handle)
    window.addEventListener('pageshow', handle)
    return () => {
      document.removeEventListener('visibilitychange', handle)
      window.removeEventListener('pageshow', handle)
    }
  }, [queryClient])

  return { hidden }
}

import * as React from "react"
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from "lucide-react"

import { cn } from "@/lib/utils"
import { tt } from "@/lib/i18n"

export type AlertVariant = 'info' | 'success' | 'warning' | 'destructive'

const VARIANT_STYLES: Record<AlertVariant, { box: string; icon: string; iconNode: React.ReactNode }> = {
  info: {
    box: "border-primary/25 border-l-[3px] border-l-primary bg-primary/[0.06] text-foreground shadow-[inset_0_0.5px_0_rgb(255_255_255_/_0.08)]",
    icon: "text-primary-ink",
    iconNode: <Info className="h-4 w-4" aria-hidden="true" />,
  },
  success: {
    box: "border-success/25 border-l-[3px] border-l-success bg-success/[0.07] text-foreground shadow-[inset_0_0.5px_0_rgb(255_255_255_/_0.08)]",
    icon: "text-success-ink",
    iconNode: <CheckCircle2 className="h-4 w-4" aria-hidden="true" />,
  },
  warning: {
    box: "border-warning/30 border-l-[3px] border-l-warning bg-warning/[0.08] text-foreground shadow-[inset_0_0.5px_0_rgb(255_255_255_/_0.08)]",
    icon: "text-warning-ink",
    iconNode: <AlertTriangle className="h-4 w-4" aria-hidden="true" />,
  },
  destructive: {
    box: "border-destructive/30 border-l-[3px] border-l-destructive bg-destructive/[0.07] text-foreground shadow-[inset_0_0.5px_0_rgb(255_255_255_/_0.08)]",
    icon: "text-destructive-ink",
    iconNode: <AlertCircle className="h-4 w-4" aria-hidden="true" />,
  },
}

export interface AlertProps extends React.HTMLAttributes<HTMLDivElement> {
  variant?: AlertVariant
  /** 覆盖默认状态图标；传 null 可隐藏图标 */
  icon?: React.ReactNode | null
  /** 传入后在右侧显示关闭按钮 */
  onClose?: () => void
  /** 右侧操作区（如按钮、链接） */
  action?: React.ReactNode
  /** 右侧关闭按钮的无障碍标签（由调用方传本地化文案，避免 UI 原语反向依赖页面词典） */
  closeLabel?: string
}

const Alert = React.forwardRef<HTMLDivElement, AlertProps>(
  ({ className, variant = 'info', icon, onClose, action, closeLabel, children, ...props }, ref) => {
    const style = VARIANT_STYLES[variant] || VARIANT_STYLES.info
    const resolvedIcon = icon === undefined ? style.iconNode : icon
    return (
      <div
        ref={ref}
        role={variant === 'destructive' || variant === 'warning' ? 'alert' : 'status'}
        className={cn(
          "relative flex w-full items-start gap-3 rounded-xl border px-4 py-3 text-sm leading-relaxed shadow-sm",
          style.box,
          className
        )}
        {...props}
      >
        {resolvedIcon && (
          <span className={cn("mt-0.5 flex shrink-0 items-center", style.icon)}>{resolvedIcon}</span>
        )}
        <div className="min-w-0 flex-1 space-y-1">{children}</div>
        {(action || onClose) && (
          <div className="flex shrink-0 items-center gap-1.5 self-center">
            {action}
            {onClose && (
              <button
                type="button"
                onClick={onClose}
                aria-label={closeLabel || tt('common.close')}
                className="inline-flex h-7 w-7 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/40"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        )}
      </div>
    )
  },
)
Alert.displayName = "Alert"

const AlertTitle = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement>
>(({ className, ...props }, ref) => (
  <div
    ref={ref}
    className={cn("font-semibold leading-snug tracking-tight text-foreground", className)}
    {...props}
  />
))
AlertTitle.displayName = "AlertTitle"

const AlertDescription = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement>
>(({ className, ...props }, ref) => (
  <div
    ref={ref}
    className={cn("text-xs leading-relaxed text-muted-foreground", className)}
    {...props}
  />
))
AlertDescription.displayName = "AlertDescription"

export { Alert, AlertTitle, AlertDescription }

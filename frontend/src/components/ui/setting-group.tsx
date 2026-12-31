import * as React from 'react'
import { cn } from '@/lib/utils'

export interface SettingGroupProps extends Omit<React.HTMLAttributes<HTMLDivElement>, 'title'> {
  title?: React.ReactNode
  description?: React.ReactNode
  action?: React.ReactNode
  children: React.ReactNode
}

/**
 * macOS Inset Grouped List 风格设置分组容器。
 * 用柔和单层玻璃卡 + 极细 divide-y 行分隔，彻底终结 Card-in-Card 套娃。
 */
export function SettingGroup({
  title,
  description,
  action,
  children,
  className,
  ...props
}: SettingGroupProps) {
  return (
    <section className={cn('space-y-2', className)} {...props}>
      {(title || description || action) && (
        <div className="flex items-end justify-between gap-3 px-1">
          <div className="min-w-0">
            {title && (
              <h3 className="text-[13px] font-semibold tracking-tight text-foreground">
                {title}
              </h3>
            )}
            {description && (
              <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">
                {description}
              </p>
            )}
          </div>
          {action && <div className="shrink-0">{action}</div>}
        </div>
      )}
      <div className="overflow-hidden rounded-xl border border-border/65 bg-card shadow-card divide-y divide-border/45">
        {children}
      </div>
    </section>
  )
}

export interface SettingRowProps extends React.HTMLAttributes<HTMLDivElement> {
  label: React.ReactNode
  description?: React.ReactNode
  control?: React.ReactNode
  align?: 'center' | 'start'
}

export function SettingRow({
  label,
  description,
  control,
  align = 'center',
  className,
  children,
  ...props
}: SettingRowProps) {
  return (
    <div
      className={cn(
        'flex flex-col gap-2 px-4 py-3 sm:flex-row sm:justify-between sm:gap-6',
        align === 'start' ? 'sm:items-start' : 'sm:items-center',
        className,
      )}
      {...props}
    >
      <div className="min-w-0 flex-1 space-y-0.5">
        <div className="text-[13px] font-medium leading-snug text-foreground">{label}</div>
        {description && (
          <div className="text-xs leading-relaxed text-muted-foreground">{description}</div>
        )}
        {children}
      </div>
      {control && <div className="flex shrink-0 items-center gap-2">{control}</div>}
    </div>
  )
}

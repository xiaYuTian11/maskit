import * as React from 'react'
import { cn } from '@/lib/utils'

export interface SegmentedOption<T extends string = string> {
  value: T
  label: React.ReactNode
  title?: string
  disabled?: boolean
}

export interface SegmentedControlProps<T extends string = string> {
  value: T
  onChange: (value: T) => void
  options: Array<SegmentedOption<T>>
  size?: 'sm' | 'md'
  className?: string
  ariaLabel?: string
}

/**
 * 统一分段控制器原语：替换全站 3 套手写胶囊与外圆内方瑕疵。
 * 严格遵循圆角阶梯：外容器 rounded-lg，内滑块 rounded-md（同心嵌套感）。
 */
export function SegmentedControl<T extends string = string>({
  value,
  onChange,
  options,
  size = 'sm',
  className,
  ariaLabel,
}: SegmentedControlProps<T>) {
  const pad = size === 'sm' ? 'px-2.5 py-1 text-xs' : 'px-3 py-1.5 text-[13px]'
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={cn(
        'inline-flex items-center gap-0.5 rounded-lg border border-border/50 bg-[hsl(var(--surface-inset))] p-0.5',
        className,
      )}
    >
      {options.map((opt) => {
        const active = opt.value === value
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={active}
            disabled={opt.disabled}
            title={opt.title}
            onClick={() => onChange(opt.value)}
            className={cn(
              'inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md font-medium transition-[background-color,color,box-shadow] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/45 disabled:pointer-events-none disabled:opacity-50',
              pad,
              active
                ? 'bg-card text-foreground shadow-[0_1px_2px_rgb(0_0_0_/_0.08),inset_0_0.5px_0_rgb(255_255_255_/_0.22)]'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            {opt.label}
          </button>
        )
      })}
    </div>
  )
}

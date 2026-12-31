import * as React from "react"
import { Slot } from "@radix-ui/react-slot"
import { cva, type VariantProps } from "class-variance-authority"
import { Loader2 } from "lucide-react"

import { cn } from "@/lib/utils"

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg text-sm font-medium transition-[background-color,border-color,box-shadow,color,transform] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/45 focus-visible:ring-offset-1 focus-visible:ring-offset-background active:scale-[0.99] disabled:pointer-events-none disabled:opacity-50 disabled:active:scale-100 [&_svg]:pointer-events-none [&_svg]:shrink-0",
  {
    variants: {
      variant: {
    default:
          "bg-gradient-to-b from-primary to-primary/90 text-primary-foreground shadow-[inset_0_1px_0_0_rgb(255_255_255_/_0.24),0_1px_2px_rgb(0_0_0_/_0.14)] hover:brightness-105",
        destructive:
          "bg-gradient-to-b from-destructive to-destructive/90 text-destructive-foreground shadow-[inset_0_1px_0_0_rgb(255_255_255_/_0.18),0_1px_2px_rgb(0_0_0_/_0.14)] hover:brightness-105",
        warning:
          "border border-warning/45 bg-warning/15 text-warning-ink shadow-[inset_0_1px_0_0_rgb(255_255_255_/_0.14)] hover:bg-warning/25",
        outline:
          "border border-border/80 bg-card/85 shadow-[inset_0_0.5px_0_0_rgb(255_255_255_/_0.12),0_1px_2px_rgb(0_0_0_/_0.05)] hover:border-foreground/25 hover:bg-accent/70 hover:text-accent-foreground",
        secondary:
          "bg-secondary text-secondary-foreground hover:bg-accent",
        ghost: "hover:bg-accent/75 hover:text-accent-foreground",
        link: "text-primary-ink underline-offset-4 hover:underline",
      },
      size: {
        default: "h-9 px-4 py-2",
        sm: "h-8 rounded-md px-3 text-xs",
        // xs：词条 chip 旁的操作（+ 词 / 删除 / 小标签按钮）。
        // 此前是 `size="sm" className="h-7 text-2xs"` 散落 20+ 处，
        // 高度与字号各写一遍，改一处漏一处。
        xs: "h-7 rounded-md px-2 text-2xs",
        // 2xs：词条 chip / 表格行内的微型按钮（+ 词、删除、复制）
        '2xs': "h-6 rounded-md px-2 text-2xs",
        lg: "h-10 rounded-lg px-8",
        icon: "h-9 w-9",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  }
)

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>, VariantProps<typeof buttonVariants> {
  asChild?: boolean
  /** 开启 loading 态：显示旋转图标 + 禁用 + 内容半透明。用于耗时操作（启停代理、导出/清空日志、审计清空等）给用户即时反馈，避免「点击了没反应」的困惑。 */
  loading?: boolean
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, loading = false, disabled, children, ...props }, ref) => {
    if (asChild) {
      return (
        <Slot
          className={cn(buttonVariants({ variant, size, className }))}
          ref={ref}
          {...props}
        >
          {children}
        </Slot>
      )
    }
    return (
      <button
        className={cn(
          buttonVariants({ variant, size, className }),
          loading && "cursor-progress opacity-80",
        )}
        ref={ref}
        disabled={disabled || loading}
        {...props}
      >
        {loading && <Loader2 className="size-4 animate-spin" />}
        {children}
      </button>
    )
  },
)
Button.displayName = "Button"

export { Button, buttonVariants }

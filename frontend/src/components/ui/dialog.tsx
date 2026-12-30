import * as React from "react"
import * as DialogPrimitive from "@radix-ui/react-dialog"
import { X } from "lucide-react"

import { cn } from "@/lib/utils"
import { tt } from "@/lib/i18n"

const Dialog = DialogPrimitive.Root

const DialogTrigger = DialogPrimitive.Trigger

const DialogPortal = DialogPrimitive.Portal

const DialogClose = DialogPrimitive.Close

const DialogOverlay = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Overlay>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Overlay>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Overlay
    ref={ref}
    className={cn(
      "anim-overlay-in fixed inset-0 z-50 bg-black/40 backdrop-blur-[2px] dark:bg-black/65 dark:backdrop-blur-sm",
      className
    )}
    {...props}
  />
))
DialogOverlay.displayName = DialogPrimitive.Overlay.displayName

// @guard G203 弹窗系统结构化卡片分组，立体深邃阴影与边缘光晕
const DialogContent = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>
>(({ className, children, onPointerDownOutside, onInteractOutside, ...props }, ref) => {
  const isCustomChrome =
    typeof document !== 'undefined' && document.documentElement.dataset.windowChrome === 'custom'
  const isTitlebarTarget = (target: EventTarget | null) =>
    target instanceof Element && Boolean(target.closest('[data-window-controls], [data-dialog-drag-region]'))
  return (
    <DialogPortal>
      <DialogOverlay />
      {isCustomChrome && (
        <div
          data-tauri-drag-region
          data-dialog-drag-region="true"
          aria-hidden="true"
          className="pointer-events-auto fixed inset-x-0 top-0 z-[55] h-14 select-none"
        />
      )}
      <DialogPrimitive.Content
        ref={ref}
        className={cn(
          "anim-dialog-in dialog-surface fixed left-[50%] top-[50%] z-[58] flex max-h-[90vh] w-[calc(100vw-2rem)] max-w-lg translate-x-[-50%] translate-y-[-50%] flex-col overflow-hidden rounded-2xl border border-border/70 p-0 shadow-modal",
          className
        )}
        onPointerDownOutside={(event) => {
          if (isCustomChrome && isTitlebarTarget(event.target)) {
            event.preventDefault()
            return
          }
          onPointerDownOutside?.(event)
        }}
        onInteractOutside={(event) => {
          if (isCustomChrome && isTitlebarTarget(event.target)) {
            event.preventDefault()
            return
          }
          onInteractOutside?.(event)
        }}
        {...props}
      >
        {/*
          外壳 overflow-hidden 固定不滚（同时不改动 children 之间的父子关系，保护 <form> 内 submit）。
          内层滚动容器负责滚动；DialogHeader / DialogFooter 的 sticky 相对该滚动容器吸顶/吸底。
        */}
        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-x-hidden overflow-y-auto px-5 pt-5 sm:px-6 sm:pt-6 [&>*:last-child:not(.dialog-footer-chrome)]:mb-5 sm:[&>*:last-child:not(.dialog-footer-chrome)]:mb-6">
          {children}
        </div>
        <DialogPrimitive.Close className="absolute right-3.5 top-3.5 z-20 inline-flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-accent/85 hover:text-foreground focus:outline-none focus-visible:ring-2 focus-visible:ring-ring/45 disabled:pointer-events-none">
          <X className="h-4 w-4" />
          <span className="sr-only">{tt('common.close')}</span>
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
    </DialogPortal>
  )
})
DialogContent.displayName = DialogPrimitive.Content.displayName

const DialogHeader = ({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) => (
  <div
    className={cn(
      "dialog-chrome sticky top-0 z-10 -mx-5 -mt-5 flex flex-col space-y-1.5 rounded-t-2xl border-b border-border/50 px-5 pb-3.5 pr-12 pt-5 text-left sm:-mx-6 sm:-mt-6 sm:px-6 sm:pt-6",
      className
    )}
    {...props}
  />
)
DialogHeader.displayName = "DialogHeader"

const DialogFooter = ({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) => (
  <div
    className={cn(
      "dialog-chrome dialog-footer-chrome sticky bottom-0 z-10 -mx-5 mt-1 flex flex-col-reverse gap-2 border-t border-border/50 px-5 pb-5 pt-3.5 sm:-mx-6 sm:flex-row sm:items-center sm:justify-end sm:px-6 sm:pb-6",
      className
    )}
    {...props}
  />
)
DialogFooter.displayName = "DialogFooter"

const DialogTitle = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn(
      "pr-1 text-base font-semibold leading-snug tracking-tight sm:text-lg",
      className
    )}
    {...props}
  />
))
DialogTitle.displayName = DialogPrimitive.Title.displayName

const DialogDescription = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Description>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Description
    ref={ref}
    className={cn("text-sm text-muted-foreground", className)}
    {...props}
  />
))
DialogDescription.displayName = DialogPrimitive.Description.displayName

export {
  Dialog,
  DialogPortal,
  DialogOverlay,
  DialogTrigger,
  DialogClose,
  DialogContent,
  DialogHeader,
  DialogFooter,
  DialogTitle,
  DialogDescription,
}

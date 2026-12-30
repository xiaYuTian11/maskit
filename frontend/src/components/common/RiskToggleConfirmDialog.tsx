import { AlertTriangle } from 'lucide-react'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { useI18n } from '@/lib/i18n'
import { riskConfirmDescKey } from '@/lib/risk-toggle'

/**
 * 安全/隐私敏感开关二次确认弹窗（Settings 与 Dashboard 共用，映射表见 `@/lib/risk-toggle`）。
 * 只在朝降低保护或扩大暴露面的方向切换时弹出；反向恢复保护不拦截。
 */
export interface PendingRiskToggle {
  key: string
  label: string
  value: boolean
  onConfirm: () => void
}

export function RiskToggleConfirmDialog({
  pending,
  onClose,
  busy = false,
}: {
  pending: PendingRiskToggle | null
  onClose: () => void
  busy?: boolean
}) {
  const { t } = useI18n()
  const descKey = pending ? riskConfirmDescKey(pending.key, pending.value) : null
  return (
    <Dialog
      open={Boolean(pending && descKey)}
      onOpenChange={(open) => {
        if (!open) onClose()
      }}
    >
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-destructive-ink">
            <AlertTriangle className="h-5 w-5 shrink-0" />
            {t('riskToggle.title')}
          </DialogTitle>
          <DialogDescription>
            {pending?.label ? `${t('riskToggle.itemLabel')}${pending.label}` : t('riskToggle.title')}
          </DialogDescription>
        </DialogHeader>
        <Alert variant="warning">
          <AlertDescription className="text-foreground/90">
            <span className="block leading-relaxed">{descKey ? t(descKey) : ''}</span>
            <span className="mt-1.5 block text-xs text-muted-foreground">{t('riskToggle.recommendKeep')}</span>
          </AlertDescription>
        </Alert>
        <DialogFooter>
          <Button size="sm" variant="outline" onClick={onClose} disabled={busy}>
            {t('common.cancel')}
          </Button>
          <Button
            size="sm"
            variant="destructive"
            loading={busy}
            onClick={() => {
              const fn = pending?.onConfirm
              onClose()
              fn?.()
            }}
          >
            {t('riskToggle.confirmBtn')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

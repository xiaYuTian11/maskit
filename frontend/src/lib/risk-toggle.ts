/**
 * 安全/隐私敏感开关「降低保护方向」二次确认映射（纯函数，供 Settings 与 Dashboard 共用）。
 */
export function riskConfirmDescKey(key: string, nextValue: boolean): string | null {
  if (key === 'filter_enabled' && nextValue === false) return 'riskToggle.filterOffDesc'
  if (key === 'fail_closed' && nextValue === false) return 'riskToggle.failClosedOffDesc'
  if (key === 'response_scan' && nextValue === false) return 'riskToggle.responseScanOffDesc'
  if (key === 'record_plaintext_words' && nextValue === true) return 'riskToggle.recordPlaintextOnDesc'
  if (key === 'origin_check' && nextValue === false) return 'riskToggle.originCheckOffDesc'
  if (key === 'lan_access' && nextValue === true) return 'riskToggle.lanAccessOnDesc'
  return null
}

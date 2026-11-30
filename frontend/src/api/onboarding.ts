/** Local ingress evidence; observing a request does not authenticate a host process. */
import { shieldFetch } from '@/lib/shield-fetch'

export interface Verification {
  ok: boolean
  id?: string
  ingress?: 'proxy' | 'ext'
  upstream?: string
  mode?: 'marker' | 'window'
  status: 'idle' | 'pending' | 'observed' | 'expired' | 'stale'
  marker?: string | null
  started_at?: number
  expires_at?: number
  evidence?: { seq: number; ts: number; sid?: string; decision?: string; completeness?: string }
}

export function getVerification(): Promise<Verification> {
  return shieldFetch('/api/onboarding/verification')
}

export function startVerification(ingress: 'proxy' | 'ext', upstream: string, mode: 'marker' | 'window'): Promise<Verification> {
  return shieldFetch('/api/onboarding/verification', {
    method: 'POST', body: JSON.stringify({ ingress, upstream, mode }),
  })
}

export interface UiHints {
  whats_new_seen_version: string
  whats_new_seen_features: string[]
  onboarding_completed: boolean
}

export function getUiHints(): Promise<{ ok: boolean; ui_hints: UiHints }> {
  return shieldFetch('/api/onboarding/hints')
}

export function saveUiHints(patch: Partial<UiHints>): Promise<{ ok: boolean; ui_hints: UiHints }> {
  return shieldFetch('/api/onboarding/hints', {
    method: 'POST',
    body: JSON.stringify(patch),
  })
}

export const ID_PATTERN = /^[a-zA-Z0-9_-]+$/;

export const LIMITS = {
  idMax: 128,
  displayNameMax: 100,
  emailMax: 200,
  organizationMax: 120,
  targetLabelMax: 300,
  verdictMax: 80,
  summaryMax: 1000,
  indicatorsMax: 15,
  recommendationsMax: 10,
  indicatorItemMax: 280,
  incidentTitleMax: 180,
  incidentDescMax: 1500,
  incidentNotesMax: 2000,
  relatedScansMax: 20,
  reportTitleMax: 180,
  reportBodyMax: 12000,
  auditSummaryMax: 400,
  maxImageBytes: 12 * 1024 * 1024,
  maxVideoBytes: 40 * 1024 * 1024,
  maxAudioBytes: 25 * 1024 * 1024,
  maxNetworkBytes: 15 * 1024 * 1024,
} as const;

export function makeSafeId(prefix: string): string {
  const cleanPrefix = prefix.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 20) || 'rec';
  const rand = typeof crypto !== 'undefined' && 'randomUUID' in crypto
    ? crypto.randomUUID().replace(/-/g, '').slice(0, 14)
    : Math.random().toString(36).slice(2, 16);
  const ts = Date.now().toString(36);
  return `${cleanPrefix}_${ts}_${rand}`.slice(0, LIMITS.idMax);
}

export function clampScore(val: number): number {
  if (!Number.isFinite(val)) return 0;
  return Math.max(0, Math.min(100, Math.round(val * 10) / 10));
}

export function truncate(str: string, maxLen: number): string {
  if (typeof str !== 'string') return '';
  const trimmed = str.trim();
  return trimmed.length <= maxLen ? trimmed : trimmed.slice(0, maxLen - 1) + '…';
}

export function sanitizeList(items: string[], maxItems: number, maxLen: number = LIMITS.indicatorItemMax): string[] {
  return items
    .map((s) => truncate(String(s ?? ''), maxLen))
    .filter((s) => s.length > 0)
    .slice(0, maxItems);
}

export function isValidSafeId(id: string): boolean {
  return typeof id === 'string' && id.length >= 1 && id.length <= LIMITS.idMax && ID_PATTERN.test(id);
}

export function isSafeHttpUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

export function defangUrl(raw: string): string {
  return raw
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/\./g, '[.]');
}

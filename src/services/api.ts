import type {
  HostNetworkTelemetry,
  Incident,
  LiveMonitorSummary,
  LiveTrafficEvent,
  ScanRecord,
} from '../types/aegis.ts';

export interface AssistantApiResponse {
  answer: string;
  modelUsed: string;
  thinkingSummary?: string;
  structuredFindings?: {
    keyFindings: string[];
    severityAssessment: string;
    mitigations: string[];
    limitations: string[];
  };
}

export async function analyzePhishingViaServer(payload: {
  url?: string;
  emailText?: string;
  senderHeader?: string;
  replyToHeader?: string;
  attachmentNames?: string;
  ownerId: string;
}): Promise<ScanRecord> {
  const res = await fetch('/api/v1/phishing/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `Request failed (${res.status})` }));
    throw new Error(err.error || `Phishing analysis failed (${res.status})`);
  }
  return res.json();
}

export async function analyzeNetworkCsvViaServer(payload: {
  label: string;
  csvText: string;
  ownerId: string;
}): Promise<ScanRecord> {
  const res = await fetch('/api/v1/network/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `Request failed (${res.status})` }));
    throw new Error(err.error || `Network analysis failed (${res.status})`);
  }
  return res.json();
}

export async function fetchLiveTrafficSnapshot(): Promise<{
  events: LiveTrafficEvent[];
  summary: LiveMonitorSummary;
  hostTelemetry: HostNetworkTelemetry;
  liveIngestEnabled: boolean;
}> {
  const res = await fetch('/api/v1/network/live-snapshot');
  if (!res.ok) {
    throw new Error(`Unable to fetch live traffic snapshot (${res.status})`);
  }
  return res.json();
}

export async function clearLiveTrafficBuffer(): Promise<void> {
  const res = await fetch('/api/v1/network/live-clear', { method: 'POST' });
  if (!res.ok) {
    throw new Error(`Unable to clear live traffic buffer (${res.status})`);
  }
}

/**
 * Sends three harmless real HTTP requests directly to this server so analysts can verify
 * the live telemetry middleware and anomaly rules end-to-end without simulated data.
 */
export async function runSafeLiveSelfProbe(): Promise<void> {
  await Promise.allSettled([
    fetch('/api/v1/health'),
    fetch('/.env.aegis-self-test'),
    fetch('/api/v1/models?check=safe_probe'),
  ]);
}

export async function askAegisAssistant(payload: {
  question: string;
  mode: 'standard' | 'deep_thinking';
  scans: ScanRecord[];
  incidents: Incident[];
  platformRisk: number;
}): Promise<AssistantApiResponse> {
  const compactScans = payload.scans.slice(0, 20).map((s) => ({
    id: s.id,
    module: s.module,
    targetLabel: s.targetLabel,
    verdict: s.verdict,
    riskScore: s.riskScore,
    confidence: s.confidence,
    severity: s.severity,
    engineMode: s.engineMode,
    summary: s.summary,
    indicators: s.indicators.slice(0, 5),
    createdAt: s.createdAt,
  }));

  const compactIncidents = payload.incidents.slice(0, 10).map((i) => ({
    id: i.id,
    title: i.title,
    severity: i.severity,
    status: i.status,
    riskScore: i.riskScore,
    modules: i.modules,
    description: i.description,
    notes: i.notes,
  }));

  const res = await fetch('/api/v1/assistant/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      question: payload.question,
      mode: payload.mode,
      scans: compactScans,
      incidents: compactIncidents,
      platformRisk: payload.platformRisk,
    }),
  });

  if (!res.ok) {
    const err = await res.json().catch(() => ({ error: `Request failed (${res.status})` }));
    throw new Error(err.error || `Assistant request failed (${res.status})`);
  }
  return res.json();
}

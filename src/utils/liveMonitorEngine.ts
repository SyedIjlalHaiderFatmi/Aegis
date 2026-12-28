import type {
  LiveMonitorSummary,
  LiveTrafficEvent,
  LiveTrafficSource,
  NetworkDetails,
  ScanRecord,
} from '../types/aegis.ts';
import { classifySeverity } from './riskEngine.ts';
import { clampScore, makeSafeId, sanitizeList, truncate } from './validation.ts';

const PROBE_PATH_PATTERNS: Array<{ re: RegExp; label: string; score: number }> = [
  { re: /\/\.env(\b|\.|\/|$)/i, label: 'Sensitive .env probe', score: 58 },
  { re: /\/\.git(\/|$)/i, label: 'Repository .git exposure probe', score: 55 },
  { re: /\/(wp-admin|wp-login|xmlrpc\.php|phpmyadmin|adminer)/i, label: 'CMS/DB admin scanner path', score: 50 },
  { re: /\/(etc\/passwd|proc\/self|win\.ini)/i, label: 'System file traversal probe', score: 72 },
  { re: /\/(actuator|server-status|config\.json|backup\.sql)/i, label: 'Config/debug endpoint probe', score: 46 },
];

const INJECTION_PATTERNS: Array<{ re: RegExp; label: string; score: number }> = [
  { re: /(\.\.\/|\.\.\\|%2e%2e)/i, label: 'Path traversal sequence', score: 66 },
  { re: /(<script|javascript:|onerror=|onload=)/i, label: 'XSS payload pattern', score: 64 },
  { re: /(union\s+select|or\s+1\s*=\s*1|sleep\(|drop\s+table)/i, label: 'SQL injection pattern', score: 70 },
  { re: /(\$\{jndi:|;\s*cat\s|\|\s*sh\b)/i, label: 'Command/JNDI injection cue', score: 78 },
];

const SUSPICIOUS_PORTS = new Set([23, 135, 139, 445, 1433, 3389, 4444, 5555, 5900, 6667, 8081, 31337]);

/**
 * Masks the final octet/segment of an IP address so live UI stays privacy-safe.
 */
export function maskClientIp(rawIp: string): string {
  const cleaned = (rawIp || '').replace(/^::ffff:/, '').trim();
  if (!cleaned) return 'unknown';
  if (cleaned === '::1' || cleaned === '127.0.0.1') return '127.0.0.x (local)';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned)) {
    const parts = cleaned.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.x`;
  }
  if (cleaned.includes(':')) {
    const segs = cleaned.split(':').filter(Boolean);
    return `${segs.slice(0, 3).join(':')}::x`;
  }
  return truncate(cleaned, 32);
}

/**
 * Summarizes User-Agent into a compact family label without storing raw header blobs.
 */
export function classifyUaFamily(ua?: string): string {
  if (!ua) return 'Unknown';
  const lower = ua.toLowerCase();
  if (lower.includes('sqlmap') || lower.includes('nikto') || lower.includes('nmap') || lower.includes('nuclei') || lower.includes('masscan')) {
    return 'Scanner Tool';
  }
  if (lower.includes('python') || lower.includes('curl') || lower.includes('wget') || lower.includes('go-http')) {
    return 'CLI / Script';
  }
  if (lower.includes('edg/')) return 'Edge';
  if (lower.includes('chrome/')) return 'Chrome';
  if (lower.includes('firefox/')) return 'Firefox';
  if (lower.includes('safari/')) return 'Safari';
  if (lower.includes('bot') || lower.includes('crawler') || lower.includes('spider')) return 'Bot / Crawler';
  return 'Browser / Client';
}

export interface ScoreLiveInput {
  id?: string;
  timestamp?: string;
  source: LiveTrafficSource;
  method: string;
  path: string;
  protocol: string;
  statusCode: number;
  latencyMs: number;
  bytes: number;
  clientIp: string;
  userAgent?: string;
  dstPort?: number;
  extraFlags?: string[];
  recentSameIpCount30s?: number;
  recentSameIpErrors30s?: number;
}

/**
 * Pure deterministic anomaly scorer for a single real-time HTTP or NIC-agent event.
 */
export function scoreLiveEvent(input: ScoreLiveInput): LiveTrafficEvent {
  const safePath = truncate((input.path || '/').replace(/[\r\n]/g, ''), 220);
  const decodedPath = (() => {
    try {
      return decodeURIComponent(safePath);
    } catch {
      return safePath;
    }
  })();

  const flags: string[] = Array.isArray(input.extraFlags) ? [...input.extraFlags].slice(0, 4) : [];
  let score = 0;

  // Check path probing and injection payloads
  for (const p of PROBE_PATH_PATTERNS) {
    if (p.re.test(decodedPath)) {
      score += p.score;
      flags.push(p.label);
    }
  }
  for (const p of INJECTION_PATTERNS) {
    if (p.re.test(decodedPath)) {
      score += p.score;
      flags.push(p.label);
    }
  }

  // Check scanner User-Agent
  const uaFamily = classifyUaFamily(input.userAgent);
  if (uaFamily === 'Scanner Tool') {
    score += 48;
    flags.push('Known scanner User-Agent');
  }

  // HTTP status cues
  if (input.statusCode === 401 || input.statusCode === 403) {
    score += 18;
    flags.push(`Auth/access denied (${input.statusCode})`);
  } else if (input.statusCode === 429) {
    score += 38;
    flags.push('Rate limit triggered (429)');
  } else if (input.statusCode >= 500) {
    score += 24;
    flags.push(`Server error (${input.statusCode})`);
  }

  // Optional NIC-agent port checks
  if (typeof input.dstPort === 'number' && SUSPICIOUS_PORTS.has(input.dstPort)) {
    score += 34;
    flags.push(`Sensitive/C2 port :${input.dstPort}`);
  }

  // Large transfer or slow latency anomaly
  if (input.bytes >= 2_500_000) {
    score += 18;
    flags.push(`Large transfer (${(input.bytes / 1024 / 1024).toFixed(1)} MB)`);
  }
  if (input.latencyMs >= 3000 && !safePath.includes('/assistant/chat')) {
    score += 12;
    flags.push(`High latency (${Math.round(input.latencyMs)} ms)`);
  }

  // Rolling-window velocity anomalies from same client IP
  const sameIpCount = input.recentSameIpCount30s ?? 0;
  const sameIpErrors = input.recentSameIpErrors30s ?? 0;
  if (sameIpCount >= 45) {
    score += 42;
    flags.push(`High request burst (${sameIpCount} req/30s)`);
  } else if (sameIpCount >= 25) {
    score += 20;
    flags.push(`Elevated burst (${sameIpCount} req/30s)`);
  }
  if (sameIpErrors >= 6) {
    score += 32;
    flags.push(`Repeated error probing (${sameIpErrors} 4xx/30s)`);
  }

  const finalScore = clampScore(Math.min(100, score));
  return {
    id: input.id || makeSafeId('live'),
    timestamp: input.timestamp || new Date().toISOString(),
    source: input.source,
    method: truncate((input.method || 'GET').toUpperCase(), 12),
    path: safePath,
    protocol: truncate((input.protocol || 'HTTP').toUpperCase(), 12),
    statusCode: Number.isFinite(input.statusCode) ? input.statusCode : 0,
    latencyMs: Math.max(0, Math.round(input.latencyMs || 0)),
    bytes: Math.max(0, Math.round(input.bytes || 0)),
    clientIpMasked: maskClientIp(input.clientIp),
    userAgentFamily: uaFamily,
    dstPort: typeof input.dstPort === 'number' ? input.dstPort : undefined,
    anomalyScore: finalScore,
    severity: classifySeverity(finalScore),
    flags: Array.from(new Set(flags)).slice(0, 5),
  };
}

/**
 * Aggregates a rolling buffer of live traffic events into dashboard metrics and a timeline.
 */
export function summarizeLiveWindow(events: LiveTrafficEvent[]): LiveMonitorSummary {
  if (events.length === 0) {
    return {
      totalEvents: 0,
      flaggedEvents: 0,
      avgLatencyMs: 0,
      totalBytes: 0,
      requestsPerMinute: 0,
      riskScore: 0,
      severity: 'Low',
      detectedPatterns: [],
      httpCount: 0,
      hostNicCount: 0,
      nicAgentCount: 0,
      statusCounts: { ok: 0, clientError: 0, serverError: 0 },
      timelineBuckets: [],
    };
  }

  let flaggedEvents = 0;
  let latencySum = 0;
  let totalBytes = 0;
  let httpCount = 0;
  let hostNicCount = 0;
  let nicAgentCount = 0;
  let peakScore = 0;
  const statusCounts = { ok: 0, clientError: 0, serverError: 0 };
  const patternSet = new Set<string>();

  const timestamps = events.map((e) => new Date(e.timestamp).getTime());
  const minTs = Math.min(...timestamps);
  const maxTs = Math.max(...timestamps);
  const spanMin = Math.max(0.25, (maxTs - minTs) / 60_000);

  for (const e of events) {
    if (e.anomalyScore >= 35) flaggedEvents += 1;
    if (e.anomalyScore > peakScore) peakScore = e.anomalyScore;
    latencySum += e.latencyMs;
    totalBytes += e.bytes;
    if (e.source === 'nic_agent') nicAgentCount += 1;
    else if (e.source === 'host_nic') hostNicCount += 1;
    else httpCount += 1;

    if (e.statusCode >= 500) statusCounts.serverError += 1;
    else if (e.statusCode >= 400) statusCounts.clientError += 1;
    else statusCounts.ok += 1;

    for (const f of e.flags) {
      if (e.anomalyScore >= 25) patternSet.add(f);
    }
  }

  const bucketCount = 10;
  const spanMs = Math.max(10_000, maxTs - minTs);
  const timelineBuckets = Array.from({ length: bucketCount }, (_, idx) => {
    const t = new Date(minTs + ((idx + 1) * spanMs) / bucketCount);
    const label = t.toISOString().slice(11, 19);
    return { bucket: label, total: 0, flagged: 0 };
  });

  for (let i = 0; i < events.length; i += 1) {
    const ratio = (timestamps[i] - minTs) / spanMs;
    const bIdx = Math.min(bucketCount - 1, Math.max(0, Math.floor(ratio * bucketCount)));
    timelineBuckets[bIdx].total += 1;
    if (events[i].anomalyScore >= 35) timelineBuckets[bIdx].flagged += 1;
  }

  const flaggedRatio = flaggedEvents / events.length;
  const riskScore = flaggedEvents === 0
    ? clampScore(Math.min(20, peakScore * 0.6))
    : clampScore(Math.min(100, peakScore * 0.65 + flaggedRatio * 45 + Math.min(15, patternSet.size * 3)));

  return {
    totalEvents: events.length,
    flaggedEvents,
    avgLatencyMs: Math.round(latencySum / events.length),
    totalBytes,
    requestsPerMinute: Math.round((events.length / spanMin) * 10) / 10,
    riskScore,
    severity: classifySeverity(riskScore),
    detectedPatterns: Array.from(patternSet).slice(0, 6),
    httpCount,
    hostNicCount,
    nicAgentCount,
    statusCounts,
    timelineBuckets,
  };
}

/**
 * Converts a live traffic buffer snapshot into a standard ScanRecord for History,
 * Threat Intelligence correlation, and Incident escalation.
 */
export function buildLiveSnapshotScan(ownerId: string, events: LiveTrafficEvent[]): ScanRecord {
  const summary = summarizeLiveWindow(events);
  const flagged = events
    .filter((e) => e.anomalyScore >= 35)
    .sort((a, b) => b.anomalyScore - a.anomalyScore)
    .slice(0, 12);

  const protocolCounts: Record<string, number> = {};
  for (const e of events) {
    protocolCounts[e.protocol] = (protocolCounts[e.protocol] ?? 0) + 1;
  }

  const details: NetworkDetails = {
    sourceFormat: 'csv',
    totalPackets: events.length,
    totalFlows: events.length,
    totalBytes: summary.totalBytes,
    suspiciousFlowCount: summary.flaggedEvents,
    protocolCounts,
    detectedAttackTypes: summary.detectedPatterns,
    topSourceIps: Object.entries(
      events.reduce<Record<string, { flows: number; bytes: number; anomalyCount: number }>>((acc, e) => {
        const cur = acc[e.clientIpMasked] ?? { flows: 0, bytes: 0, anomalyCount: 0 };
        cur.flows += 1;
        cur.bytes += e.bytes;
        if (e.anomalyScore >= 35) cur.anomalyCount += 1;
        acc[e.clientIpMasked] = cur;
        return acc;
      }, {}),
    )
      .map(([ip, v]) => ({ ip, ...v }))
      .sort((a, b) => b.anomalyCount - a.anomalyCount || b.bytes - a.bytes)
      .slice(0, 6),
    timelineBuckets: summary.timelineBuckets.map((b) => ({
      bucket: b.bucket,
      totalFlows: b.total,
      anomalousFlows: b.flagged,
      bytes: 0,
    })),
    flaggedFlows: flagged.map((e) => ({
      srcIp: e.clientIpMasked,
      dstIp: e.path,
      dstPort: e.dstPort ?? 443,
      protocol: e.protocol,
      packets: 1,
      bytes: e.bytes,
      synCount: 0,
      ackCount: 0,
      durationSec: Math.max(0.01, e.latencyMs / 1000),
      anomalyScore: e.anomalyScore,
      flags: e.flags,
    })),
  };

  let verdict = 'Live Traffic Normal';
  if (summary.riskScore >= 75) verdict = 'Live Intrusion / Probe Pattern Detected';
  else if (summary.riskScore >= 40) verdict = 'Elevated Live Traffic Anomalies';

  const indicators = flagged.slice(0, 6).map(
    (e) => `${e.method} ${e.path} [${e.statusCode}] from ${e.clientIpMasked} — ${e.flags.join(', ')} (${e.anomalyScore}/100)`,
  );

  return {
    id: makeSafeId('liv'),
    ownerId,
    module: 'network',
    targetLabel: `live_stream_snapshot (${events.length} events)`,
    verdict,
    riskScore: summary.riskScore,
    confidence: clampScore(Math.min(90, 58 + Math.min(20, events.length))),
    severity: summary.severity,
    engineMode: 'live_heuristic',
    summary: `Live monitor snapshot captured ${events.length} real event(s) (${summary.httpCount} HTTP server, ${summary.hostNicCount} host NIC/socket, ${summary.nicAgentCount} external agent) totaling ${(summary.totalBytes / 1024).toFixed(1)} KB. Flagged ${summary.flaggedEvents} suspicious event(s).${summary.detectedPatterns.length > 0 ? ` Patterns: ${summary.detectedPatterns.join('; ')}.` : ''}`,
    indicators: sanitizeList(
      indicators.length > 0 ? indicators : ['No anomalous live HTTP or NIC-agent events observed in this window.'],
      10,
    ),
    recommendations: sanitizeList(
      flagged.length > 0
        ? [
            'Review flagged paths and source IP patterns for unauthorized scanning or credential stuffing.',
            'Tighten WAF, rate-limit, or firewall rules against repeated 401/403/404 or traversal probes.',
            'For full LAN/Ethernet packet visibility on an authorized lab machine, stream NIC metadata using backend/live_capture_agent.py.',
          ]
        : [
            'Continue passive live HTTP monitoring on the application server.',
            'Use offline CSV/PCAP analysis or the optional local Python NIC agent for deeper L2–L4 packet inspection.',
          ],
      5,
    ),
    details: details as unknown as Record<string, unknown>,
    createdAt: new Date().toISOString(),
  };
}

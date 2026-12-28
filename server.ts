import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { GoogleGenAI } from '@google/genai';
import { z } from 'zod';
import { analyzePhishing } from './src/utils/phishingEngine.ts';
import { analyzeNetworkTraffic, parseFlowCsv } from './src/utils/networkEngine.ts';
import { scoreLiveEvent, summarizeLiveWindow } from './src/utils/liveMonitorEngine.ts';
import {
  computeInterfaceRates,
  hasCapNetRaw,
  parseProcNetDev,
  parseProcNetSockets,
  socketToLiveEvent,
  type RawInterfaceCounter,
} from './src/utils/hostNetEngine.ts';
import { MODEL_REGISTRY } from './src/utils/modelRegistry.ts';
import type { HostNetworkTelemetry, LiveTrafficEvent } from './src/types/aegis.ts';

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

// Trust reverse proxy headers inside Cloud Run
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(express.json({ limit: '4mb' }));

// Simple per-IP in-memory rate limiter for API routes
const rateBuckets = new Map<string, { count: number; resetAt: number }>();
function rateLimit(maxPerMin: number) {
  return (req: Request, res: Response, next: NextFunction) => {
    const key = `${req.ip || 'unknown'}:${req.path}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + 60_000 });
      next();
      return;
    }
    if (bucket.count >= maxPerMin) {
      res.status(429).json({ error: 'Rate limit exceeded. Please wait a minute and try again.' });
      return;
    }
    bucket.count += 1;
    next();
  };
}

// Security headers (never set X-Frame-Options because preview runs in an iframe)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// ==================== REAL-TIME LIVE TRAFFIC TELEMETRY ====================
const MAX_LIVE_EVENTS = 250;
const liveEvents: LiveTrafficEvent[] = [];
const sseClients = new Set<Response>();
const ipWindowMap = new Map<string, Array<{ ts: number; isError: boolean }>>();

// Built-in host NIC & active socket monitor (reads Linux /proc/net/* with zero root privileges)
const rawCaptureSupported = (() => {
  try {
    return hasCapNetRaw(fs.readFileSync('/proc/self/status', 'utf8'));
  } catch {
    return false;
  }
})();

let prevIfCounters: RawInterfaceCounter[] = [];
let prevIfSampleTs = 0;
let hostPollTimer: ReturnType<typeof setInterval> | null = null;
const seenSocketKeys = new Set<string>();
let latestHostTelemetry: HostNetworkTelemetry = {
  available: false,
  rawCaptureSupported,
  captureMode: 'unavailable',
  capturedAt: new Date().toISOString(),
  interfaces: [],
  activeSockets: [],
  stateCounts: {},
  totalRxBytesPerSec: 0,
  totalTxBytesPerSec: 0,
  totalPacketsPerSec: 0,
};

function sampleHostNetworkTelemetry(emitSocketEvents: boolean): HostNetworkTelemetry {
  const now = Date.now();
  try {
    const devRaw = fs.readFileSync('/proc/net/dev', 'utf8');
    const curCounters = parseProcNetDev(devRaw);
    const elapsedSec = prevIfSampleTs > 0 ? (now - prevIfSampleTs) / 1000 : 1;
    const interfaces = computeInterfaceRates(prevIfCounters, curCounters, elapsedSec);
    prevIfCounters = curCounters;
    prevIfSampleTs = now;

    const tcpRaw = fs.existsSync('/proc/net/tcp') ? fs.readFileSync('/proc/net/tcp', 'utf8') : '';
    const udpRaw = fs.existsSync('/proc/net/udp') ? fs.readFileSync('/proc/net/udp', 'utf8') : '';
    const tcpSockets = parseProcNetSockets(tcpRaw, 'TCP', 80);
    const udpSockets = parseProcNetSockets(udpRaw, 'UDP', 40);
    const activeSockets = [...tcpSockets, ...udpSockets];

    const stateCounts: Record<string, number> = {};
    for (const s of activeSockets) {
      stateCounts[s.state] = (stateCounts[s.state] ?? 0) + 1;
    }

    const totalRxBytesPerSec = interfaces.reduce((sum, i) => sum + i.rxBytesPerSec, 0);
    const totalTxBytesPerSec = interfaces.reduce((sum, i) => sum + i.txBytesPerSec, 0);
    const totalPacketsPerSec = Math.round(
      interfaces.reduce((sum, i) => sum + i.rxPacketsPerSec + i.txPacketsPerSec, 0) * 10,
    ) / 10;

    latestHostTelemetry = {
      available: true,
      rawCaptureSupported,
      captureMode: 'proc_net',
      capturedAt: new Date(now).toISOString(),
      interfaces,
      activeSockets,
      stateCounts,
      totalRxBytesPerSec,
      totalTxBytesPerSec,
      totalPacketsPerSec,
    };

    if (emitSocketEvents) {
      const isInitialBaseline = seenSocketKeys.size === 0;
      let emitted = 0;
      for (const sock of activeSockets) {
        if (seenSocketKeys.has(sock.key)) continue;
        seenSocketKeys.add(sock.key);
        // On the very first baseline sample, only emit up to 6 active non-LISTEN sockets
        // so the event stream reflects real host traffic without flooding the buffer.
        if (sock.state === 'LISTEN' && !sock.flagged) continue;
        if (isInitialBaseline && emitted >= 6) continue;
        if (!isInitialBaseline && emitted >= 4) continue;
        recordAndBroadcastLiveEvent(socketToLiveEvent(sock));
        emitted += 1;
      }
      if (seenSocketKeys.size > 500) {
        seenSocketKeys.clear();
      }
    }
  } catch {
    latestHostTelemetry = {
      ...latestHostTelemetry,
      available: false,
      captureMode: 'unavailable',
      capturedAt: new Date(now).toISOString(),
    };
  }
  return latestHostTelemetry;
}

function broadcastHostTelemetry(): void {
  if (sseClients.size === 0) return;
  const telemetry = sampleHostNetworkTelemetry(true);
  const payload = `event: host_telemetry\ndata: ${JSON.stringify(telemetry)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

function ensureHostPollerRunning(): void {
  if (hostPollTimer || sseClients.size === 0) return;
  hostPollTimer = setInterval(() => {
    if (sseClients.size === 0) {
      if (hostPollTimer) {
        clearInterval(hostPollTimer);
        hostPollTimer = null;
      }
      return;
    }
    broadcastHostTelemetry();
  }, 2500);
}

function shouldIgnoreTelemetryPath(reqPath: string): boolean {
  if (
    reqPath.startsWith('/api/v1/network/live-stream') ||
    reqPath.startsWith('/api/v1/network/live-snapshot') ||
    reqPath.startsWith('/api/v1/network/live-clear') ||
    reqPath.startsWith('/api/v1/network/live-ingest')
  ) {
    return true;
  }
  // Ignore noisy Vite HMR / source module / static asset fetches so real traffic stands out
  if (
    reqPath.startsWith('/@') ||
    reqPath.startsWith('/node_modules/') ||
    reqPath.startsWith('/src/') ||
    reqPath.startsWith('/assets/') ||
    /\.(js|mjs|css|map|png|jpg|jpeg|webp|svg|ico|woff2?|ttf)$/i.test(reqPath)
  ) {
    return true;
  }
  return false;
}

function recordAndBroadcastLiveEvent(event: LiveTrafficEvent): void {
  liveEvents.unshift(event);
  if (liveEvents.length > MAX_LIVE_EVENTS) {
    liveEvents.length = MAX_LIVE_EVENTS;
  }
  const payload = `event: traffic\ndata: ${JSON.stringify(event)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
}

function trackIpVelocity(ip: string, isError: boolean): { count: number; errors: number } {
  const now = Date.now();
  const cutoff = now - 30_000;
  const list = (ipWindowMap.get(ip) ?? []).filter((entry) => entry.ts >= cutoff);
  list.push({ ts: now, isError });
  ipWindowMap.set(ip, list);
  // Prevent unbounded map growth
  if (ipWindowMap.size > 500) {
    const oldestKey = ipWindowMap.keys().next().value;
    if (oldestKey) ipWindowMap.delete(oldestKey);
  }
  return {
    count: list.length,
    errors: list.filter((e) => e.isError).length,
  };
}

// Intercept real HTTP requests hitting this server in real time
app.use((req, res, next) => {
  const rawUrl = req.originalUrl || req.url || '/';
  const pathname = rawUrl.split('?')[0] || '/';
  if (shouldIgnoreTelemetryPath(pathname)) {
    next();
    return;
  }

  const startedAt = Date.now();
  const rawIp = req.ip || req.socket.remoteAddress || 'unknown';
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
  const reqBytes = Number(req.headers['content-length'] || 0) || 0;

  res.on('finish', () => {
    const resBytes = Number(res.getHeader('content-length') || 0) || 0;
    const isError = res.statusCode >= 400;
    const vel = trackIpVelocity(rawIp, isError);
    const event = scoreLiveEvent({
      source: 'http_server',
      method: req.method,
      path: rawUrl,
      protocol: req.protocol ? req.protocol.toUpperCase() : 'HTTP',
      statusCode: res.statusCode,
      latencyMs: Date.now() - startedAt,
      bytes: reqBytes + resBytes,
      clientIp: rawIp,
      userAgent: ua,
      recentSameIpCount30s: vel.count,
      recentSameIpErrors30s: vel.errors,
    });
    recordAndBroadcastLiveEvent(event);
  });

  next();
});

// Shared server-side Gemini client using free-tier gemini-helium
function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    throw new Error('GEMINI_API_KEY is not configured on the server.');
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

const PhishingSchema = z.object({
  ownerId: z.string().min(1).max(128).default('sandbox'),
  url: z.string().max(2000).optional(),
  emailText: z.string().max(15000).optional(),
  senderHeader: z.string().max(300).optional(),
  replyToHeader: z.string().max(300).optional(),
  attachmentNames: z.string().max(1000).optional(),
}).refine((d) => Boolean(d.url?.trim() || d.emailText?.trim() || d.attachmentNames?.trim()), {
  message: 'Provide a URL, email text, or attachment name to analyze.',
});

const NetworkSchema = z.object({
  ownerId: z.string().min(1).max(128).default('sandbox'),
  label: z.string().min(1).max(200).default('uploaded_flows.csv'),
  csvText: z.string().min(5).max(2_500_000),
});

const AssistantSchema = z.object({
  question: z.string().min(2).max(2000),
  mode: z.enum(['standard', 'deep_thinking']).default('deep_thinking'),
  platformRisk: z.number().min(0).max(100).default(0),
  scans: z.array(z.record(z.string(), z.unknown())).max(30).default([]),
  incidents: z.array(z.record(z.string(), z.unknown())).max(20).default([]),
});

const LiveIngestSchema = z.object({
  events: z.array(z.object({
    method: z.string().min(1).max(12).default('TCP'),
    path: z.string().min(1).max(220),
    protocol: z.string().min(1).max(12).default('TCP'),
    statusCode: z.number().int().min(0).max(599).default(200),
    latencyMs: z.number().min(0).max(120_000).default(0),
    bytes: z.number().min(0).max(1_000_000_000).default(0),
    clientIp: z.string().min(1).max(80).default('unknown'),
    dstPort: z.number().int().min(0).max(65535).optional(),
    extraFlags: z.array(z.string().max(80)).max(4).optional(),
  })).min(1).max(60),
});

// Health & Engine Metadata
app.get('/api/v1/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'aegis-ai-api',
    mlServiceConfigured: Boolean(process.env.ML_SERVICE_URL),
    liveIngestEnabled: Boolean(process.env.LIVE_INGEST_TOKEN),
    hostMonitorAvailable: sampleHostNetworkTelemetry(false).available,
    rawCaptureSupported,
    assistantModel: 'gemini-helium',
  });
});

app.get('/api/v1/models', (_req, res) => {
  res.json({ models: MODEL_REGISTRY });
});

// Downloadable local NIC / raw packet capture agent script
app.get('/api/v1/network/agent-script', rateLimit(30), (_req, res) => {
  const agentPath = path.resolve(process.cwd(), 'backend/live_capture_agent.py');
  if (!fs.existsSync(agentPath)) {
    res.status(404).json({ error: 'Capture agent script not found.' });
    return;
  }
  res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="live_capture_agent.py"');
  res.sendFile(agentPath);
});

// Real-time live traffic snapshot (initial state sync for SSE clients)
app.get('/api/v1/network/live-snapshot', rateLimit(60), (_req, res) => {
  const hostTelemetry = sampleHostNetworkTelemetry(true);
  res.json({
    events: liveEvents,
    summary: summarizeLiveWindow(liveEvents),
    hostTelemetry,
    liveIngestEnabled: Boolean(process.env.LIVE_INGEST_TOKEN),
    connectedMonitors: sseClients.size,
  });
});

// Real-time Server-Sent Events stream (server-authoritative broadcasts)
app.get('/api/v1/network/live-stream', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders?.();

  const hostTelemetry = sampleHostNetworkTelemetry(true);

  // Send immediate authoritative snapshot upon connect
  res.write(`event: init\ndata: ${JSON.stringify({
    events: liveEvents,
    hostTelemetry,
    liveIngestEnabled: Boolean(process.env.LIVE_INGEST_TOKEN),
  })}\n\n`);

  sseClients.add(res);
  ensureHostPollerRunning();

  const keepAlive = setInterval(() => {
    try {
      res.write(': ping\n\n');
    } catch {
      clearInterval(keepAlive);
      sseClients.delete(res);
    }
  }, 20_000);

  req.on('close', () => {
    clearInterval(keepAlive);
    sseClients.delete(res);
    if (sseClients.size === 0 && hostPollTimer) {
      clearInterval(hostPollTimer);
      hostPollTimer = null;
    }
  });
});

// Clear rolling live traffic buffer
app.post('/api/v1/network/live-clear', rateLimit(20), (_req, res) => {
  liveEvents.length = 0;
  ipWindowMap.clear();
  seenSocketKeys.clear();
  const payload = `event: clear\ndata: {}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(payload);
    } catch {
      sseClients.delete(client);
    }
  }
  res.json({ ok: true });
});

// Optional authenticated ingest endpoint for local Python NIC capture agent (disabled unless LIVE_INGEST_TOKEN is set)
app.post('/api/v1/network/live-ingest', rateLimit(120), (req, res) => {
  const configuredToken = process.env.LIVE_INGEST_TOKEN;
  if (!configuredToken) {
    res.status(503).json({
      error: 'Local NIC agent ingest is disabled. Set LIVE_INGEST_TOKEN on the server to enable it.',
    });
    return;
  }

  const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
  const supplied = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const a = Buffer.from(supplied);
  const b = Buffer.from(configuredToken);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    res.status(401).json({ error: 'Unauthorized ingest token.' });
    return;
  }

  const parsed = LiveIngestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid live ingest payload.' });
    return;
  }

  let accepted = 0;
  for (const raw of parsed.data.events) {
    const vel = trackIpVelocity(raw.clientIp, raw.statusCode >= 400);
    const event = scoreLiveEvent({
      source: 'nic_agent',
      method: raw.method,
      path: raw.path,
      protocol: raw.protocol,
      statusCode: raw.statusCode,
      latencyMs: raw.latencyMs,
      bytes: raw.bytes,
      clientIp: raw.clientIp,
      dstPort: raw.dstPort,
      extraFlags: raw.extraFlags,
      recentSameIpCount30s: vel.count,
      recentSameIpErrors30s: vel.errors,
    });
    recordAndBroadcastLiveEvent(event);
    accepted += 1;
  }

  res.json({ ok: true, accepted });
});

// Downloadable project documentation PDF
app.get('/docs/Aegis-AI-Project-Guide.pdf', (_req, res) => {
  const candidates = [
    path.resolve(process.cwd(), 'public/docs/Aegis-AI-Project-Guide.pdf'),
    path.resolve(process.cwd(), 'dist/docs/Aegis-AI-Project-Guide.pdf'),
  ];
  const found = candidates.find((p) => fs.existsSync(p));
  if (!found) {
    res.status(404).json({ error: 'PDF guide not found.' });
    return;
  }
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', 'inline; filename="Aegis-AI-Project-Guide.pdf"');
  res.sendFile(found);
});

// Module 1: Phishing analysis (deterministic, NEVER fetches submitted URLs)
app.post('/api/v1/phishing/analyze', rateLimit(40), (req, res) => {
  const parsed = PhishingSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid phishing analysis request.' });
    return;
  }
  const record = analyzePhishing(parsed.data);
  res.json(record);
});

// Module 4: Offline network CSV flow analysis
app.post('/api/v1/network/analyze', rateLimit(25), (req, res) => {
  const parsed = NetworkSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid network CSV payload.' });
    return;
  }
  try {
    const rawRecords = parseFlowCsv(parsed.data.csvText);
    const record = analyzeNetworkTraffic({
      ownerId: parsed.data.ownerId,
      label: parsed.data.label,
      sourceFormat: 'csv',
      rawRecords,
    });
    res.json(record);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to parse network CSV.' });
  }
});

// Gemini AI Security Assistant (grounded strictly in supplied stored events; free-tier gemini-helium)
app.post('/api/v1/assistant/chat', rateLimit(20), async (req, res) => {
  const parsed = AssistantSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid assistant request.' });
    return;
  }

  let ai: GoogleGenAI;
  try {
    ai = getGeminiClient();
  } catch (err) {
    res.status(503).json({
      error: err instanceof Error ? err.message : 'Gemini API is not configured. Check Settings > Secrets.',
    });
    return;
  }

  const contextPayload = JSON.stringify({
    platformCompositeRisk: parsed.data.platformRisk,
    recentScans: parsed.data.scans,
    openOrRecentIncidents: parsed.data.incidents,
  }, null, 2);

  const systemInstruction = [
    'You are the Aegis AI Cybersecurity Analyst Assistant.',
    'You ONLY explain, correlate, summarize, and recommend mitigations based on the structured scan and incident records supplied in the context.',
    'STRICT RULES:',
    '1. Never invent scans, IP addresses, URLs, scores, or detections that are not present in the provided context.',
    '2. Explicitly acknowledge when detection results come from live_heuristic analyzers vs. attached ML models, and state limitations honestly.',
    '3. Keep uncertainty clear for deepfake and synthetic audio scores (probabilistic assessments, never infallible proof).',
    '4. Never advise clicking suspicious URLs or executing untrusted files.',
    '5. Provide concrete, actionable defensive mitigations ordered by priority.',
    '6. Keep the answer concise, structured, and academically defensible.',
  ].join('\n');

  const prompt = [
    'Stored Aegis AI security telemetry (use strictly as factual grounding):',
    contextPayload,
    '',
    `Analyst question: ${parsed.data.question}`,
  ].join('\n');

  try {
    const thinkingLevel = parsed.data.mode === 'deep_thinking' ? 'high' : 'low';
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: prompt,
      system_instruction: systemInstruction,
      generation_config: {
        thinking_level: thinkingLevel,
      },
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            answer: {
              type: 'string',
              description: 'Direct, evidence-grounded explanation answering the analyst question.',
            },
            keyFindings: {
              type: 'array',
              items: { type: 'string' },
              description: 'Specific factual findings referenced from the stored scans/incidents.',
            },
            severityAssessment: {
              type: 'string',
              description: 'Plain-language rationale for the current severity and risk posture.',
            },
            mitigations: {
              type: 'array',
              items: { type: 'string' },
              description: 'Prioritized defensive steps.',
            },
            limitations: {
              type: 'array',
              items: { type: 'string' },
              description: 'Honest caveats about heuristic engines, sample telemetry, or missing context.',
            },
          },
          required: ['answer', 'keyFindings', 'severityAssessment', 'mitigations', 'limitations'],
        },
      },
      store: false,
    });

    // Extract optional thought summary safely (never render raw step objects)
    const thoughtSteps = (interaction.steps ?? []).filter((s) => s.type === 'thought');
    const thinkingSummary = thoughtSteps
      .map((s) => {
        const sum = (s as { summary?: Array<{ type: string; text?: string }> }).summary;
        if (!Array.isArray(sum)) return '';
        return sum.filter((c) => c.type === 'text' && typeof c.text === 'string').map((c) => c.text).join('');
      })
      .filter(Boolean)
      .join('\n')
      .trim();

    const rawText = interaction.output_text?.trim();
    if (!rawText) {
      res.status(502).json({ error: 'The assistant returned an empty response. Please try again.' });
      return;
    }

    let structured: {
      answer: string;
      keyFindings: string[];
      severityAssessment: string;
      mitigations: string[];
      limitations: string[];
    };

    try {
      structured = JSON.parse(rawText);
    } catch {
      structured = {
        answer: rawText,
        keyFindings: [],
        severityAssessment: 'See main response text.',
        mitigations: [],
        limitations: ['Response returned as plain text rather than structured JSON.'],
      };
    }

    res.json({
      answer: String(structured.answer || ''),
      modelUsed: `gemini-helium (thinking: ${thinkingLevel})`,
      thinkingSummary: thinkingSummary || undefined,
      structuredFindings: {
        keyFindings: Array.isArray(structured.keyFindings) ? structured.keyFindings.map(String) : [],
        severityAssessment: String(structured.severityAssessment || ''),
        mitigations: Array.isArray(structured.mitigations) ? structured.mitigations.map(String) : [],
        limitations: Array.isArray(structured.limitations) ? structured.limitations.map(String) : [],
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error('Gemini assistant error:', message);
    if (message.includes('429') || message.includes('RESOURCE_EXHAUSTED')) {
      res.status(429).json({
        error: 'Gemini quota temporarily reached. Please retry in a moment or verify your API key tier in Settings > Secrets.',
      });
      return;
    }
    if (message.includes('403') || message.includes('PERMISSION_DENIED') || message.includes('API_KEY_INVALID')) {
      res.status(403).json({
        error: 'Invalid or unauthorized Gemini API key. Please check Settings > Secrets.',
      });
      return;
    }
    res.status(502).json({ error: `Assistant request failed: ${message}` });
  }
});

async function startServer() {
  if (!isProduction) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Aegis AI server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Aegis AI server:', err);
  process.exit(1);
});

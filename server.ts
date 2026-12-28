import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { GoogleGenAI } from '@google/genai';
import { z } from 'zod';
import { analyzePhishing } from './src/utils/phishingEngine.ts';
import { analyzeNetworkTraffic, parseFlowCsv } from './src/utils/networkEngine.ts';
import { MODEL_REGISTRY } from './src/utils/modelRegistry.ts';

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

// Health & Engine Metadata
app.get('/api/v1/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'aegis-ai-api',
    mlServiceConfigured: Boolean(process.env.ML_SERVICE_URL),
    assistantModel: 'gemini-helium',
  });
});

app.get('/api/v1/models', (_req, res) => {
  res.json({ models: MODEL_REGISTRY });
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

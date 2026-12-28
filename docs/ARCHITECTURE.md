# Aegis AI — Architecture & Academic Diagrams

## 1. System Context Diagram (Mermaid)
```mermaid
flowchart LR
  Analyst[Security Analyst Browser] --> WebApp[React + Vite + Express App]
  WebApp --> Auth[Firebase Google Auth]
  WebApp --> DB[(Cloud Firestore - Free Tier)]
  WebApp --> Engines[Live Heuristic / DSP / Flow Analyzers]
  WebApp --> ML[Optional FastAPI ML Service]
  WebApp --> Gemini[Server-Side Gemini Helium API]
  Gemini -->|Structured JSON + High Thinking| WebApp
```

## 2. Data Model / Entity Relationships
- **users/{userId}** — Private profile (`uid`, `displayName`, `email`, `role`, `organization`, timestamps).
- **admins/{userId}** — Trusted admin lookup (read-only from client).
- **scans/{scanId}** — Unified detection record (`phishing | deepfake | audio | network`) scoped by `ownerId`.
- **incidents/{incidentId}** — Correlated incident referencing bounded `relatedScanIds` (`<= 20`) and `modules` (`<= 4`).
- **reports/{reportId}** — Generated Markdown reports scoped by `ownerId`.
- **auditLogs/{logId}** — Append-only analyst action log scoped by `ownerId`.
- **settings/{userId}** — Configurable risk weights, correlation window, escalation threshold.

## 3. Data Flow Diagram (DFD Level 1)
1. Analyst submits URL/email, image/video, audio clip, or offline CSV/PCAP.
2. Client/server validates size, MIME/extension, and safe bounds (links are never fetched; files are never executed).
3. Appropriate module analyzer produces a normalized `ScanRecord` (risk 0–100, severity, confidence, indicators, recommendations).
4. Module 5 (`src/utils/riskEngine.ts`) recalculates composite risk and detects multi-vector correlation clusters.
5. Records persist to Cloud Firestore (when signed in) or local session preview.
6. Analyst can query the Gemini Helium assistant, which receives only stored scan/incident JSON as factual context and returns validated structured output.

## 4. Security Architecture Notes
- Zero API keys in frontend bundles; `GEMINI_API_KEY` stays strictly in `server.ts`.
- Strict `firestore.rules` with default-deny catch-all, `isValidId()`, `hasAll` + `hasOnly` schema checks, server `request.time`, PII isolation, `email_verified == true` writes, terminal lock on closed incidents, and immutable audit logs.
- Express rate limiting, Zod validation, and `X-Content-Type-Options: nosniff`.

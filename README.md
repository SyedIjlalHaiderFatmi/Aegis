# Aegis AI — Intelligent Cybersecurity, Threat Detection & Digital Trust Platform

A unified full-stack cybersecurity platform combining four detection modules, a central threat intelligence & correlation engine, Cloud Firestore persistence, and a grounded **Gemini Helium** (free-tier, high-thinking) security assistant.

## Live Modules
1. **Phishing & Malicious URL Detection** (`/api/v1/phishing/analyze` + `src/utils/phishingEngine.ts`): Safe static lexical, entropy, brand-impersonation, homograph, attachment, and header inspection. Never fetches or opens submitted links.
2. **Deepfake Image & Video Forensics** (`src/utils/deepfakeEngine.ts`): Frame extraction, 8×8 block compression proxy (ELA), Laplacian noise residual, RGB correlation, and binary header metadata inspection.
3. **Audio Authenticity & Voice Spoof Detection** (`src/utils/audioEngine.ts`): Real audio decoding, STFT spectrogram canvas, amplitude waveform, MFCC band energy summaries, and spectral vocoder heuristics.
4. **Network Intrusion & Anomaly Detection** (`/api/v1/network/analyze` + `src/utils/networkEngine.ts`): Offline CSV flow logs and binary libpcap parsing with SYN-flood, port-scan, volume-spike, and sensitive-port detection.
5. **Unified Threat Intelligence & Risk Scoring** (`src/utils/riskEngine.ts`): Configurable weighted composite risk score, cross-modal correlation clusters, incident lifecycle, reports, analytics, and audit logs.
6. **AI Security Assistant** (`/api/v1/assistant/chat`): Server-side `@google/genai` Interactions API using free-tier `gemini-helium` with selectable `thinking_level: "high"` or `"low"` grounded strictly in stored scan/incident JSON.

## Companion Python ML Pipelines
- `backend/app/main.py` — Optional FastAPI ML microservice entry point (`ML_SERVICE_URL`).
- `ai_models/phishing/train.py` — Leakage-free Random Forest / XGBoost / Logistic Regression training script.
- `ai_models/network/train.py` — CIC-IDS2017 / UNSW-NB15 chronological-split Random Forest & Isolation Forest training script.
- `research/REFERENCES.md` — Verified GitHub repositories, datasets, papers, and licenses.
- `docs/ARCHITECTURE.md` — Mermaid system, ER, and DFD diagrams.

## Local Verification
- Unit tests: `npx --yes tsx --test tests/engines.test.ts`
- Type check: `npm run lint`
- Production build: `npm run build`

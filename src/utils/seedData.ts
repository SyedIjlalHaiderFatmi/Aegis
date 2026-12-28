import type { Incident, ScanRecord } from '../types/aegis.ts';
import { analyzePhishing } from './phishingEngine.ts';
import { analyzeNetworkTraffic, parseFlowCsv, generateSampleFlowCsv } from './networkEngine.ts';

/**
 * Generates deterministic lab baseline records using the REAL analyzers
 * so dashboards, charts, threat correlation, and the Gemini assistant have
 * authentic structured telemetry from first paint.
 */
export function buildInitialLabScans(ownerId: string): ScanRecord[] {
  const now = Date.now();
  const hoursAgo = (h: number) => new Date(now - h * 3600 * 1000).toISOString();

  const phish1 = analyzePhishing({
    ownerId,
    url: 'http://paypal-secure-verify.account-update.xyz/webscr/login.php?session=8923a9df29',
    emailText: 'Urgent: Your account will be suspended within 24 hours. Please verify immediately and confirm your identity by entering your password using the link below.',
    senderHeader: 'security@paypa1-alerts.xyz',
    replyToHeader: 'collect@proton-drop.top',
  });
  phish1.id = 'sample_phish_01';
  phish1.createdAt = hoursAgo(4);
  phish1.isSample = true;

  const phish2 = analyzePhishing({
    ownerId,
    url: 'https://github.com/SCLBD/DeepfakeBench',
  });
  phish2.id = 'sample_phish_02';
  phish2.createdAt = hoursAgo(26);
  phish2.isSample = true;

  const phish3 = analyzePhishing({
    ownerId,
    url: 'http://198.51.100.42:8080/microsoft-sso/auth/mfa?redirect=//evil.zip',
    attachmentNames: 'invoice_q4.pdf.exe',
  });
  phish3.id = 'sample_phish_03';
  phish3.createdAt = hoursAgo(12);
  phish3.isSample = true;

  const netCsv = generateSampleFlowCsv();
  const netRows = parseFlowCsv(netCsv);
  const net1 = analyzeNetworkTraffic({
    ownerId,
    label: 'lab_capture_ids_sample.csv',
    sourceFormat: 'csv',
    rawRecords: netRows,
  });
  net1.id = 'sample_net_01';
  net1.createdAt = hoursAgo(6);
  net1.isSample = true;

  const deepfakeSample: ScanRecord = {
    id: 'sample_df_01',
    ownerId,
    module: 'deepfake',
    targetLabel: 'exec_briefing_clip_sample.mp4',
    verdict: 'Inconclusive — Manual Verification Required',
    riskScore: 63.4,
    confidence: 62.0,
    severity: 'High',
    engineMode: 'live_heuristic',
    summary: 'Sample lab record: 8 extracted video frames inspected (1280x720). Localized compression discontinuity and suppressed sensor noise detected. Always corroborate with source provenance.',
    indicators: [
      'Elevated 8x8 block compression discontinuity (ELA proxy score 11.42).',
      'Missing camera EXIF metadata (consistent with re-encoded or synthetic clips).',
      'High mid-tone smoothness ratio (57.8%) across facial ROI frames.',
    ],
    recommendations: [
      'Treat heuristic pixel scores as triage signals rather than standalone proof of forgery.',
      'Verify original broadcast source and re-run with companion EfficientNet-ViT model.',
    ],
    details: {
      mediaType: 'video',
      width: 1280,
      height: 720,
      fileSizeBytes: 4280112,
      mimeType: 'video/mp4',
      elaMean: 11.42,
      elaVariance: 16.3,
      noiseResidualScore: 4.82,
      channelCorrelation: 0.94,
      skinSmoothnessRatio: 0.578,
      metadataFlags: ['No camera EXIF header detected', 'Post-processing tool: lavf'],
      frameMetrics: [
        { frameIndex: 0, timestampSec: 0, elaAnomaly: 8.9, highFreqEnergy: 5.3, colorCorrAnomaly: 0.06, smoothnessAnomaly: 0.52, syntheticProb: 54 },
        { frameIndex: 1, timestampSec: 1.5, elaAnomaly: 12.1, highFreqEnergy: 4.6, colorCorrAnomaly: 0.07, smoothnessAnomaly: 0.61, syntheticProb: 68 },
        { frameIndex: 2, timestampSec: 3.0, elaAnomaly: 13.4, highFreqEnergy: 4.2, colorCorrAnomaly: 0.08, smoothnessAnomaly: 0.63, syntheticProb: 74 },
        { frameIndex: 3, timestampSec: 4.5, elaAnomaly: 10.6, highFreqEnergy: 5.0, colorCorrAnomaly: 0.05, smoothnessAnomaly: 0.55, syntheticProb: 59 },
      ],
      limitationNote: 'Sample baseline record generated for lab demonstration. Upload your own image or video to run live frame-level forensics.',
    },
    createdAt: hoursAgo(8),
    isSample: true,
  };

  const audioSample: ScanRecord = {
    id: 'sample_aud_01',
    ownerId,
    module: 'audio',
    targetLabel: 'wire_approval_voicemail_sample.wav',
    verdict: 'Synthetic Speech Indicators Detected',
    riskScore: 71.2,
    confidence: 69.5,
    severity: 'High',
    engineMode: 'live_heuristic',
    summary: 'Sample lab record: Analyzed 4.82s audio @ 16000 Hz. Spectral centroid 1840 Hz, roll-off 3920 Hz, HF/LF ratio 0.062.',
    indicators: [
      'Abrupt high-frequency energy drop-off above 4 kHz (HF/LF ratio 0.062).',
      'Unusually uniform amplitude envelope stability (84.6%), consistent with TTS prosody smoothing.',
      'Near-zero natural pause/silence ratio (3.1%), atypical of spontaneous human speech.',
    ],
    recommendations: [
      'Confirm high-stakes voice requests using an independent callback or passphrase.',
      'Re-evaluate flagged audio with the companion wav2vec2 SSL anti-spoofing pipeline.',
    ],
    details: {
      durationSec: 4.82,
      sampleRate: 16000,
      channels: 1,
      zcrMean: 0.071,
      rmsMean: 0.142,
      silenceRatio: 0.031,
      spectralCentroidHz: 1840,
      spectralRolloffHz: 3920,
      spectralFlatness: 0.19,
      highFreqCutoffRatio: 0.062,
      pitchStabilityScore: 0.846,
      mfccSummary: [12.4, -4.1, 2.8, -1.9, 1.3, -0.7, 0.4, -0.3, 0.2, 0.1, -0.1, 0.08, -0.05],
      limitationNote: 'Sample baseline record generated for lab demonstration. Upload your own audio clip to render live STFT spectrograms and DSP features.',
    },
    createdAt: hoursAgo(5),
    isSample: true,
  };

  return [phish1, audioSample, net1, deepfakeSample, phish3, phish2];
}

export function buildInitialIncidents(ownerId: string): Incident[] {
  const now = Date.now();
  const hoursAgo = (h: number) => new Date(now - h * 3600 * 1000).toISOString();

  return [
    {
      id: 'sample_inc_01',
      ownerId,
      title: 'Suspected Executive Impersonation & Credential Campaign',
      description: 'Correlated high-risk PayPal typosquat phishing email, voice approval clip exhibiting vocoder cutoff signatures, and anomalous video briefing frame discontinuities within an 8-hour window.',
      severity: 'Critical',
      status: 'investigating',
      riskScore: 86.5,
      relatedScanIds: ['sample_phish_01', 'sample_aud_01', 'sample_df_01'],
      modules: ['phishing', 'audio', 'deepfake'],
      assignee: 'Tier 2 SOC Analyst',
      notes: 'Escalated for out-of-band executive verification. Email gateway rule drafted for paypa1-alerts[.]xyz.',
      createdAt: hoursAgo(4),
      updatedAt: hoursAgo(2),
      isSample: true,
    },
    {
      id: 'sample_inc_02',
      ownerId,
      title: 'External Port Scan & Non-Web Outbound Burst',
      description: 'Source 198.51.100.77 initiated SYN flood and multi-port scan (22, 23, 445, 1433, 3389, 4444) against internal host 10.0.14.5. Internal host 10.0.14.41 also transferred 3.2 MB on port 4444.',
      severity: 'High',
      status: 'open',
      riskScore: 78.4,
      relatedScanIds: ['sample_net_01', 'sample_phish_03'],
      modules: ['network', 'phishing'],
      assignee: 'Network Defense Lead',
      notes: 'Lab CSV capture demonstrates kill-chain correlation between credential lure and lateral port probing.',
      createdAt: hoursAgo(6),
      updatedAt: hoursAgo(5),
      isSample: true,
    },
  ];
}

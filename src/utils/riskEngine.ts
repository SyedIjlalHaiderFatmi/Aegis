import type {
  CorrelationCluster,
  Incident,
  RiskWeights,
  ScanModule,
  ScanRecord,
  SeverityLevel,
} from '../types/aegis.ts';
import { clampScore } from './validation.ts';

export const DEFAULT_RISK_WEIGHTS: RiskWeights = {
  phishing: 28,
  deepfake: 24,
  audio: 20,
  network: 28,
};

export function classifySeverity(score: number): SeverityLevel {
  const s = clampScore(score);
  if (s >= 80) return 'Critical';
  if (s >= 60) return 'High';
  if (s >= 35) return 'Medium';
  return 'Low';
}

export function computeWeightedPlatformRisk(scans: ScanRecord[], weights: RiskWeights = DEFAULT_RISK_WEIGHTS): number {
  if (scans.length === 0) return 0;

  const byModule: Record<ScanModule, number[]> = {
    phishing: [],
    deepfake: [],
    audio: [],
    network: [],
  };

  for (const scan of scans) {
    byModule[scan.module].push(clampScore(scan.riskScore));
  }

  let weightedSum = 0;
  let activeWeightTotal = 0;

  (Object.keys(byModule) as ScanModule[]).forEach((mod) => {
    const values = byModule[mod];
    if (values.length === 0) return;
    const sorted = [...values].sort((a, b) => b - a);
    // Emphasize top risk signals (peak + mean blend) so serious alerts are never diluted away.
    const peak = sorted[0];
    const mean = sorted.reduce((acc, n) => acc + n, 0) / sorted.length;
    const moduleScore = peak * 0.65 + mean * 0.35;
    const w = Math.max(0, Number(weights[mod]) || 0);
    weightedSum += moduleScore * w;
    activeWeightTotal += w;
  });

  if (activeWeightTotal === 0) return 0;
  return clampScore(weightedSum / activeWeightTotal);
}

export function correlateThreats(
  scans: ScanRecord[],
  windowHours = 72,
  minRisk = 50,
): CorrelationCluster[] {
  const highRisk = scans
    .filter((s) => s.riskScore >= minRisk)
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

  if (highRisk.length < 2) return [];

  const windowMs = Math.max(1, windowHours) * 3600 * 1000;
  const clusters: CorrelationCluster[] = [];

  // Cluster 1: Multi-vector social engineering (Phishing + Deepfake/Audio within window)
  const social = highRisk.filter((s) => s.module === 'phishing' || s.module === 'deepfake' || s.module === 'audio');
  if (social.length >= 2) {
    const anchorTime = new Date(social[0].createdAt).getTime();
    const inWindow = social.filter((s) => Math.abs(anchorTime - new Date(s.createdAt).getTime()) <= windowMs);
    const uniqueMods = Array.from(new Set(inWindow.map((s) => s.module)));
    if (uniqueMods.length >= 2) {
      const avg = inWindow.reduce((sum, s) => sum + s.riskScore, 0) / inWindow.length;
      const bonus = Math.min(18, (uniqueMods.length - 1) * 9);
      const composite = clampScore(avg + bonus);
      clusters.push({
        clusterKey: 'multi_vector_social_engineering',
        title: 'Coordinated Multi-Vector Social Engineering Pattern',
        modules: uniqueMods,
        scanIds: inWindow.map((s) => s.id),
        compositeRisk: composite,
        severity: classifySeverity(composite),
        rationale: `${inWindow.length} elevated-risk detections spanned ${uniqueMods.join(' + ')} within ${windowHours}h, suggesting possible impersonation or credential-harvesting escalation.`,
      });
    }
  }

  // Cluster 2: Phishing + Network anomaly (Potential compromise kill-chain)
  const killChain = highRisk.filter((s) => s.module === 'phishing' || s.module === 'network');
  if (killChain.length >= 2) {
    const anchorTime = new Date(killChain[0].createdAt).getTime();
    const inWindow = killChain.filter((s) => Math.abs(anchorTime - new Date(s.createdAt).getTime()) <= windowMs);
    const uniqueMods = Array.from(new Set(inWindow.map((s) => s.module)));
    if (uniqueMods.includes('phishing') && uniqueMods.includes('network')) {
      const avg = inWindow.reduce((sum, s) => sum + s.riskScore, 0) / inWindow.length;
      const composite = clampScore(avg + 12);
      clusters.push({
        clusterKey: 'phishing_to_network_killchain',
        title: 'Initial Access to Network Anomaly Correlation',
        modules: uniqueMods,
        scanIds: inWindow.map((s) => s.id),
        compositeRisk: composite,
        severity: classifySeverity(composite),
        rationale: `High-risk phishing activity co-occurred with anomalous network flow events inside a ${windowHours}h window. Investigate affected endpoints for post-click beaconing or scanning.`,
      });
    }
  }

  // Cluster 3: Repeated severe findings in the same module
  const mods: ScanModule[] = ['phishing', 'deepfake', 'audio', 'network'];
  for (const mod of mods) {
    const sameMod = highRisk.filter((s) => s.module === mod);
    if (sameMod.length >= 2) {
      const anchorTime = new Date(sameMod[0].createdAt).getTime();
      const inWindow = sameMod.filter((s) => Math.abs(anchorTime - new Date(s.createdAt).getTime()) <= windowMs);
      if (inWindow.length >= 2) {
        const peak = Math.max(...inWindow.map((s) => s.riskScore));
        const composite = clampScore(peak + Math.min(10, (inWindow.length - 1) * 3));
        clusters.push({
          clusterKey: `burst_${mod}`,
          title: `Elevated ${mod.charAt(0).toUpperCase() + mod.slice(1)} Detection Burst`,
          modules: [mod],
          scanIds: inWindow.map((s) => s.id),
          compositeRisk: composite,
          severity: classifySeverity(composite),
          rationale: `${inWindow.length} ${mod} detections exceeded risk ${minRisk} inside ${windowHours}h.`,
        });
      }
    }
  }

  return clusters.sort((a, b) => b.compositeRisk - a.compositeRisk);
}

export function buildExecutiveReportMarkdown(
  scans: ScanRecord[],
  incidents: Incident[],
  weights: RiskWeights = DEFAULT_RISK_WEIGHTS,
  reportType: 'executive' | 'incident' | 'forensic' | 'compliance' = 'executive',
): string {
  const now = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const platformRisk = computeWeightedPlatformRisk(scans, weights);
  const sev = classifySeverity(platformRisk);

  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const byMod: Record<ScanModule, number> = { phishing: 0, deepfake: 0, audio: 0, network: 0 };
  for (const s of scans) {
    counts[s.severity] += 1;
    byMod[s.module] += 1;
  }

  const openIncidents = incidents.filter((i) => i.status !== 'resolved' && i.status !== 'closed');
  const correlations = correlateThreats(scans, 72, 50);

  const headerTitle: Record<typeof reportType, string> = {
    executive: 'Executive Cybersecurity Posture Summary',
    incident: 'Active Incident Response & Triage Report',
    forensic: 'Multimodal Forensic Evidence Digest',
    compliance: 'Digital Trust & Governance Audit Summary',
  };

  const lines: string[] = [
    `# Aegis AI — ${headerTitle[reportType]}`,
    `Generated: ${now} UTC`,
    '',
    '## 1. Unified Risk Overview',
    `- **Composite Platform Risk Score:** ${platformRisk.toFixed(1)} / 100 (${sev})`,
    `- **Configured Weights:** Phishing ${weights.phishing}% · Deepfake ${weights.deepfake}% · Audio ${weights.audio}% · Network ${weights.network}%`,
    `- **Total Recorded Scans:** ${scans.length} (Critical: ${counts.Critical}, High: ${counts.High}, Medium: ${counts.Medium}, Low: ${counts.Low})`,
    `- **Module Coverage:** Phishing (${byMod.phishing}), Deepfake (${byMod.deepfake}), Audio (${byMod.audio}), Network (${byMod.network})`,
    `- **Open Incidents:** ${openIncidents.length} of ${incidents.length} total`,
    '',
    '## 2. Cross-Modal Threat Correlations',
  ];

  if (correlations.length === 0) {
    lines.push('- No multi-event correlation clusters crossed threshold (risk >= 50 within 72h).');
  } else {
    for (const c of correlations) {
      lines.push(`- **${c.title}** [${c.severity} · ${c.compositeRisk.toFixed(1)}/100]: ${c.rationale}`);
    }
  }

  lines.push('', '## 3. Top High-Risk Findings');
  const topScans = [...scans].sort((a, b) => b.riskScore - a.riskScore).slice(0, 8);
  if (topScans.length === 0) {
    lines.push('- No detection scans recorded yet.');
  } else {
    for (const s of topScans) {
      lines.push(
        `- **[${s.module.toUpperCase()}] ${s.targetLabel}** — ${s.verdict} (${s.severity}, risk ${s.riskScore.toFixed(1)}/100, confidence ${s.confidence.toFixed(1)}%, engine: ${s.engineMode})`,
      );
      if (s.summary) {
        lines.push(`  - ${s.summary}`);
      }
    }
  }

  lines.push('', '## 4. Incident Register');
  if (incidents.length === 0) {
    lines.push('- No incidents logged.');
  } else {
    for (const inc of incidents.slice(0, 10)) {
      lines.push(`- **${inc.title}** — Status: ${inc.status} · Severity: ${inc.severity} · Risk: ${inc.riskScore.toFixed(1)}/100 · Modules: ${inc.modules.join(', ')}`);
    }
  }

  lines.push(
    '',
    '## 5. Methodology & Transparency Notes',
    '- Automated risk scoring uses deterministic lexical, acoustic DSP, pixel-residual, and flow-anomaly analyzers inside the live web runtime.',
    '- Media and audio scores are probabilistic forensic indicators and must not be treated as standalone proof of authenticity. For deep learning inference (EfficientNet-ViT, wav2vec2, XGBoost/RF on benchmark datasets), connect the companion FastAPI service via `ML_SERVICE_URL`.',
  );

  return lines.join('\n');
}

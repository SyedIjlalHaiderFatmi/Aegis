import React from 'react';
import type { ScanModule, ScanRecord, SeverityLevel } from '../types/aegis.ts';
import { AlertTriangle, CheckCircle2, Info, ShieldAlert } from 'lucide-react';

export function severityTextClass(severity: SeverityLevel): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-amber-400';
    case 'Medium':
      return 'text-sky-400';
    default:
      return 'text-emerald-400';
  }
}

export function severityBarColor(severity: SeverityLevel): string {
  switch (severity) {
    case 'Critical':
      return 'bg-red-500';
    case 'High':
      return 'bg-amber-500';
    case 'Medium':
      return 'bg-sky-500';
    default:
      return 'bg-emerald-500';
  }
}

export function moduleDisplayName(module: ScanModule): string {
  switch (module) {
    case 'phishing':
      return 'Phishing & URL';
    case 'deepfake':
      return 'Deepfake Media';
    case 'audio':
      return 'Audio Authenticity';
    case 'network':
      return 'Network Security';
  }
}

/**
 * Unboxed semantic severity readout pairing text label + icon (WCAG non-hue-only signaling).
 */
export function SeverityLabel({ severity, className = '' }: { severity: SeverityLevel; className?: string }) {
  const Icon =
    severity === 'Critical'
      ? ShieldAlert
      : severity === 'High'
        ? AlertTriangle
        : severity === 'Medium'
          ? Info
          : CheckCircle2;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${severityTextClass(severity)} ${className}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      {severity}
    </span>
  );
}

export function RiskBar({ score, severity, className = '' }: { score: number; severity: SeverityLevel; className?: string }) {
  const width = Math.max(2, Math.min(100, score));
  return (
    <div className={`h-1.5 w-full bg-slate-800 rounded-full overflow-hidden ${className}`} role="progressbar" aria-valuenow={Math.round(score)} aria-valuemin={0} aria-valuemax={100}>
      <div className={`h-full ${severityBarColor(severity)} transition-all duration-300`} style={{ width: `${width}%` }} />
    </div>
  );
}

export function MetricTile({
  label,
  value,
  meta,
  accentClass = 'text-white',
}: {
  label: string;
  value: string;
  meta: string;
  accentClass?: string;
}) {
  return (
    <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5 flex flex-col justify-between gap-3">
      <div className="text-xs font-medium text-slate-400">{label}</div>
      <div className={`text-2xl lg:text-[28px] font-semibold font-mono tabular-nums tracking-tight ${accentClass}`}>
        {value}
      </div>
      <div className="text-xs text-slate-400 leading-snug">{meta}</div>
    </div>
  );
}

export function PageHeading({
  title,
  description,
  actions,
}: {
  title: string;
  description: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 pb-6 border-b border-slate-800/80">
      <div className="space-y-1.5 min-w-0">
        <h1 className="text-2xl font-semibold text-white tracking-tight">{title}</h1>
        <p className="text-sm text-slate-400 max-w-3xl leading-relaxed">{description}</p>
      </div>
      {actions && <div className="flex items-center gap-2.5 shrink-0 flex-wrap">{actions}</div>}
    </div>
  );
}

export function ScanResultCard({
  scan,
  onAskAssistant,
  onEscalateIncident,
}: {
  scan: ScanRecord;
  onAskAssistant?: (scan: ScanRecord) => void;
  onEscalateIncident?: (scan: ScanRecord) => void;
}) {
  return (
    <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div className="space-y-1.5 min-w-0">
          <div className="flex items-center gap-2 text-xs text-slate-400 flex-wrap">
            <span>{moduleDisplayName(scan.module)}</span>
            <span aria-hidden="true">·</span>
            <span>{scan.engineMode === 'ml_service' ? 'External ML Service' : 'Live Heuristic Engine'}</span>
            {scan.isSample && (
              <>
                <span aria-hidden="true">·</span>
                <span className="text-slate-300">Sample Lab Telemetry</span>
              </>
            )}
          </div>
          <h3 className="text-lg font-semibold text-white break-all">{scan.verdict}</h3>
          <p className="text-xs font-mono text-slate-400 break-all">{scan.targetLabel}</p>
        </div>

        <div className="sm:text-right shrink-0 space-y-1">
          <SeverityLabel severity={scan.severity} />
          <div className="text-3xl font-semibold font-mono tabular-nums text-white">
            {scan.riskScore.toFixed(1)}
            <span className="text-sm text-slate-500 font-normal"> / 100</span>
          </div>
          <div className="text-xs text-slate-400 font-mono tabular-nums">
            Confidence {scan.confidence.toFixed(0)}%
          </div>
        </div>
      </div>

      <div className="space-y-2">
        <RiskBar score={scan.riskScore} severity={scan.severity} />
        <p className="text-sm text-slate-300 leading-relaxed pt-1">{scan.summary}</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-slate-800/60">
        <div className="space-y-2.5">
          <h4 className="text-sm font-medium text-white">Detected indicators</h4>
          <ul className="space-y-2">
            {scan.indicators.map((ind, i) => (
              <li key={i} className="text-xs text-slate-300 leading-relaxed flex gap-2">
                <span className="text-blue-400 font-mono shrink-0">{String(i + 1).padStart(2, '0')}</span>
                <span>{ind}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="space-y-2.5">
          <h4 className="text-sm font-medium text-white">Recommended actions</h4>
          <ul className="space-y-2">
            {scan.recommendations.map((rec, i) => (
              <li key={i} className="text-xs text-slate-300 leading-relaxed flex gap-2">
                <span className="text-slate-500 shrink-0">•</span>
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {(onAskAssistant || onEscalateIncident) && (
        <div className="flex flex-wrap items-center gap-3 pt-4 border-t border-slate-800/60">
          {onAskAssistant && (
            <button
              type="button"
              onClick={() => onAskAssistant(scan)}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Explain with AI assistant
            </button>
          )}
          {onEscalateIncident && (
            <button
              type="button"
              onClick={() => onEscalateIncident(scan)}
              className="px-4 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Create incident from scan
            </button>
          )}
        </div>
      )}
    </div>
  );
}

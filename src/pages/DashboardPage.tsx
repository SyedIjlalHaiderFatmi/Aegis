import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight } from 'lucide-react';
import type { CorrelationCluster, Incident, PageRoute, RiskWeights, ScanModule, ScanRecord } from '../types/aegis.ts';
import { classifySeverity, computeWeightedPlatformRisk } from '../utils/riskEngine.ts';
import { MetricTile, moduleDisplayName, PageHeading, RiskBar, SeverityLabel, severityTextClass } from '../components/UiPrimitives.tsx';

export function DashboardPage({
  scans,
  incidents,
  correlations,
  weights,
  onNavigate,
  onOpenScanInAssistant,
}: {
  scans: ScanRecord[];
  incidents: Incident[];
  correlations: CorrelationCluster[];
  weights: RiskWeights;
  onNavigate: (route: PageRoute) => void;
  onOpenScanInAssistant: (scan: ScanRecord) => void;
}) {
  const compositeRisk = computeWeightedPlatformRisk(scans, weights);
  const compositeSeverity = classifySeverity(compositeRisk);
  const criticalOrHigh = scans.filter((s) => s.severity === 'Critical' || s.severity === 'High').length;
  const openIncidents = incidents.filter((i) => i.status !== 'resolved' && i.status !== 'closed').length;

  const moduleBreakdown: Array<{ name: string; module: ScanModule; count: number; avgRisk: number }> = (
    ['phishing', 'deepfake', 'audio', 'network'] as ScanModule[]
  ).map((mod) => {
    const items = scans.filter((s) => s.module === mod);
    const avg = items.length > 0 ? items.reduce((s, r) => s + r.riskScore, 0) / items.length : 0;
    return { name: moduleDisplayName(mod).split(' ')[0], module: mod, count: items.length, avgRisk: Math.round(avg * 10) / 10 };
  });

  const trendData = [...scans]
    .sort((a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime())
    .slice(-12)
    .map((s, idx) => ({
      label: `Scan ${idx + 1}`,
      risk: s.riskScore,
      target: `${moduleDisplayName(s.module)}: ${s.targetLabel}`,
    }));

  const recentScans = [...scans]
    .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime())
    .slice(0, 6);

  return (
    <div className="space-y-8">
      <PageHeading
        title="Security operations overview"
        description="Unified threat posture combining phishing, media forensics, audio authenticity, and offline network flow analysis."
        actions={
          <>
            <button
              type="button"
              onClick={() => onNavigate('phishing')}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Run new scan
            </button>
            <button
              type="button"
              onClick={() => onNavigate('reports')}
              className="px-4 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Generate report
            </button>
          </>
        }
      />

      {/* 4-column KPI strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <MetricTile
          label="Composite platform risk"
          value={`${compositeRisk.toFixed(1)}`}
          meta={`${compositeSeverity} severity · weighted across active modules`}
          accentClass={severityTextClass(compositeSeverity)}
        />
        <MetricTile
          label="Recorded scans"
          value={`${scans.length}`}
          meta={`${criticalOrHigh} rated High or Critical`}
        />
        <MetricTile
          label="Active incidents"
          value={`${openIncidents}`}
          meta={`${incidents.length} total tracked incidents`}
          accentClass={openIncidents > 0 ? 'text-amber-400' : 'text-emerald-400'}
        />
        <MetricTile
          label="Correlation clusters"
          value={`${correlations.length}`}
          meta="Multi-event patterns inside configured window"
          accentClass={correlations.length > 0 ? 'text-sky-400' : 'text-slate-200'}
        />
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 flex flex-col gap-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-white">Risk score trajectory</h2>
              <p className="text-xs text-slate-400">Chronological risk scores across your latest detections</p>
            </div>
            <span className="text-xs font-mono text-slate-500 tabular-nums">0–100 scale</span>
          </div>
          <div className="h-64 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trendData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <defs>
                  <linearGradient id="riskFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                <XAxis dataKey="label" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0A1020',
                    borderColor: 'rgba(148,163,184,0.2)',
                    borderRadius: 8,
                    fontSize: 12,
                    color: '#F1F5F9',
                  }}
                />
                <Area type="monotone" dataKey="risk" name="Risk score" stroke="#3B82F6" strokeWidth={2} fill="url(#riskFill)" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 flex flex-col gap-4">
          <div>
            <h2 className="text-base font-semibold text-white">Average risk by module</h2>
            <p className="text-xs text-slate-400">Mean score across stored detections per engine</p>
          </div>
          <div className="h-64 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={moduleBreakdown} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0A1020',
                    borderColor: 'rgba(148,163,184,0.2)',
                    borderRadius: 8,
                    fontSize: 12,
                    color: '#F1F5F9',
                  }}
                />
                <Bar dataKey="avgRisk" name="Avg risk" fill="#2563EB" radius={[6, 6, 0, 0]} maxBarSize={44} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Quick launcher + active correlations */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">Detection engines</h2>
            <span className="text-xs text-slate-500">Select a module</span>
          </div>
          <div className="divide-y divide-slate-800/80">
            {([
              { id: 'phishing' as PageRoute, title: 'Phishing & URL Analysis', desc: 'Lexical entropy, brand spoof, email headers' },
              { id: 'deepfake' as PageRoute, title: 'Deepfake Image & Video', desc: 'Frame extraction, ELA variance, noise residuals' },
              { id: 'audio' as PageRoute, title: 'Audio Authenticity', desc: 'STFT spectrogram, MFCC bands, vocoder cues' },
              { id: 'network' as PageRoute, title: 'Network Intrusion', desc: 'Offline CSV flows, libpcap parsing, SYN & port scans' },
            ]).map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => onNavigate(m.id)}
                className="w-full py-3.5 flex items-center justify-between gap-4 text-left group"
              >
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-100 group-hover:text-blue-400 transition-colors">
                    {m.title}
                  </div>
                  <div className="text-xs text-slate-400 truncate">{m.desc}</div>
                </div>
                <ArrowRight className="w-4 h-4 text-slate-500 group-hover:text-blue-400 shrink-0 transition-transform group-hover:translate-x-0.5" />
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-white">Cross-modal threat correlations</h2>
            <button
              type="button"
              onClick={() => onNavigate('threat-intel')}
              className="text-xs text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0"
            >
              Open threat intelligence
            </button>
          </div>
          {correlations.length === 0 ? (
            <p className="text-sm text-slate-400 py-8 text-center">
              No multi-vector correlation clusters have exceeded your configured threshold. Run scans across multiple engines to evaluate linkage.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {correlations.slice(0, 3).map((c) => (
                <div key={c.clusterKey} className="py-4 space-y-2 first:pt-1 last:pb-1">
                  <div className="flex items-center justify-between gap-3 flex-wrap">
                    <h3 className="text-sm font-medium text-white">{c.title}</h3>
                    <div className="flex items-center gap-3 shrink-0">
                      <SeverityLabel severity={c.severity} />
                      <span className="text-xs font-mono tabular-nums text-slate-300">
                        {c.compositeRisk.toFixed(1)}/100
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{c.rationale}</p>
                  <RiskBar score={c.compositeRisk} severity={c.severity} />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Recent scans table */}
      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800/80 flex items-center justify-between">
          <h2 className="text-base font-semibold text-white">Recent detections</h2>
          <button
            type="button"
            onClick={() => onNavigate('history')}
            className="text-xs text-blue-400 hover:text-blue-300 whitespace-nowrap shrink-0"
          >
            View full history
          </button>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="text-xs text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
              <tr>
                <th className="py-3 px-6 font-medium">Module</th>
                <th className="py-3 px-4 font-medium">Target</th>
                <th className="py-3 px-4 font-medium">Severity</th>
                <th className="py-3 px-4 font-medium text-right">Risk</th>
                <th className="py-3 px-6 font-medium text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {recentScans.map((scan) => (
                <tr key={scan.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-6 text-xs text-slate-300 whitespace-nowrap">{moduleDisplayName(scan.module)}</td>
                  <td className="py-3 px-4 text-xs font-mono text-slate-200 max-w-xs truncate">{scan.targetLabel}</td>
                  <td className="py-3 px-4 whitespace-nowrap"><SeverityLabel severity={scan.severity} /></td>
                  <td className="py-3 px-4 text-xs font-mono tabular-nums text-white text-right whitespace-nowrap">
                    {scan.riskScore.toFixed(1)}
                  </td>
                  <td className="py-3 px-6 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onOpenScanInAssistant(scan)}
                      className="text-xs text-blue-400 hover:text-blue-300"
                    >
                      Explain
                    </button>
                  </td>
                </tr>
              ))}
              {recentScans.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-8 px-6 text-center text-sm text-slate-400">
                    No scans recorded yet. Launch any detection engine above to begin.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

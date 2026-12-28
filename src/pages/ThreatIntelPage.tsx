import React from 'react';
import type { CorrelationCluster, Incident, RiskWeights, ScanRecord } from '../types/aegis.ts';
import { MODEL_REGISTRY } from '../utils/modelRegistry.ts';
import { classifySeverity, computeWeightedPlatformRisk } from '../utils/riskEngine.ts';
import { makeSafeId } from '../utils/validation.ts';
import { MetricTile, moduleDisplayName, PageHeading, RiskBar, SeverityLabel, severityTextClass } from '../components/UiPrimitives.tsx';

export function ThreatIntelPage({
  ownerId,
  scans,
  correlations,
  weights,
  onCreateIncident,
  onNavigateIncidents,
}: {
  ownerId: string;
  scans: ScanRecord[];
  correlations: CorrelationCluster[];
  weights: RiskWeights;
  onCreateIncident: (incident: Incident) => Promise<void>;
  onNavigateIncidents: () => void;
}) {
  const compositeRisk = computeWeightedPlatformRisk(scans, weights);
  const compositeSev = classifySeverity(compositeRisk);

  const handleEscalateCluster = async (cluster: CorrelationCluster) => {
    const now = new Date().toISOString();
    await onCreateIncident({
      id: makeSafeId('inc'),
      ownerId,
      title: cluster.title,
      description: cluster.rationale,
      severity: cluster.severity,
      status: 'open',
      riskScore: cluster.compositeRisk,
      relatedScanIds: cluster.scanIds.slice(0, 20),
      modules: cluster.modules.slice(0, 4),
      assignee: 'Unassigned',
      notes: 'Escalated automatically from Module 5 cross-modal correlation cluster.',
      createdAt: now,
      updatedAt: now,
    });
    onNavigateIncidents();
  };

  const weightTotal = weights.phishing + weights.deepfake + weights.audio + weights.network || 1;

  return (
    <div className="space-y-8">
      <PageHeading
        title="Unified threat intelligence"
        description="Central risk normalization, cross-modal correlation engine, and transparent model registry across all four detection engines."
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricTile
          label="Composite risk score"
          value={compositeRisk.toFixed(1)}
          meta={`${compositeSev} severity`}
          accentClass={severityTextClass(compositeSev)}
        />
        <MetricTile
          label="Phishing weight"
          value={`${Math.round((weights.phishing / weightTotal) * 100)}%`}
          meta="Normalized contribution"
        />
        <MetricTile
          label="Deepfake + Audio"
          value={`${Math.round(((weights.deepfake + weights.audio) / weightTotal) * 100)}%`}
          meta={`Media ${Math.round((weights.deepfake / weightTotal) * 100)}% · Audio ${Math.round((weights.audio / weightTotal) * 100)}%`}
        />
        <MetricTile
          label="Network weight"
          value={`${Math.round((weights.network / weightTotal) * 100)}%`}
          meta="Normalized contribution"
        />
      </div>

      {/* Correlation clusters */}
      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-5">
        <div className="flex items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white">Active correlation clusters</h2>
            <p className="text-xs text-slate-400">
              Identifies multi-vector campaigns and high-severity bursts across detection engines
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums">{correlations.length} found</span>
        </div>

        {correlations.length === 0 ? (
          <p className="text-sm text-slate-400 py-8 text-center">
            No threat clusters currently exceed correlation thresholds.
          </p>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {correlations.map((c) => (
              <div key={c.clusterKey} className="py-5 space-y-3 first:pt-1 last:pb-1">
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="text-xs text-slate-400">
                      Modules: {c.modules.map(moduleDisplayName).join(' · ')} · {c.scanIds.length} linked scans
                    </div>
                    <h3 className="text-sm font-semibold text-white">{c.title}</h3>
                    <p className="text-xs text-slate-300 leading-relaxed max-w-3xl">{c.rationale}</p>
                  </div>
                  <div className="flex sm:flex-col items-center sm:items-end gap-2 shrink-0">
                    <SeverityLabel severity={c.severity} />
                    <span className="text-lg font-mono tabular-nums font-semibold text-white">
                      {c.compositeRisk.toFixed(1)}
                    </span>
                  </div>
                </div>
                <RiskBar score={c.compositeRisk} severity={c.severity} />
                <button
                  type="button"
                  onClick={() => handleEscalateCluster(c)}
                  className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  Promote to incident
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Honest Model Metadata Registry */}
      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800/80 space-y-1">
          <h2 className="text-base font-semibold text-white">Model &amp; engine metadata registry</h2>
          <p className="text-xs text-slate-400">
            Transparent audit of live browser/server analyzers versus offline-trained Python ML architectures. No synthetic or fabricated accuracy metrics are displayed.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
              <tr>
                <th className="py-3 px-6 font-medium">Module</th>
                <th className="py-3 px-4 font-medium">Live runtime engine</th>
                <th className="py-3 px-4 font-medium">Companion ML architecture</th>
                <th className="py-3 px-4 font-medium">Benchmark datasets</th>
                <th className="py-3 px-6 font-medium">Offline metrics</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {MODEL_REGISTRY.map((m) => (
                <tr key={m.module} className="hover:bg-slate-800/20 align-top">
                  <td className="py-4 px-6 font-medium text-white whitespace-nowrap">{moduleDisplayName(m.module)}</td>
                  <td className="py-4 px-4 text-slate-300 max-w-xs">{m.liveEngineName}</td>
                  <td className="py-4 px-4 text-slate-300 max-w-xs">{m.companionArchitecture}</td>
                  <td className="py-4 px-4 text-slate-400">{m.datasets.join(' · ')}</td>
                  <td className="py-4 px-6 font-mono text-slate-400 whitespace-nowrap">{m.evaluationMetrics.f1}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

import React, { useState } from 'react';
import { Download, FilePlus2 } from 'lucide-react';
import type { Incident, ReportType, RiskWeights, ScanRecord, ThreatReport } from '../types/aegis.ts';
import { buildExecutiveReportMarkdown } from '../utils/riskEngine.ts';
import { makeSafeId } from '../utils/validation.ts';
import { PageHeading } from '../components/UiPrimitives.tsx';

export function ReportsPage({
  ownerId,
  scans,
  incidents,
  weights,
  reports,
  onSaveReport,
}: {
  ownerId: string;
  scans: ScanRecord[];
  incidents: Incident[];
  weights: RiskWeights;
  reports: ThreatReport[];
  onSaveReport: (report: ThreatReport) => Promise<void>;
}) {
  const [reportType, setReportType] = useState<ReportType>('executive');
  const [selected, setSelected] = useState<ThreatReport | null>(reports[0] ?? null);
  const [generating, setGenerating] = useState(false);

  const handleGenerate = async () => {
    setGenerating(true);
    try {
      const md = buildExecutiveReportMarkdown(scans, incidents, weights, reportType);
      const labels: Record<ReportType, string> = {
        executive: 'Executive Posture Report',
        incident: 'Incident Response Digest',
        forensic: 'Multimodal Forensic Report',
        compliance: 'Governance & Trust Summary',
      };
      const report: ThreatReport = {
        id: makeSafeId('rep'),
        ownerId,
        title: `${labels[reportType]} — ${new Date().toISOString().slice(0, 10)}`,
        reportType,
        contentMarkdown: md,
        scanCount: scans.length,
        incidentCount: incidents.length,
        createdAt: new Date().toISOString(),
      };
      await onSaveReport(report);
      setSelected(report);
    } finally {
      setGenerating(false);
    }
  };

  const downloadMarkdown = (r: ThreatReport) => {
    const blob = new Blob([r.contentMarkdown], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${r.id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      <PageHeading
        title="Security reports"
        description="Compile structured, evidence-grounded Markdown reports directly from stored scan and incident records."
        actions={
          <div className="flex items-center gap-2.5 flex-wrap">
            <select
              aria-label="Select report template"
              value={reportType}
              onChange={(e) => setReportType(e.target.value as ReportType)}
              className="bg-[#0F172A] border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200"
            >
              <option value="executive">Executive Summary</option>
              <option value="incident">Incident Response</option>
              <option value="forensic">Forensic Evidence</option>
              <option value="compliance">Compliance &amp; Trust</option>
            </select>
            <button
              type="button"
              disabled={generating}
              onClick={handleGenerate}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FilePlus2 className="w-3.5 h-3.5" />
              {generating ? 'Compiling…' : 'Generate report'}
            </button>
          </div>
        }
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-4 bg-[#0F172A] border border-slate-800/80 rounded-xl divide-y divide-slate-800/70">
          {reports.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No saved reports yet. Choose a template and click Generate report.
            </div>
          ) : (
            reports.map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => setSelected(r)}
                className={`w-full p-4 text-left space-y-1 transition-colors ${
                  selected?.id === r.id ? 'bg-blue-600/10' : 'hover:bg-slate-800/30'
                }`}
              >
                <div className="text-sm font-medium text-white truncate">{r.title}</div>
                <div className="text-xs text-slate-400 capitalize">
                  {r.reportType} · {r.scanCount} scans · {r.incidentCount} incidents
                </div>
              </button>
            ))
          )}
        </div>

        <div className="lg:col-span-8 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          {!selected ? (
            <div className="py-12 text-center text-sm text-slate-400">
              Generate or select a report to preview and download its Markdown content.
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
                <div>
                  <h2 className="text-base font-semibold text-white">{selected.title}</h2>
                  <p className="text-xs text-slate-400 font-mono">
                    Created {selected.createdAt.slice(0, 16).replace('T', ' ')} UTC
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => downloadMarkdown(selected)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-white rounded-lg whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  Download .md
                </button>
              </div>
              <pre className="bg-[#080D1A] border border-slate-800 rounded-lg p-5 text-xs font-mono text-slate-200 whitespace-pre-wrap leading-relaxed max-h-[560px] overflow-auto">
                {selected.contentMarkdown}
              </pre>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

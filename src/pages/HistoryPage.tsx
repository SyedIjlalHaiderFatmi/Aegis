import React, { useState } from 'react';
import { Download, Search, Trash2 } from 'lucide-react';
import type { ScanModule, ScanRecord, SeverityLevel } from '../types/aegis.ts';
import { moduleDisplayName, PageHeading, ScanResultCard, SeverityLabel } from '../components/UiPrimitives.tsx';

export function HistoryPage({
  scans,
  onDeleteScan,
  onAskAssistant,
  onEscalateIncident,
}: {
  scans: ScanRecord[];
  onDeleteScan: (id: string) => Promise<void>;
  onAskAssistant: (scan: ScanRecord) => void;
  onEscalateIncident: (scan: ScanRecord) => void;
}) {
  const [query, setQuery] = useState('');
  const [moduleFilter, setModuleFilter] = useState<'all' | ScanModule>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | SeverityLevel>('all');
  const [selected, setSelected] = useState<ScanRecord | null>(null);

  const filtered = scans.filter((s) => {
    if (moduleFilter !== 'all' && s.module !== moduleFilter) return false;
    if (severityFilter !== 'all' && s.severity !== severityFilter) return false;
    if (query.trim()) {
      const q = query.toLowerCase();
      return (
        s.targetLabel.toLowerCase().includes(q) ||
        s.verdict.toLowerCase().includes(q) ||
        s.summary.toLowerCase().includes(q)
      );
    }
    return true;
  });

  const exportCsv = () => {
    const header = 'id,created_at,module,target,verdict,severity,risk_score,confidence,engine_mode';
    const esc = (v: string) => `"${v.replace(/"/g, '""')}"`;
    const rows = filtered.map((s) =>
      [s.id, s.createdAt, s.module, esc(s.targetLabel), esc(s.verdict), s.severity, s.riskScore, s.confidence, s.engineMode].join(','),
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis_scan_history_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-8">
      <PageHeading
        title="Scan history"
        description="Search, filter, inspect, and export unified detection records across every module."
        actions={
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
        }
      />

      <div className="flex flex-col md:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search target, verdict, or summary…"
            className="w-full bg-[#0F172A] border border-slate-800 rounded-lg pl-10 pr-4 py-2 text-sm text-white placeholder:text-slate-500"
          />
        </div>
        <select
          aria-label="Filter by module"
          value={moduleFilter}
          onChange={(e) => setModuleFilter(e.target.value as 'all' | ScanModule)}
          className="bg-[#0F172A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200"
        >
          <option value="all">All modules</option>
          <option value="phishing">Phishing &amp; URL</option>
          <option value="deepfake">Deepfake Media</option>
          <option value="audio">Audio Authenticity</option>
          <option value="network">Network Security</option>
        </select>
        <select
          aria-label="Filter by severity"
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value as 'all' | SeverityLevel)}
          className="bg-[#0F172A] border border-slate-800 rounded-lg px-3 py-2 text-sm text-slate-200"
        >
          <option value="all">All severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
              <tr>
                <th className="py-3 px-6 font-medium">Module</th>
                <th className="py-3 px-4 font-medium">Target</th>
                <th className="py-3 px-4 font-medium">Verdict</th>
                <th className="py-3 px-4 font-medium">Severity</th>
                <th className="py-3 px-4 font-medium text-right">Risk</th>
                <th className="py-3 px-6 font-medium text-right">Delete</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filtered.map((s) => (
                <tr
                  key={s.id}
                  onClick={() => setSelected(s)}
                  className={`cursor-pointer transition-colors ${selected?.id === s.id ? 'bg-blue-600/10' : 'hover:bg-slate-800/30'}`}
                >
                  <td className="py-3 px-6 text-slate-300 whitespace-nowrap">{moduleDisplayName(s.module)}</td>
                  <td className="py-3 px-4 font-mono text-slate-200 max-w-xs truncate">{s.targetLabel}</td>
                  <td className="py-3 px-4 text-slate-300">{s.verdict}</td>
                  <td className="py-3 px-4 whitespace-nowrap"><SeverityLabel severity={s.severity} /></td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-white">{s.riskScore.toFixed(1)}</td>
                  <td className="py-3 px-6 text-right">
                    <button
                      type="button"
                      aria-label={`Delete scan ${s.targetLabel}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (selected?.id === s.id) setSelected(null);
                        void onDeleteScan(s.id);
                      }}
                      className="p-1.5 text-slate-500 hover:text-red-400 rounded"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-sm text-slate-400">
                    No scan records match your current search or filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected && (
        <ScanResultCard
          scan={selected}
          onAskAssistant={onAskAssistant}
          onEscalateIncident={onEscalateIncident}
        />
      )}
    </div>
  );
}

import React from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { Incident, ScanModule, ScanRecord } from '../types/aegis.ts';
import { moduleDisplayName, PageHeading } from '../components/UiPrimitives.tsx';

const SEV_COLORS: Record<string, string> = {
  Critical: '#EF4444',
  High: '#F59E0B',
  Medium: '#38BDF8',
  Low: '#10B981',
};

export function AnalyticsPage({ scans, incidents }: { scans: ScanRecord[]; incidents: Incident[] }) {
  const sevCounts = ['Critical', 'High', 'Medium', 'Low'].map((sev) => ({
    name: sev,
    value: scans.filter((s) => s.severity === sev).length,
  }));

  const modStats = (['phishing', 'deepfake', 'audio', 'network'] as ScanModule[]).map((m) => {
    const list = scans.filter((s) => s.module === m);
    const avgRisk = list.length ? list.reduce((a, b) => a + b.riskScore, 0) / list.length : 0;
    const avgConf = list.length ? list.reduce((a, b) => a + b.confidence, 0) / list.length : 0;
    return {
      module: moduleDisplayName(m).split(' ')[0],
      scans: list.length,
      avgRisk: Math.round(avgRisk * 10) / 10,
      avgConf: Math.round(avgConf * 10) / 10,
    };
  });

  const incByStatus = ['open', 'investigating', 'contained', 'resolved', 'closed'].map((st) => ({
    status: st,
    count: incidents.filter((i) => i.status === st).length,
  }));

  return (
    <div className="space-y-8">
      <PageHeading
        title="Security analytics"
        description="Quantitative breakdowns computed strictly from recorded scans and tracked incidents."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <h2 className="text-sm font-semibold text-white">Severity distribution</h2>
          <div className="h-64 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={sevCounts} dataKey="value" nameKey="name" innerRadius={58} outerRadius={88} paddingAngle={3}>
                  {sevCounts.map((entry) => (
                    <Cell key={entry.name} fill={SEV_COLORS[entry.name]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0A1020', borderColor: 'rgba(148,163,184,0.2)', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className="grid grid-cols-2 gap-2 text-xs">
            {sevCounts.map((s) => (
              <div key={s.name} className="flex items-center justify-between text-slate-300 px-2 py-1">
                <span>{s.name}</span>
                <span className="font-mono tabular-nums text-white">{s.value}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <h2 className="text-sm font-semibold text-white">Risk vs. confidence by engine</h2>
          <div className="h-72 w-full min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={modStats} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                <XAxis dataKey="module" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ backgroundColor: '#0A1020', borderColor: 'rgba(148,163,184,0.2)', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }} />
                <Bar dataKey="avgRisk" name="Avg risk" fill="#3B82F6" radius={[5, 5, 0, 0]} />
                <Bar dataKey="avgConf" name="Avg confidence" fill="#64748B" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <h2 className="text-sm font-semibold text-white">Incident lifecycle counts</h2>
        <div className="h-56 w-full min-w-0">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={incByStatus} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
              <XAxis dataKey="status" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
              <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
              <Tooltip contentStyle={{ backgroundColor: '#0A1020', borderColor: 'rgba(148,163,184,0.2)', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }} />
              <Bar dataKey="count" name="Incidents" fill="#F59E0B" radius={[6, 6, 0, 0]} maxBarSize={48} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}

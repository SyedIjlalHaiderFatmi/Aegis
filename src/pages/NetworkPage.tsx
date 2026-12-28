import React, { useState } from 'react';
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
import { Upload } from 'lucide-react';
import type { NetworkDetails, ScanRecord } from '../types/aegis.ts';
import { analyzeNetworkCsvViaServer } from '../services/api.ts';
import { analyzeNetworkTraffic, generateSampleFlowCsv, parseFlowCsv, parsePcapBuffer } from '../utils/networkEngine.ts';
import { LIMITS } from '../utils/validation.ts';
import { PageHeading, ScanResultCard } from '../components/UiPrimitives.tsx';

export function NetworkPage({
  ownerId,
  scans,
  onSaveScan,
  onAskAssistant,
  onEscalateIncident,
}: {
  ownerId: string;
  scans: ScanRecord[];
  onSaveScan: (scan: ScanRecord) => Promise<void>;
  onAskAssistant: (scan: ScanRecord) => void;
  onEscalateIncident: (scan: ScanRecord) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latest, setLatest] = useState<ScanRecord | null>(
    () => scans.find((s) => s.module === 'network') ?? null,
  );

  const runCsvAnalysis = async (csvText: string, label: string) => {
    setError(null);
    setBusy(true);
    try {
      let record: ScanRecord;
      try {
        record = await analyzeNetworkCsvViaServer({ ownerId, label, csvText });
      } catch {
        const rows = parseFlowCsv(csvText);
        record = analyzeNetworkTraffic({ ownerId, label, sourceFormat: 'csv', rawRecords: rows });
      }
      setLatest(record);
      await onSaveScan(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to parse network flow CSV.');
    } finally {
      setBusy(false);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    if (file.size > LIMITS.maxNetworkBytes) {
      setError('Capture file exceeds the 15 MB offline analysis limit.');
      return;
    }

    const lower = file.name.toLowerCase();
    if (lower.endsWith('.csv')) {
      const text = await file.text();
      await runCsvAnalysis(text, file.name);
      return;
    }

    if (lower.endsWith('.pcap')) {
      setBusy(true);
      try {
        const buf = await file.arrayBuffer();
        const pkts = parsePcapBuffer(buf);
        if (pkts.length === 0) {
          throw new Error('No Ethernet/IPv4 packets found inside the uploaded PCAP file.');
        }
        const record = analyzeNetworkTraffic({
          ownerId,
          label: file.name,
          sourceFormat: 'pcap',
          rawRecords: pkts,
        });
        setLatest(record);
        await onSaveScan(record);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Could not parse PCAP file.');
      } finally {
        setBusy(false);
      }
      return;
    }

    setError('Supported formats: offline flow logs (.csv) or standard libpcap captures (.pcap).');
  };

  const details = latest?.details as NetworkDetails | undefined;
  const protoData = details
    ? Object.entries(details.protocolCounts).map(([protocol, packets]) => ({ protocol, packets }))
    : [];

  return (
    <div className="space-y-8">
      <PageHeading
        title="Network intrusion & anomaly detection"
        description="Analyze authorized offline flow CSVs and standard libpcap captures for SYN floods, port scanning, volume spikes, and suspicious administrative or C2 ports."
        actions={
          <button
            type="button"
            disabled={busy}
            onClick={() => runCsvAnalysis(generateSampleFlowCsv(), 'lab_ids_sample_capture.csv')}
            className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Run controlled lab CSV
          </button>
        }
      />

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <label
          htmlFor="network-file"
          className="flex flex-col items-center justify-center gap-3 border border-dashed border-slate-700 hover:border-blue-500/70 rounded-xl p-8 cursor-pointer bg-[#080D1A]/60 transition-colors text-center"
        >
          <Upload className="w-6 h-6 text-blue-400" />
          <div className="space-y-1">
            <div className="text-sm font-medium text-white">
              {busy ? 'Parsing packets and aggregating flows…' : 'Upload offline flow CSV or libpcap (.pcap) file'}
            </div>
            <div className="text-xs text-slate-400">
              Max 15 MB · Strictly offline authorized monitoring (no live packet sniffing)
            </div>
          </div>
          <input
            id="network-file"
            type="file"
            accept=".csv,.pcap"
            onChange={handleFileUpload}
            className="sr-only"
          />
        </label>

        {error && (
          <div role="alert" className="text-xs text-red-300 bg-red-950/40 border border-red-900/60 rounded-lg p-3">
            {error}
          </div>
        )}
      </div>

      {latest && (
        <div className="space-y-6">
          <ScanResultCard
            scan={latest}
            onAskAssistant={onAskAssistant}
            onEscalateIncident={onEscalateIncident}
          />

          {details && (
            <>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
                  <div className="text-xs text-slate-400">Total packets</div>
                  <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                    {details.totalPackets.toLocaleString()}
                  </div>
                </div>
                <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
                  <div className="text-xs text-slate-400">Aggregated flows</div>
                  <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                    {details.totalFlows}
                  </div>
                </div>
                <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
                  <div className="text-xs text-slate-400">Flagged flows</div>
                  <div className="text-2xl font-mono tabular-nums font-semibold text-amber-400 mt-2">
                    {details.suspiciousFlowCount}
                  </div>
                </div>
                <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
                  <div className="text-xs text-slate-400">Total volume</div>
                  <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                    {(details.totalBytes / 1024).toFixed(1)} KB
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
                <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
                  <h3 className="text-sm font-semibold text-white">Incident timeline (flows vs anomalies)</h3>
                  <div className="h-60 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={details.timelineBuckets} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                        <XAxis dataKey="bucket" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                        <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#0A1020', borderColor: 'rgba(148,163,184,0.2)', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }} />
                        <Area type="monotone" dataKey="totalFlows" name="Total flows" stroke="#3B82F6" fill="#3B82F6" fillOpacity={0.18} />
                        <Area type="monotone" dataKey="anomalousFlows" name="Anomalous" stroke="#EF4444" fill="#EF4444" fillOpacity={0.25} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </div>

                <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
                  <h3 className="text-sm font-semibold text-white">Protocol distribution (packets)</h3>
                  <div className="h-60 w-full min-w-0">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={protoData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                        <XAxis dataKey="protocol" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                        <YAxis tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={{ backgroundColor: '#0A1020', borderColor: 'rgba(148,163,184,0.2)', borderRadius: 8, fontSize: 12, color: '#F1F5F9' }} />
                        <Bar dataKey="packets" fill="#3B82F6" radius={[6, 6, 0, 0]} maxBarSize={44} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              </div>

              {details.flaggedFlows.length > 0 && (
                <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
                  <div className="px-6 py-4 border-b border-slate-800/80">
                    <h3 className="text-sm font-semibold text-white">Flagged suspicious flows</h3>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
                        <tr>
                          <th className="py-3 px-6 font-medium">Source → Destination</th>
                          <th className="py-3 px-4 font-medium">Proto</th>
                          <th className="py-3 px-4 font-medium text-right">Packets</th>
                          <th className="py-3 px-4 font-medium">Detected flags</th>
                          <th className="py-3 px-6 font-medium text-right">Score</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {details.flaggedFlows.map((f, i) => (
                          <tr key={i} className="hover:bg-slate-800/30">
                            <td className="py-3 px-6 font-mono text-slate-200 whitespace-nowrap">
                              {f.srcIp} → {f.dstIp}:{f.dstPort}
                            </td>
                            <td className="py-3 px-4 text-slate-300 font-mono">{f.protocol}</td>
                            <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-200">{f.packets}</td>
                            <td className="py-3 px-4 text-amber-300">{f.flags.join(' · ')}</td>
                            <td className="py-3 px-6 text-right font-mono tabular-nums text-white">{f.anomalyScore.toFixed(0)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

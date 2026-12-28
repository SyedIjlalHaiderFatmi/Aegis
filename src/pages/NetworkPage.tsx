import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import {
  Activity,
  ChevronDown,
  ChevronUp,
  Cpu,
  Download,
  Pause,
  Play,
  Radar,
  Save,
  ShieldAlert,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import type {
  HostNetworkTelemetry,
  LiveTrafficEvent,
  NetworkDetails,
  ScanRecord,
} from '../types/aegis.ts';
import {
  analyzeNetworkCsvViaServer,
  clearLiveTrafficBuffer,
  fetchLiveTrafficSnapshot,
  runSafeLiveSelfProbe,
} from '../services/api.ts';
import { buildLiveSnapshotScan, summarizeLiveWindow } from '../utils/liveMonitorEngine.ts';
import { analyzeNetworkTraffic, generateSampleFlowCsv, parseFlowCsv, parsePcapBuffer } from '../utils/networkEngine.ts';
import { LIMITS } from '../utils/validation.ts';
import { PageHeading, ScanResultCard } from '../components/UiPrimitives.tsx';

const MAX_CLIENT_LIVE_EVENTS = 250;

function mergeUniqueEvents(existing: LiveTrafficEvent[], incoming: LiveTrafficEvent[]): LiveTrafficEvent[] {
  const byId = new Map<string, LiveTrafficEvent>();
  for (const ev of incoming) {
    byId.set(ev.id, ev);
  }
  for (const ev of existing) {
    if (!byId.has(ev.id)) {
      byId.set(ev.id, ev);
    }
  }
  return Array.from(byId.values())
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    .slice(0, MAX_CLIENT_LIVE_EVENTS);
}

function formatEventTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(11, 19);
  return d.toISOString().slice(11, 19);
}

function scoreTextClass(score: number): string {
  if (score >= 70) return 'text-red-400 font-semibold';
  if (score >= 35) return 'text-amber-300 font-semibold';
  return 'text-slate-300';
}

function statusTextClass(code: number): string {
  if (code >= 500) return 'text-red-400';
  if (code >= 400) return 'text-amber-300';
  if (code >= 200 && code < 400) return 'text-emerald-400';
  return 'text-slate-300';
}

function formatBytesPerSec(bps: number): string {
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
  if (bps >= 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${Math.round(bps)} B/s`;
}

function formatTotalBytes(bytes: number): string {
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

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
  const [activeTab, setActiveTab] = useState<'live' | 'offline'>('live');

  // Offline CSV / PCAP state
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latest, setLatest] = useState<ScanRecord | null>(
    () => scans.find((s) => s.module === 'network') ?? null,
  );

  // Real-time SSE Live Monitor state
  const [liveEvents, setLiveEvents] = useState<LiveTrafficEvent[]>([]);
  const [hostTelemetry, setHostTelemetry] = useState<HostNetworkTelemetry | null>(null);
  const [liveTableView, setLiveTableView] = useState<'events' | 'sockets'>('events');
  const [streamStatus, setStreamStatus] = useState<'connecting' | 'connected' | 'reconnecting'>('connecting');
  const [paused, setPaused] = useState(false);
  const [pendingCount, setPendingCount] = useState(0);
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  const [liveIngestEnabled, setLiveIngestEnabled] = useState(false);
  const [liveBusy, setLiveBusy] = useState<'probe' | 'save' | 'clear' | null>(null);
  const [liveNotice, setLiveNotice] = useState<{ kind: 'info' | 'error'; text: string } | null>(null);
  const [showAgentGuide, setShowAgentGuide] = useState(false);

  const pausedRef = useRef(false);
  const pendingBufferRef = useRef<LiveTrafficEvent[]>([]);
  pausedRef.current = paused;

  const hydrateFromSnapshot = useCallback(async () => {
    try {
      const snap = await fetchLiveTrafficSnapshot();
      setLiveIngestEnabled(Boolean(snap.liveIngestEnabled));
      if (snap.hostTelemetry) {
        setHostTelemetry(snap.hostTelemetry);
      }
      setLiveEvents((prev) => mergeUniqueEvents(prev, snap.events));
    } catch {
      // Leave SSE reconnection active if snapshot request fails temporarily
    }
  }, []);

  useEffect(() => {
    let active = true;
    const source = new EventSource('/api/v1/network/live-stream');

    const onInit = (ev: MessageEvent) => {
      if (!active) return;
      try {
        const parsed = JSON.parse(ev.data) as {
          events?: LiveTrafficEvent[];
          hostTelemetry?: HostNetworkTelemetry;
          liveIngestEnabled?: boolean;
        };
        setStreamStatus('connected');
        if (typeof parsed.liveIngestEnabled === 'boolean') {
          setLiveIngestEnabled(parsed.liveIngestEnabled);
        }
        if (parsed.hostTelemetry) {
          setHostTelemetry(parsed.hostTelemetry);
        }
        if (Array.isArray(parsed.events)) {
          if (pausedRef.current) {
            pendingBufferRef.current = mergeUniqueEvents(pendingBufferRef.current, parsed.events);
            setPendingCount(pendingBufferRef.current.length);
          } else {
            setLiveEvents((prev) => mergeUniqueEvents(prev, parsed.events ?? []));
          }
        }
      } catch {
        // Ignore malformed init frame
      }
    };

    const onHostTelemetry = (ev: MessageEvent) => {
      if (!active || pausedRef.current) return;
      try {
        const parsed = JSON.parse(ev.data) as HostNetworkTelemetry;
        if (parsed && Array.isArray(parsed.interfaces)) {
          setHostTelemetry(parsed);
        }
      } catch {
        // Ignore malformed host telemetry frame
      }
    };

    const onTraffic = (ev: MessageEvent) => {
      if (!active) return;
      try {
        const event = JSON.parse(ev.data) as LiveTrafficEvent;
        if (!event || !event.id) return;
        if (pausedRef.current) {
          pendingBufferRef.current = mergeUniqueEvents(pendingBufferRef.current, [event]);
          setPendingCount(pendingBufferRef.current.length);
        } else {
          setLiveEvents((prev) => mergeUniqueEvents(prev, [event]));
        }
      } catch {
        // Ignore malformed traffic frame
      }
    };

    const onClear = () => {
      if (!active) return;
      pendingBufferRef.current = [];
      setPendingCount(0);
      setLiveEvents([]);
    };

    source.addEventListener('init', onInit as EventListener);
    source.addEventListener('host_telemetry', onHostTelemetry as EventListener);
    source.addEventListener('traffic', onTraffic as EventListener);
    source.addEventListener('clear', onClear as EventListener);
    source.onopen = () => {
      if (active) setStreamStatus('connected');
    };
    source.onerror = () => {
      if (!active) return;
      setStreamStatus('reconnecting');
      void hydrateFromSnapshot();
    };

    return () => {
      active = false;
      source.removeEventListener('init', onInit as EventListener);
      source.removeEventListener('host_telemetry', onHostTelemetry as EventListener);
      source.removeEventListener('traffic', onTraffic as EventListener);
      source.removeEventListener('clear', onClear as EventListener);
      source.close();
    };
  }, [hydrateFromSnapshot]);

  const handleTogglePause = () => {
    setPaused((prev) => {
      if (prev) {
        const queued = pendingBufferRef.current;
        pendingBufferRef.current = [];
        setPendingCount(0);
        if (queued.length > 0) {
          setLiveEvents((cur) => mergeUniqueEvents(cur, queued));
        }
      }
      return !prev;
    });
  };

  const handleSafeProbe = async () => {
    setLiveNotice(null);
    setLiveBusy('probe');
    try {
      await runSafeLiveSelfProbe();
      setLiveNotice({
        kind: 'info',
        text: 'Sent 3 real self-test HTTP requests (/api/v1/health, /.env.aegis-self-test, /api/v1/models?check=safe_probe). Watch them stream in real time.',
      });
      // Ensure immediate consistency even if tab was briefly reconnecting
      setTimeout(() => {
        if (!pausedRef.current) {
          void hydrateFromSnapshot();
        }
      }, 450);
    } catch (err) {
      setLiveNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Unable to run self-probe verification.',
      });
    } finally {
      setLiveBusy(null);
    }
  };

  const handleSaveSnapshot = async () => {
    if (liveEvents.length === 0) return;
    setLiveNotice(null);
    setLiveBusy('save');
    try {
      const scan = buildLiveSnapshotScan(ownerId, liveEvents);
      setLatest(scan);
      await onSaveScan(scan);
      setLiveNotice({
        kind: 'info',
        text: `Saved live snapshot (${liveEvents.length} events) to Scan History and Threat Intelligence.`,
      });
    } catch (err) {
      setLiveNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Could not save live traffic snapshot.',
      });
    } finally {
      setLiveBusy(null);
    }
  };

  const handleClearBuffer = async () => {
    setLiveNotice(null);
    setLiveBusy('clear');
    try {
      await clearLiveTrafficBuffer();
      pendingBufferRef.current = [];
      setPendingCount(0);
      setLiveEvents([]);
      setLiveNotice({ kind: 'info', text: 'Cleared live telemetry buffer.' });
    } catch (err) {
      setLiveNotice({
        kind: 'error',
        text: err instanceof Error ? err.message : 'Failed to clear live telemetry buffer.',
      });
    } finally {
      setLiveBusy(null);
    }
  };

  const liveSummary = useMemo(() => summarizeLiveWindow(liveEvents), [liveEvents]);
  const visibleEvents = useMemo(
    () => (flaggedOnly ? liveEvents.filter((e) => e.anomalyScore >= 35) : liveEvents),
    [liveEvents, flaggedOnly],
  );

  // Offline handlers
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

  const statusDotClass =
    paused
      ? 'bg-amber-400'
      : streamStatus === 'connected'
        ? 'bg-emerald-400'
        : 'bg-amber-400 animate-pulse';

  const statusLabel = paused
    ? pendingCount > 0
      ? `Paused · ${pendingCount} queued`
      : 'Paused'
    : streamStatus === 'connected'
      ? 'Live stream active'
      : streamStatus === 'reconnecting'
        ? 'Reconnecting…'
        : 'Connecting…';

  return (
    <div className="space-y-8">
      <PageHeading
        title="Network intrusion & anomaly detection"
        description="Monitor live HTTP server traffic in real time via Server-Sent Events, optionally ingest authorized local NIC flows, or analyze offline flow CSVs and libpcap captures."
        actions={
          activeTab === 'live' ? (
            <button
              type="button"
              disabled={liveBusy !== null}
              onClick={handleSafeProbe}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 flex items-center gap-1.5"
            >
              <Radar className="w-3.5 h-3.5" />
              {liveBusy === 'probe' ? 'Sending probe…' : 'Run safe self-probe'}
            </button>
          ) : (
            <button
              type="button"
              disabled={busy}
              onClick={() => runCsvAnalysis(generateSampleFlowCsv(), 'lab_ids_sample_capture.csv')}
              className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Run controlled lab CSV
            </button>
          )
        }
      />

      {/* Mode Switcher */}
      <div className="flex items-center gap-1 border-b border-slate-800/80">
        <button
          type="button"
          onClick={() => setActiveTab('live')}
          className={`px-4 py-2.5 text-xs font-medium border-b-2 transition-colors flex items-center gap-2 whitespace-nowrap ${
            activeTab === 'live'
              ? 'border-blue-500 text-white'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          Live Traffic Monitor
        </button>
        <button
          type="button"
          onClick={() => setActiveTab('offline')}
          className={`px-4 py-2.5 text-xs font-medium border-b-2 transition-colors flex items-center gap-2 whitespace-nowrap ${
            activeTab === 'offline'
              ? 'border-blue-500 text-white'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Upload className="w-3.5 h-3.5" />
          Offline CSV / PCAP
        </button>
      </div>

      {activeTab === 'live' ? (
        <div className="space-y-6">
          {/* Controls & Honest Scope Strip */}
          <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-4 flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs min-w-0">
              <span className="inline-flex items-center gap-2 text-slate-100 font-medium whitespace-nowrap">
                <span className={`w-2 h-2 rounded-full ${statusDotClass}`} />
                {statusLabel}
              </span>
              <span className="text-slate-400 whitespace-nowrap">
                Host NIC:{' '}
                <span className={hostTelemetry?.available ? 'text-emerald-400 font-medium' : 'text-slate-300 font-medium'}>
                  {hostTelemetry?.available ? 'Active (/proc/net)' : 'Unavailable'}
                </span>
              </span>
              <span className="text-slate-400 whitespace-nowrap">
                Raw capture:{' '}
                <span className={hostTelemetry?.rawCaptureSupported ? 'text-emerald-400 font-medium' : 'text-amber-300 font-medium'}>
                  {hostTelemetry?.rawCaptureSupported ? 'Supported' : 'Needs CAP_NET_RAW'}
                </span>
              </span>
              <span className="text-slate-400 whitespace-nowrap">
                Agent:{' '}
                <span className={liveIngestEnabled ? 'text-emerald-400 font-medium' : 'text-slate-300 font-medium'}>
                  {liveIngestEnabled ? 'Enabled' : 'Optional'}
                </span>
              </span>
            </div>

            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleTogglePause}
                className="px-3 py-1.5 text-xs font-medium bg-slate-800/80 hover:bg-slate-700/80 text-slate-100 rounded-lg border border-slate-700/70 transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                {paused ? <Play className="w-3.5 h-3.5" /> : <Pause className="w-3.5 h-3.5" />}
                {paused ? 'Resume' : 'Pause'}
              </button>
              <button
                type="button"
                disabled={liveEvents.length === 0 || liveBusy !== null}
                onClick={handleSaveSnapshot}
                className="px-3 py-1.5 text-xs font-medium bg-slate-800/80 hover:bg-slate-700/80 disabled:opacity-40 text-slate-100 rounded-lg border border-slate-700/70 transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                <Save className="w-3.5 h-3.5" />
                {liveBusy === 'save' ? 'Saving…' : 'Save snapshot as scan'}
              </button>
              <button
                type="button"
                disabled={liveBusy !== null}
                onClick={handleClearBuffer}
                className="px-3 py-1.5 text-xs font-medium bg-slate-800/60 hover:bg-red-950/60 hover:border-red-900/60 hover:text-red-200 disabled:opacity-40 text-slate-300 rounded-lg border border-slate-700/60 transition-colors flex items-center gap-1.5 whitespace-nowrap"
              >
                <Trash2 className="w-3.5 h-3.5" />
                Clear
              </button>
            </div>
          </div>

          {liveNotice && (
            <div
              role={liveNotice.kind === 'error' ? 'alert' : 'status'}
              className={`text-xs rounded-lg p-3 border ${
                liveNotice.kind === 'error'
                  ? 'text-red-300 bg-red-950/40 border-red-900/60'
                  : 'text-blue-200 bg-blue-950/35 border-blue-900/50'
              }`}
            >
              {liveNotice.text}
            </div>
          )}

          {/* Live KPI Summary */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
              <div className="text-xs text-slate-400">Events in window</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                {liveSummary.totalEvents}
              </div>
              <div className="text-[11px] text-slate-500 mt-1 font-mono tabular-nums">
                {liveSummary.httpCount} HTTP · {liveSummary.hostNicCount} host · {liveSummary.nicAgentCount} agent
              </div>
            </div>
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
              <div className="text-xs text-slate-400">Flagged events</div>
              <div
                className={`text-2xl font-mono tabular-nums font-semibold mt-2 ${
                  liveSummary.flaggedEvents > 0 ? 'text-amber-400' : 'text-white'
                }`}
              >
                {liveSummary.flaggedEvents}
              </div>
              <div className="text-[11px] text-slate-500 mt-1 font-mono tabular-nums">
                Window risk: {liveSummary.riskScore}/100 ({liveSummary.severity})
              </div>
            </div>
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
              <div className="text-xs text-slate-400">Avg latency</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                {liveSummary.avgLatencyMs} ms
              </div>
              <div className="text-[11px] text-slate-500 mt-1 font-mono tabular-nums">
                {(liveSummary.totalBytes / 1024).toFixed(1)} KB total
              </div>
            </div>
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5">
              <div className="text-xs text-slate-400">Rate / min</div>
              <div className="text-2xl font-mono tabular-nums font-semibold text-white mt-2">
                {liveSummary.requestsPerMinute.toFixed(1)}
              </div>
              <div className="text-[11px] text-slate-500 mt-1 font-mono tabular-nums">
                {liveSummary.statusCounts.clientError} 4xx · {liveSummary.statusCounts.serverError} 5xx
              </div>
            </div>
          </div>

          {/* Live Host Network Interfaces (real Linux /proc/net/dev telemetry) */}
          {hostTelemetry?.available && hostTelemetry.interfaces.length > 0 && (
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-blue-400" />
                  <h3 className="text-sm font-semibold text-white">Live host network interfaces</h3>
                </div>
                <span className="text-[11px] font-mono tabular-nums text-slate-400">
                  Total: RX {formatBytesPerSec(hostTelemetry.totalRxBytesPerSec)} · TX {formatBytesPerSec(hostTelemetry.totalTxBytesPerSec)} · {hostTelemetry.totalPacketsPerSec} pkt/s
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {hostTelemetry.interfaces.slice(0, 6).map((nic) => (
                  <div
                    key={nic.iface}
                    className="bg-[#080D1A] border border-slate-800/80 rounded-lg p-4 space-y-2"
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-mono font-semibold text-white">{nic.iface}</span>
                      <span className="text-[11px] font-mono tabular-nums text-emerald-400">
                        {(nic.rxPacketsPerSec + nic.txPacketsPerSec).toFixed(1)} pkt/s
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-2 text-[11px] font-mono tabular-nums">
                      <div>
                        <div className="text-slate-500">RX rate</div>
                        <div className="text-slate-200">{formatBytesPerSec(nic.rxBytesPerSec)}</div>
                        <div className="text-slate-500 text-[10px]">{formatTotalBytes(nic.rxBytes)} total</div>
                      </div>
                      <div>
                        <div className="text-slate-500">TX rate</div>
                        <div className="text-slate-200">{formatBytesPerSec(nic.txBytesPerSec)}</div>
                        <div className="text-slate-500 text-[10px]">{formatTotalBytes(nic.txBytes)} total</div>
                      </div>
                    </div>
                    <div className="text-[10px] font-mono tabular-nums text-slate-500 pt-1 border-t border-slate-800/70">
                      Errors: {nic.rxErrors + nic.txErrors} · Drops: {nic.rxDrops + nic.txDrops}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* Live Timeline + Patterns */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-8 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-white">Live event timeline (total vs flagged)</h3>
                <span className="text-[11px] text-slate-400 font-mono">Rolling 250-event window</span>
              </div>
              <div className="h-56 w-full min-w-0">
                {liveSummary.timelineBuckets.length > 0 ? (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={liveSummary.timelineBuckets} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                      <XAxis dataKey="bucket" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0A1020',
                          borderColor: 'rgba(148,163,184,0.2)',
                          borderRadius: 8,
                          fontSize: 12,
                          color: '#F1F5F9',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="total"
                        name="Total events"
                        stroke="#3B82F6"
                        fill="#3B82F6"
                        fillOpacity={0.18}
                        isAnimationActive={false}
                      />
                      <Area
                        type="monotone"
                        dataKey="flagged"
                        name="Flagged"
                        stroke="#EF4444"
                        fill="#EF4444"
                        fillOpacity={0.25}
                        isAnimationActive={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                ) : (
                  <div className="h-full flex items-center justify-center text-xs text-slate-500 border border-dashed border-slate-800 rounded-lg">
                    Waiting for real HTTP requests or authorized NIC-agent events…
                  </div>
                )}
              </div>
            </div>

            <div className="lg:col-span-4 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-amber-400" />
                <h3 className="text-sm font-semibold text-white">Detected patterns</h3>
              </div>
              {liveSummary.detectedPatterns.length > 0 ? (
                <ul className="space-y-2">
                  {liveSummary.detectedPatterns.map((pattern) => (
                    <li
                      key={pattern}
                      className="text-xs text-amber-200 bg-amber-950/25 border border-amber-900/40 rounded-lg px-3 py-2"
                    >
                      {pattern}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-400 leading-relaxed">
                  No probe paths, injection signatures, scanner user-agents, or 30-second burst anomalies detected in the current window.
                </p>
              )}
              <div className="pt-3 border-t border-slate-800/80 text-[11px] text-slate-400 leading-relaxed">
                Telemetry reflects actual requests reaching this server and any authenticated local NIC agent streams. No traffic is fabricated or simulated.
              </div>
            </div>
          </div>

          {/* Live Event Table / Active Host Sockets Toggle */}
          <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-white">
                  {liveTableView === 'events' ? 'Real-time event stream' : 'Active host TCP / UDP sockets'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Client and remote peer IP addresses are masked before leaving the server.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="flex items-center gap-1 bg-[#080D1A] border border-slate-800/80 rounded-lg p-0.5">
                  <button
                    type="button"
                    onClick={() => setLiveTableView('events')}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${
                      liveTableView === 'events' ? 'bg-blue-600/80 text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Event stream ({liveEvents.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setLiveTableView('sockets')}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${
                      liveTableView === 'sockets' ? 'bg-blue-600/80 text-white' : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Active sockets ({hostTelemetry?.activeSockets.length ?? 0})
                  </button>
                </div>
                {liveTableView === 'events' && (
                  <div className="flex items-center gap-1 bg-[#080D1A] border border-slate-800/80 rounded-lg p-0.5">
                    <button
                      type="button"
                      onClick={() => setFlaggedOnly(false)}
                      className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${
                        !flaggedOnly ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      All
                    </button>
                    <button
                      type="button"
                      onClick={() => setFlaggedOnly(true)}
                      className={`px-2.5 py-1 text-[11px] font-medium rounded-md transition-colors ${
                        flaggedOnly ? 'bg-amber-950/80 text-amber-300' : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      Flagged ({liveSummary.flaggedEvents})
                    </button>
                  </div>
                )}
              </div>
            </div>

            {liveTableView === 'events' ? (
              visibleEvents.length > 0 ? (
                <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224] sticky top-0">
                      <tr>
                        <th className="py-3 px-6 font-medium whitespace-nowrap">Time</th>
                        <th className="py-3 px-3 font-medium whitespace-nowrap">Source</th>
                        <th className="py-3 px-3 font-medium">Method / Path</th>
                        <th className="py-3 px-3 font-medium whitespace-nowrap">Client</th>
                        <th className="py-3 px-3 font-medium text-right whitespace-nowrap">Status</th>
                        <th className="py-3 px-3 font-medium text-right whitespace-nowrap">Latency</th>
                        <th className="py-3 px-3 font-medium">Flags</th>
                        <th className="py-3 px-6 font-medium text-right whitespace-nowrap">Score</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60">
                      {visibleEvents.map((ev) => (
                        <tr
                          key={ev.id}
                          className={`hover:bg-slate-800/30 ${ev.anomalyScore >= 35 ? 'bg-amber-950/10' : ''}`}
                        >
                          <td className="py-2.5 px-6 font-mono tabular-nums text-slate-400 whitespace-nowrap">
                            {formatEventTime(ev.timestamp)}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                            {ev.source === 'nic_agent' ? 'AGENT' : ev.source === 'host_nic' ? 'HOST' : 'HTTP'}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-200 max-w-[300px] truncate" title={`${ev.method} ${ev.path}`}>
                            <span className="text-blue-400 mr-1.5">{ev.method}</span>
                            {ev.path}
                          </td>
                          <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                            {ev.clientIpMasked}
                          </td>
                          <td className={`py-2.5 px-3 font-mono tabular-nums text-right whitespace-nowrap ${statusTextClass(ev.statusCode)}`}>
                            {ev.statusCode}
                          </td>
                          <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                            {ev.latencyMs} ms
                          </td>
                          <td className="py-2.5 px-3 text-amber-300 max-w-[260px]">
                            {ev.flags.length > 0 ? ev.flags.join(' · ') : <span className="text-slate-600">—</span>}
                          </td>
                          <td className={`py-2.5 px-6 font-mono tabular-nums text-right whitespace-nowrap ${scoreTextClass(ev.anomalyScore)}`}>
                            {ev.anomalyScore}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="p-10 text-center space-y-2">
                  <div className="text-sm text-slate-300 font-medium">
                    {flaggedOnly ? 'No flagged events in the current window' : 'No live events captured yet'}
                  </div>
                  <p className="text-xs text-slate-500 max-w-md mx-auto">
                    {flaggedOnly
                      ? 'Switch back to All events or run a safe self-probe to confirm anomaly rule detection.'
                      : 'Click "Run safe self-probe" above to send three harmless real HTTP requests and verify live detection.'}
                  </p>
                </div>
              )
            ) : hostTelemetry?.activeSockets.length ? (
              <div className="overflow-x-auto max-h-[420px] overflow-y-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224] sticky top-0">
                    <tr>
                      <th className="py-3 px-6 font-medium whitespace-nowrap">Proto</th>
                      <th className="py-3 px-3 font-medium whitespace-nowrap">State</th>
                      <th className="py-3 px-3 font-medium text-right whitespace-nowrap">Local Port</th>
                      <th className="py-3 px-3 font-medium whitespace-nowrap">Remote Peer</th>
                      <th className="py-3 px-6 font-medium">Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {hostTelemetry.activeSockets.map((sock) => (
                      <tr key={sock.key} className={`hover:bg-slate-800/30 ${sock.flagged ? 'bg-amber-950/10' : ''}`}>
                        <td className="py-2.5 px-6 font-mono text-blue-400 whitespace-nowrap">{sock.protocol}</td>
                        <td className="py-2.5 px-3 font-mono text-slate-200 whitespace-nowrap">{sock.state}</td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                          :{sock.localPort}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap">
                          {sock.remotePort > 0 ? `${sock.remoteIpMasked}:${sock.remotePort}` : sock.remoteIpMasked}
                        </td>
                        <td className="py-2.5 px-6 text-amber-300">
                          {sock.anomalyFlags.length > 0 ? sock.anomalyFlags.join(' · ') : <span className="text-slate-600">—</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="p-10 text-center text-xs text-slate-500">
                Host kernel socket table (/proc/net/tcp, /proc/net/udp) is not available on this runtime.
              </div>
            )}
          </div>

          {/* Collapsible Local NIC Agent Setup Guide */}
          <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
            <button
              type="button"
              onClick={() => setShowAgentGuide((prev) => !prev)}
              className="w-full px-6 py-4 flex items-center justify-between text-left hover:bg-slate-800/30 transition-colors"
            >
              <div className="flex items-center gap-2.5">
                <Terminal className="w-4 h-4 text-blue-400" />
                <div>
                  <div className="text-sm font-medium text-white">Raw Wi-Fi / Ethernet packet capture agent (local machine)</div>
                  <div className="text-xs text-slate-400">
                    Host interface counters &amp; active sockets run built-in above; use this script for raw L2/L3 packet sniffing on your PC
                  </div>
                </div>
              </div>
              {showAgentGuide ? (
                <ChevronUp className="w-4 h-4 text-slate-400 shrink-0" />
              ) : (
                <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
              )}
            </button>

            {showAgentGuide && (
              <div className="px-6 pb-6 pt-2 border-t border-slate-800/80 space-y-4 text-xs text-slate-300 leading-relaxed">
                <p>
                  This hosted server already runs live HTTP telemetry <strong>and</strong> unprivileged Linux kernel
                  interface/socket monitoring (<span className="font-mono text-slate-200">/proc/net/dev</span>,{' '}
                  <span className="font-mono text-slate-200">/proc/net/tcp</span>,{' '}
                  <span className="font-mono text-slate-200">/proc/net/udp</span>). Raw Ethernet/Wi-Fi packet sniffing
                  (<span className="font-mono text-slate-200">AF_PACKET / CAP_NET_RAW</span>) is blocked by managed cloud
                  containers, so to capture raw packets on your own authorized laptop or lab network, download and run
                  the included agent:
                </p>

                <div className="flex flex-wrap items-center gap-3">
                  <a
                    href="/api/v1/network/agent-script"
                    download="live_capture_agent.py"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download live_capture_agent.py
                  </a>
                  <span className="text-[11px] text-slate-400">
                    Zero pip installs required for <span className="font-mono">--mode proc</span>; install{' '}
                    <span className="font-mono">scapy</span> only for raw <span className="font-mono">--mode pcap</span>.
                  </span>
                </div>

                <div className="bg-[#080D1A] border border-slate-800 rounded-lg p-4 font-mono text-[11px] text-slate-200 overflow-x-auto space-y-1">
                  <div className="text-slate-500"># 1. Configure matching token in server env &amp; local shell</div>
                  <div>export AEGIS_URL=&quot;http://localhost:3000&quot;</div>
                  <div>export LIVE_INGEST_TOKEN=&quot;your-long-random-token&quot;</div>
                  <div className="text-slate-500 pt-2"># 2. Zero-dependency mode (auto-selects Scapy pcap if root, else /proc/net)</div>
                  <div>python3 live_capture_agent.py --mode auto --batch-sec 2</div>
                  <div className="text-slate-500 pt-2"># 3. Optional raw Wi-Fi/Ethernet packet capture (requires Scapy + sudo)</div>
                  <div>pip install scapy &amp;&amp; sudo -E python3 live_capture_agent.py --mode pcap --iface eth0</div>
                </div>
                <p className="text-slate-400">
                  The <span className="font-mono text-slate-300">/api/v1/network/live-ingest</span> endpoint stays safely
                  disabled (HTTP 503) unless <span className="font-mono text-slate-300">LIVE_INGEST_TOKEN</span> is set on
                  the server.
                </p>
              </div>
            )}
          </div>
        </div>
      ) : (
        /* Offline CSV / PCAP Tab */
        <div className="space-y-6">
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
                  Max 15 MB · Strictly offline authorized monitoring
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
                            <Tooltip
                              contentStyle={{
                                backgroundColor: '#0A1020',
                                borderColor: 'rgba(148,163,184,0.2)',
                                borderRadius: 8,
                                fontSize: 12,
                                color: '#F1F5F9',
                              }}
                            />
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
                            <Tooltip
                              contentStyle={{
                                backgroundColor: '#0A1020',
                                borderColor: 'rgba(148,163,184,0.2)',
                                borderRadius: 8,
                                fontSize: 12,
                                color: '#F1F5F9',
                              }}
                            />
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
      )}
    </div>
  );
}

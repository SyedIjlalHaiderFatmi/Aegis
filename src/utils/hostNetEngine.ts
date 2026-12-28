import type {
  HostInterfaceStats,
  HostSocketSummary,
  LiveTrafficEvent,
} from '../types/aegis.ts';
import { maskClientIp, scoreLiveEvent } from './liveMonitorEngine.ts';

const TCP_STATES: Record<string, string> = {
  '01': 'ESTABLISHED',
  '02': 'SYN_SENT',
  '03': 'SYN_RECV',
  '04': 'FIN_WAIT1',
  '05': 'FIN_WAIT2',
  '06': 'TIME_WAIT',
  '07': 'CLOSE',
  '08': 'CLOSE_WAIT',
  '09': 'LAST_ACK',
  '0A': 'LISTEN',
  '0B': 'CLOSING',
};

const SENSITIVE_HOST_PORTS = new Set([
  23, 135, 139, 445, 1433, 3389, 4444, 5555, 5900, 6667, 8081, 31337,
]);

export interface RawInterfaceCounter {
  iface: string;
  rxBytes: number;
  rxPackets: number;
  rxErrors: number;
  rxDrops: number;
  txBytes: number;
  txPackets: number;
  txErrors: number;
  txDrops: number;
}

/**
 * Decodes a little-endian 8-char hex IPv4 address from Linux /proc/net/tcp|udp.
 */
export function decodeProcHexIpv4(hexIp: string): string {
  const clean = (hexIp || '').trim();
  if (!/^[0-9a-fA-F]{8}$/.test(clean)) return 'unknown';
  const b0 = parseInt(clean.slice(6, 8), 16);
  const b1 = parseInt(clean.slice(4, 6), 16);
  const b2 = parseInt(clean.slice(2, 4), 16);
  const b3 = parseInt(clean.slice(0, 2), 16);
  return `${b0}.${b1}.${b2}.${b3}`;
}

/**
 * Decodes a hex port value from Linux /proc/net/tcp|udp.
 */
export function decodeProcHexPort(hexPort: string): number {
  const val = parseInt((hexPort || '').trim(), 16);
  return Number.isFinite(val) && val >= 0 && val <= 65535 ? val : 0;
}

/**
 * Parses Linux /proc/net/dev interface byte/packet/error/drop counters.
 */
export function parseProcNetDev(raw: string): RawInterfaceCounter[] {
  const results: RawInterfaceCounter[] = [];
  const lines = (raw || '').split('\n').slice(2);
  for (const line of lines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;
    const iface = line.slice(0, colonIdx).trim();
    if (!iface || !/^[a-zA-Z0-9_.-]{1,24}$/.test(iface)) continue;
    const cols = line
      .slice(colonIdx + 1)
      .trim()
      .split(/\s+/)
      .map((n) => Number(n));
    if (cols.length < 12 || cols.slice(0, 12).some((n) => !Number.isFinite(n))) continue;
    results.push({
      iface,
      rxBytes: cols[0],
      rxPackets: cols[1],
      rxErrors: cols[2],
      rxDrops: cols[3],
      txBytes: cols[8],
      txPackets: cols[9],
      txErrors: cols[10],
      txDrops: cols[11],
    });
  }
  return results;
}

/**
 * Computes per-second RX/TX throughput rates from two consecutive /proc/net/dev samples.
 */
export function computeInterfaceRates(
  previous: RawInterfaceCounter[],
  current: RawInterfaceCounter[],
  elapsedSec: number,
): HostInterfaceStats[] {
  const prevMap = new Map(previous.map((item) => [item.iface, item]));
  const dt = Math.max(0.25, elapsedSec);

  return current.map((cur) => {
    const prev = prevMap.get(cur.iface);
    const rxBytesDelta = prev && cur.rxBytes >= prev.rxBytes ? cur.rxBytes - prev.rxBytes : 0;
    const txBytesDelta = prev && cur.txBytes >= prev.txBytes ? cur.txBytes - prev.txBytes : 0;
    const rxPktDelta = prev && cur.rxPackets >= prev.rxPackets ? cur.rxPackets - prev.rxPackets : 0;
    const txPktDelta = prev && cur.txPackets >= prev.txPackets ? cur.txPackets - prev.txPackets : 0;

    return {
      ...cur,
      rxBytesPerSec: Math.round(rxBytesDelta / dt),
      txBytesPerSec: Math.round(txBytesDelta / dt),
      rxPacketsPerSec: Math.round((rxPktDelta / dt) * 10) / 10,
      txPacketsPerSec: Math.round((txPktDelta / dt) * 10) / 10,
    };
  });
}

/**
 * Parses Linux /proc/net/tcp or /proc/net/udp into privacy-safe masked socket summaries.
 */
export function parseProcNetSockets(
  raw: string,
  protocol: 'TCP' | 'UDP',
  maxRows = 120,
): HostSocketSummary[] {
  const out: HostSocketSummary[] = [];
  const lines = (raw || '').split('\n').slice(1);

  for (const line of lines) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4) continue;
    const [localHex, remHex, stateHex] = [cols[1], cols[2], cols[3].toUpperCase()];
    const [localIpHex, localPortHex] = localHex.split(':');
    const [remIpHex, remPortHex] = remHex.split(':');
    if (!localIpHex || !localPortHex || !remIpHex || !remPortHex) continue;

    const state = TCP_STATES[stateHex] || (protocol === 'UDP' ? 'ACTIVE' : 'OTHER');
    const localPort = decodeProcHexPort(localPortHex);
    const remotePort = decodeProcHexPort(remPortHex);
    const rawRemoteIp = decodeProcHexIpv4(remIpHex);
    const remoteIpMasked = rawRemoteIp === '0.0.0.0' ? '*' : maskClientIp(rawRemoteIp);

    const anomalyFlags: string[] = [];
    if (SENSITIVE_HOST_PORTS.has(remotePort) || (state === 'LISTEN' && SENSITIVE_HOST_PORTS.has(localPort))) {
      const p = SENSITIVE_HOST_PORTS.has(remotePort) ? remotePort : localPort;
      anomalyFlags.push(`Sensitive port :${p}`);
    }
    if (protocol === 'TCP' && state === 'SYN_RECV') {
      anomalyFlags.push('Half-open SYN_RECV handshake');
    }

    const key = `${protocol}:${state}:${localPort}:${remoteIpMasked}:${remotePort}`;
    out.push({
      key,
      protocol,
      state,
      localPort,
      remoteIpMasked,
      remotePort,
      flagged: anomalyFlags.length > 0,
      anomalyFlags,
    });

    if (out.length >= maxRows) break;
  }

  return out;
}

/**
 * Checks Linux /proc/self/status CapEff hex bitmask for CAP_NET_RAW (bit 13).
 */
export function hasCapNetRaw(procSelfStatus: string): boolean {
  const match = /^CapEff:\s*([0-9a-fA-F]+)/m.exec(procSelfStatus || '');
  if (!match) return false;
  try {
    const capEff = BigInt(`0x${match[1]}`);
    return (capEff & (1n << 13n)) !== 0n;
  } catch {
    return false;
  }
}

/**
 * Converts a newly observed live host socket into a scored LiveTrafficEvent.
 */
export function socketToLiveEvent(sock: HostSocketSummary): LiveTrafficEvent {
  const target = sock.remotePort > 0
    ? `${sock.remoteIpMasked}:${sock.remotePort} (local :${sock.localPort})`
    : `local :${sock.localPort} (${sock.state})`;

  const extraFlags = sock.anomalyFlags.filter((f) => !f.startsWith('Sensitive port'));
  return scoreLiveEvent({
    source: 'host_nic',
    method: sock.state === 'LISTEN' ? 'LISTEN' : sock.protocol,
    path: target,
    protocol: sock.protocol,
    statusCode: sock.state === 'SYN_RECV' ? 102 : 200,
    latencyMs: 0,
    bytes: 0,
    clientIp: sock.remoteIpMasked === '*' ? '127.0.0.1' : sock.remoteIpMasked,
    dstPort: sock.remotePort || sock.localPort,
    extraFlags,
  });
}

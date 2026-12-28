import type { NetworkDetails, NetworkFlowSummary, ScanRecord } from '../types/aegis.ts';
import { classifySeverity } from './riskEngine.ts';
import { clampScore, makeSafeId, sanitizeList, truncate } from './validation.ts';

const SUSPICIOUS_PORTS = new Set([23, 135, 139, 445, 1433, 3389, 4444, 5555, 5900, 6667, 8081, 31337]);

interface RawPacketOrFlow {
  timestampSec: number;
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: string;
  packets: number;
  bytes: number;
  synCount: number;
  ackCount: number;
  durationSec: number;
}

export function generateSampleFlowCsv(): string {
  const rows = [
    'timestamp,src_ip,dst_ip,dst_port,protocol,packets,bytes,syn_count,ack_count,duration_sec',
    '1735390001,10.0.14.22,142.250.190.46,443,TCP,18,14200,1,17,2.4',
    '1735390004,10.0.14.25,13.107.42.14,443,TCP,24,18900,1,23,3.1',
    '1735390009,10.0.14.12,8.8.8.8,53,UDP,4,312,0,0,0.2',
    '1735390015,10.0.14.22,172.64.150.28,443,TCP,31,28400,1,30,4.8',
    '1735390020,198.51.100.77,10.0.14.5,22,TCP,420,29400,418,2,1.9',
    '1735390021,198.51.100.77,10.0.14.5,23,TCP,120,7680,119,1,0.7',
    '1735390022,198.51.100.77,10.0.14.5,445,TCP,96,6144,95,0,0.6',
    '1735390023,198.51.100.77,10.0.14.5,3389,TCP,140,8960,138,1,0.8',
    '1735390024,198.51.100.77,10.0.14.5,1433,TCP,88,5632,87,0,0.5',
    '1735390025,198.51.100.77,10.0.14.5,4444,TCP,64,4096,64,0,0.4',
    '1735390032,10.0.14.41,203.0.113.88,4444,TCP,210,1680000,1,209,18.5',
    '1735390040,10.0.14.25,10.0.14.1,53,UDP,6,480,0,0,0.1',
    '1735390055,10.0.14.30,151.101.1.69,443,TCP,22,19600,1,21,2.2',
    '1735390070,192.0.2.15,10.0.14.8,80,TCP,9800,14700000,9750,12,2.1',
    '1735390082,10.0.14.22,142.250.190.46,443,TCP,19,15300,1,18,2.7',
    '1735390098,10.0.14.41,203.0.113.88,4444,TCP,198,1590000,1,197,18.2',
  ];
  return rows.join('\n');
}

function parseIpv4(view: DataView, offset: number): string {
  return `${view.getUint8(offset)}.${view.getUint8(offset + 1)}.${view.getUint8(offset + 2)}.${view.getUint8(offset + 3)}`;
}

/**
 * Minimal safe binary libpcap parser (supports Ethernet/IPv4/TCP/UDP records).
 */
export function parsePcapBuffer(buffer: ArrayBuffer): RawPacketOrFlow[] {
  if (buffer.byteLength < 24) {
    throw new Error('File is smaller than a valid libpcap global header (24 bytes).');
  }
  const view = new DataView(buffer);
  const magic = view.getUint32(0, false);
  let littleEndian = false;
  let isNano = false;

  if (magic === 0xd4c3b2a1) littleEndian = true;
  else if (magic === 0xa1b2c3d4) littleEndian = false;
  else if (magic === 0x4d3cb2a1) {
    littleEndian = true;
    isNano = true;
  } else if (magic === 0xa1b23c4d) {
    littleEndian = false;
    isNano = true;
  } else {
    throw new Error('Unsupported capture header. Please upload a standard libpcap (.pcap) file or flow CSV.');
  }

  const packets: RawPacketOrFlow[] = [];
  let offset = 24;
  const maxPackets = 25000;

  while (offset + 16 <= buffer.byteLength && packets.length < maxPackets) {
    const tsSec = view.getUint32(offset, littleEndian);
    const tsFrac = view.getUint32(offset + 4, littleEndian);
    const inclLen = view.getUint32(offset + 8, littleEndian);
    offset += 16;

    if (inclLen === 0 || offset + inclLen > buffer.byteLength) break;

    const pktOffset = offset;
    offset += inclLen;

    // Ethernet header (14 bytes) -> IPv4 (0x0800)
    if (inclLen < 34) continue;
    const etherType = view.getUint16(pktOffset + 12, false);
    if (etherType !== 0x0800) continue;

    const ipOffset = pktOffset + 14;
    const ihl = (view.getUint8(ipOffset) & 0x0f) * 4;
    if (ihl < 20 || ipOffset + ihl > pktOffset + inclLen) continue;

    const protoNum = view.getUint8(ipOffset + 9);
    const srcIp = parseIpv4(view, ipOffset + 12);
    const dstIp = parseIpv4(view, ipOffset + 16);
    const l4Offset = ipOffset + ihl;

    let dstPort = 0;
    let protocol = 'OTHER';
    let synCount = 0;
    let ackCount = 0;

    if (protoNum === 6 && l4Offset + 14 <= pktOffset + inclLen) {
      protocol = 'TCP';
      dstPort = view.getUint16(l4Offset + 2, false);
      const flags = view.getUint8(l4Offset + 13);
      if (flags & 0x02) synCount = 1;
      if (flags & 0x10) ackCount = 1;
    } else if (protoNum === 17 && l4Offset + 4 <= pktOffset + inclLen) {
      protocol = 'UDP';
      dstPort = view.getUint16(l4Offset + 2, false);
    } else if (protoNum === 1) {
      protocol = 'ICMP';
    }

    packets.push({
      timestampSec: tsSec + tsFrac / (isNano ? 1e9 : 1e6),
      srcIp,
      dstIp,
      dstPort,
      protocol,
      packets: 1,
      bytes: inclLen,
      synCount,
      ackCount,
      durationSec: 0.05,
    });
  }

  return packets;
}

export function parseFlowCsv(csvText: string): RawPacketOrFlow[] {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (lines.length < 2) {
    throw new Error('CSV must include a header row and at least one flow record.');
  }

  const headers = lines[0].split(',').map((h) => h.trim().toLowerCase());
  const findIdx = (names: string[]) => headers.findIndex((h) => names.some((n) => h === n || h.includes(n)));

  const idxTs = findIdx(['timestamp', 'time', 'ts']);
  const idxSrc = findIdx(['src_ip', 'source ip', 'source', 'srcip']);
  const idxDst = findIdx(['dst_ip', 'dest ip', 'destination', 'dstip']);
  const idxPort = findIdx(['dst_port', 'destination port', 'dport', 'port']);
  const idxProto = findIdx(['protocol', 'proto']);
  const idxPkts = findIdx(['packets', 'pkts', 'total fwd packets']);
  const idxBytes = findIdx(['bytes', 'total length', 'octets']);
  const idxSyn = findIdx(['syn_count', 'syn flag', 'syn']);
  const idxAck = findIdx(['ack_count', 'ack flag', 'ack']);
  const idxDur = findIdx(['duration_sec', 'duration', 'dur']);

  const records: RawPacketOrFlow[] = [];
  for (let i = 1; i < Math.min(lines.length, 5000); i += 1) {
    const cols = lines[i].split(',').map((c) => c.trim());
    if (cols.length < 3) continue;
    const srcIp = idxSrc >= 0 && cols[idxSrc] ? cols[idxSrc] : 'unknown';
    const dstIp = idxDst >= 0 && cols[idxDst] ? cols[idxDst] : 'unknown';
    const dstPort = idxPort >= 0 ? Math.max(0, Math.min(65535, Number(cols[idxPort]) || 0)) : 0;
    const protocol = (idxProto >= 0 && cols[idxProto] ? cols[idxProto] : 'TCP').toUpperCase();
    const packets = idxPkts >= 0 ? Math.max(1, Number(cols[idxPkts]) || 1) : 1;
    const bytes = idxBytes >= 0 ? Math.max(0, Number(cols[idxBytes]) || 0) : packets * 64;
    const synCount = idxSyn >= 0 ? Math.max(0, Number(cols[idxSyn]) || 0) : 0;
    const ackCount = idxAck >= 0 ? Math.max(0, Number(cols[idxAck]) || 0) : 0;
    const durationSec = idxDur >= 0 ? Math.max(0.01, Number(cols[idxDur]) || 1) : 1;
    const tsVal = idxTs >= 0 ? Number(cols[idxTs]) : NaN;
    const timestampSec = Number.isFinite(tsVal) ? tsVal : i * 5;

    records.push({ timestampSec, srcIp, dstIp, dstPort, protocol, packets, bytes, synCount, ackCount, durationSec });
  }

  if (records.length === 0) {
    throw new Error('No valid network flow rows could be parsed from the CSV.');
  }
  return records;
}

export function analyzeNetworkTraffic(params: {
  ownerId: string;
  label: string;
  sourceFormat: 'csv' | 'pcap';
  rawRecords: RawPacketOrFlow[];
}): ScanRecord {
  const { ownerId, label, sourceFormat, rawRecords } = params;

  // Aggregate into 4-tuple flows
  const flowMap = new Map<string, NetworkFlowSummary & { minTs: number; maxTs: number }>();
  const protocolCounts: Record<string, number> = {};
  let totalPackets = 0;
  let totalBytes = 0;

  for (const r of rawRecords) {
    totalPackets += r.packets;
    totalBytes += r.bytes;
    protocolCounts[r.protocol] = (protocolCounts[r.protocol] ?? 0) + r.packets;

    const key = `${r.srcIp}|${r.dstIp}|${r.dstPort}|${r.protocol}`;
    const existing = flowMap.get(key);
    if (existing) {
      existing.packets += r.packets;
      existing.bytes += r.bytes;
      existing.synCount += r.synCount;
      existing.ackCount += r.ackCount;
      existing.minTs = Math.min(existing.minTs, r.timestampSec);
      existing.maxTs = Math.max(existing.maxTs, r.timestampSec);
      existing.durationSec = Math.max(existing.durationSec, existing.maxTs - existing.minTs, r.durationSec);
    } else {
      flowMap.set(key, {
        srcIp: r.srcIp,
        dstIp: r.dstIp,
        dstPort: r.dstPort,
        protocol: r.protocol,
        packets: r.packets,
        bytes: r.bytes,
        synCount: r.synCount,
        ackCount: r.ackCount,
        durationSec: Math.max(0.05, r.durationSec),
        anomalyScore: 0,
        flags: [],
        minTs: r.timestampSec,
        maxTs: r.timestampSec,
      });
    }
  }

  const flows = Array.from(flowMap.values());
  const portsBySrc = new Map<string, Set<number>>();
  for (const f of flows) {
    if (!portsBySrc.has(f.srcIp)) portsBySrc.set(f.srcIp, new Set());
    if (f.dstPort > 0) portsBySrc.get(f.srcIp)!.add(f.dstPort);
  }

  // Z-score statistics on bytes/sec
  const bpsList = flows.map((f) => f.bytes / Math.max(0.05, f.durationSec));
  const meanBps = bpsList.reduce((s, v) => s + v, 0) / Math.max(1, bpsList.length);
  const stdBps = Math.sqrt(bpsList.reduce((s, v) => s + (v - meanBps) ** 2, 0) / Math.max(1, bpsList.length)) || 1;

  const detectedAttacks = new Set<string>();
  const srcStats = new Map<string, { flows: number; bytes: number; anomalyCount: number }>();

  for (let i = 0; i < flows.length; i += 1) {
    const f = flows[i];
    const flags: string[] = [];
    let score = 0;

    const synRatio = f.packets > 0 ? f.synCount / f.packets : 0;
    const pps = f.packets / Math.max(0.05, f.durationSec);
    const zBps = (bpsList[i] - meanBps) / stdBps;
    const uniquePorts = portsBySrc.get(f.srcIp)?.size ?? 1;

    if (f.synCount >= 40 && synRatio >= 0.7) {
      score += 48;
      flags.push('SYN-Flood Pattern');
      detectedAttacks.add('SYN Flood / Half-Open DoS');
    }
    if (uniquePorts >= 5) {
      score += 40;
      flags.push(`Port Scan (${uniquePorts} ports)`);
      detectedAttacks.add('Horizontal/Vertical Port Scan');
    }
    if (pps >= 500 || zBps >= 2.1) {
      score += 34;
      flags.push(`Volume Spike (${Math.round(pps)} pps)`);
      detectedAttacks.add('Traffic Volume Anomaly / Potential DoS');
    }
    if (SUSPICIOUS_PORTS.has(f.dstPort)) {
      score += 26;
      flags.push(`Sensitive Port :${f.dstPort}`);
      if (f.dstPort === 4444 || f.dstPort === 5555 || f.dstPort === 6667 || f.dstPort === 31337) {
        detectedAttacks.add('Suspected Reverse Shell / C2 Port');
      } else {
        detectedAttacks.add('Sensitive Admin/Lateral Movement Port');
      }
    }
    if (f.bytes >= 1_000_000 && f.durationSec <= 25 && f.dstPort !== 443 && f.dstPort !== 80) {
      score += 24;
      flags.push('Large Non-Web Transfer');
      detectedAttacks.add('Possible Data Exfiltration');
    }

    f.anomalyScore = clampScore(Math.min(100, score));
    f.flags = flags;

    const st = srcStats.get(f.srcIp) ?? { flows: 0, bytes: 0, anomalyCount: 0 };
    st.flows += 1;
    st.bytes += f.bytes;
    if (f.anomalyScore >= 35) st.anomalyCount += 1;
    srcStats.set(f.srcIp, st);
  }

  const flaggedFlows = flows
    .filter((f) => f.anomalyScore >= 25)
    .sort((a, b) => b.anomalyScore - a.anomalyScore)
    .slice(0, 20)
    .map(({ minTs: _min, maxTs: _max, ...rest }) => rest);

  // Build 8 timeline buckets across capture window
  const minTs = Math.min(...rawRecords.map((r) => r.timestampSec));
  const maxTs = Math.max(...rawRecords.map((r) => r.timestampSec));
  const span = Math.max(1, maxTs - minTs);
  const bucketCount = 8;
  const timelineBuckets = Array.from({ length: bucketCount }, (_, idx) => ({
    bucket: `T+${Math.round((idx * span) / bucketCount)}s`,
    totalFlows: 0,
    anomalousFlows: 0,
    bytes: 0,
  }));

  for (const r of rawRecords) {
    const bIdx = Math.min(bucketCount - 1, Math.floor(((r.timestampSec - minTs) / span) * bucketCount));
    timelineBuckets[bIdx].totalFlows += 1;
    timelineBuckets[bIdx].bytes += r.bytes;
    const isAnom = (r.synCount >= 40) || SUSPICIOUS_PORTS.has(r.dstPort) || r.packets >= 500;
    if (isAnom) timelineBuckets[bIdx].anomalousFlows += 1;
  }

  const topSourceIps = Array.from(srcStats.entries())
    .map(([ip, v]) => ({ ip, ...v }))
    .sort((a, b) => b.anomalyCount - a.anomalyCount || b.bytes - a.bytes)
    .slice(0, 6);

  const peakFlowRisk = flaggedFlows.length > 0 ? flaggedFlows[0].anomalyScore : 10;
  const anomalyRatio = flows.length > 0 ? flaggedFlows.length / flows.length : 0;
  const riskScore = clampScore(Math.min(100, peakFlowRisk * 0.68 + anomalyRatio * 55 + detectedAttacks.size * 5));
  const severity = classifySeverity(riskScore);
  const confidence = clampScore(Math.min(92, 62 + (rawRecords.length > 10 ? 14 : 6) + detectedAttacks.size * 4));

  const attackList = Array.from(detectedAttacks);
  const indicators = flaggedFlows.slice(0, 6).map(
    (f) => `${f.srcIp} → ${f.dstIp}:${f.dstPort} (${f.protocol}) — ${f.flags.join(', ')} [score ${f.anomalyScore.toFixed(0)}/100]`,
  );

  let verdict = 'Normal Traffic Baseline';
  if (riskScore >= 75) verdict = 'High-Confidence Intrusion Pattern';
  else if (riskScore >= 45) verdict = 'Suspicious Network Activity';

  const details: NetworkDetails = {
    sourceFormat,
    totalPackets,
    totalFlows: flows.length,
    totalBytes,
    suspiciousFlowCount: flaggedFlows.length,
    protocolCounts,
    detectedAttackTypes: attackList,
    topSourceIps,
    timelineBuckets,
    flaggedFlows,
  };

  return {
    id: makeSafeId('net'),
    ownerId,
    module: 'network',
    targetLabel: truncate(`${label} (${flows.length} flows)`, 260),
    verdict,
    riskScore,
    confidence,
    severity,
    engineMode: 'live_heuristic',
    summary: `Offline ${sourceFormat.toUpperCase()} analysis inspected ${totalPackets.toLocaleString()} packets across ${flows.length} aggregated flows (${(totalBytes / 1024).toFixed(1)} KB). Flagged ${flaggedFlows.length} anomalous flow(s)${attackList.length > 0 ? ` covering: ${attackList.join('; ')}` : ''}.`,
    indicators: sanitizeList(
      indicators.length > 0 ? indicators : ['Flow distributions stayed within baseline SYN/ACK, port, and byte-rate thresholds.'],
      15,
    ),
    recommendations: sanitizeList(
      attackList.length > 0
        ? [
            'Isolate or rate-limit top anomalous source IPs pending firewall log verification.',
            'Inspect endpoint processes holding outbound sessions to non-standard high ports.',
            'Correlate Zeek conn.log / full PCAP captures with SIEM authentication records.',
            'Deploy the companion Scapy + CIC-IDS2017/UNSW-NB15 ML classifier for multi-class validation.',
          ]
        : [
            'Maintain periodic offline capture audits against authorized lab baselines.',
            'Review firewall egress policies for unexpected administrative ports.',
          ],
      10,
    ),
    details: details as unknown as Record<string, unknown>,
    createdAt: new Date().toISOString(),
  };
}

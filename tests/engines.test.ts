import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePhishing, shannonEntropy, levenshtein } from '../src/utils/phishingEngine.ts';
import { analyzeRgbaFrame, buildDeepfakeScanRecord } from '../src/utils/deepfakeEngine.ts';
import { analyzePcmAudio } from '../src/utils/audioEngine.ts';
import { analyzeNetworkTraffic, generateSampleFlowCsv, parseFlowCsv } from '../src/utils/networkEngine.ts';
import { classifySeverity, computeWeightedPlatformRisk, correlateThreats } from '../src/utils/riskEngine.ts';
import { defangUrl, isValidSafeId } from '../src/utils/validation.ts';
import {
  buildLiveSnapshotScan,
  classifyUaFamily,
  maskClientIp,
  scoreLiveEvent,
  summarizeLiveWindow,
} from '../src/utils/liveMonitorEngine.ts';
import {
  computeInterfaceRates,
  decodeProcHexIpv4,
  decodeProcHexPort,
  hasCapNetRaw,
  parseProcNetDev,
  parseProcNetSockets,
  socketToLiveEvent,
} from '../src/utils/hostNetEngine.ts';

test('phishing engine detects high-risk spoofed URL with IP/brand/urgency without fetching', () => {
  const result = analyzePhishing({
    ownerId: 'user_test_1',
    url: 'http://paypal-secure-verify.account.xyz/webscr/login.php',
    emailText: 'Urgent: verify immediately and enter your password within 24 hours.',
    senderHeader: 'alerts@paypa1.xyz',
    replyToHeader: 'drop@other.top',
  });
  assert.equal(result.module, 'phishing');
  assert.ok(result.riskScore >= 70, `Expected high phishing risk, got ${result.riskScore}`);
  assert.equal(result.severity === 'High' || result.severity === 'Critical', true);
  assert.ok(result.targetLabel.includes('hxxp://'));
});

test('phishing engine classifies clean academic HTTPS URL as low risk', () => {
  const result = analyzePhishing({
    ownerId: 'user_test_1',
    url: 'https://github.com/SCLBD/DeepfakeBench',
  });
  assert.ok(result.riskScore < 35, `Expected low risk, got ${result.riskScore}`);
  assert.equal(result.severity, 'Low');
});

test('utility math: entropy, levenshtein, defang, and ID validator', () => {
  assert.ok(shannonEntropy('aaaaaa') === 0);
  assert.ok(shannonEntropy('abcd1234') > 2.5);
  assert.equal(levenshtein('paypa1', 'paypal'), 1);
  assert.equal(defangUrl('https://evil.example/a'), 'hxxps://evil[.]example/a');
  assert.equal(isValidSafeId('scan_abc-123'), true);
  assert.equal(isValidSafeId('../etc/passwd'), false);
});

test('deepfake pixel analyzer computes bounded metrics on synthetic flat image', () => {
  const w = 64;
  const h = 64;
  const rgba = new Uint8ClampedArray(w * h * 4);
  for (let i = 0; i < w * h; i += 1) {
    rgba[i * 4] = 128;
    rgba[i * 4 + 1] = 128;
    rgba[i * 4 + 2] = 128;
    rgba[i * 4 + 3] = 255;
  }
  const stats = analyzeRgbaFrame({ rgba, width: w, height: h });
  assert.ok(stats.syntheticProb >= 0 && stats.syntheticProb <= 100);
  assert.equal(stats.skinSmoothnessRatio, 1);

  const rec = buildDeepfakeScanRecord({
    ownerId: 'u1',
    fileName: 'flat_test.png',
    mediaType: 'image',
    width: w,
    height: h,
    fileSizeBytes: rgba.byteLength,
    mimeType: 'image/png',
    frameMetrics: [{ frameIndex: 0, timestampSec: 0, elaAnomaly: stats.elaMean, highFreqEnergy: stats.noiseResidualScore, colorCorrAnomaly: 0.1, smoothnessAnomaly: stats.skinSmoothnessRatio, syntheticProb: stats.syntheticProb }],
  });
  assert.equal(rec.module, 'deepfake');
  assert.ok(rec.riskScore >= 40);
});

test('audio DSP analyzer produces normalized STFT spectrogram and MFCC summary', () => {
  const sr = 16000;
  const n = 16000; // 1 second sine wave at 440 Hz
  const samples = new Float32Array(n);
  for (let i = 0; i < n; i += 1) {
    samples[i] = 0.5 * Math.sin((2 * Math.PI * 440 * i) / sr);
  }
  const res = analyzePcmAudio(samples, sr, 1);
  assert.equal(res.details.sampleRate, sr);
  assert.equal(res.details.mfccSummary.length, 13);
  assert.ok(res.spectrogram.length > 0);
  assert.ok(res.riskScore >= 0 && res.riskScore <= 100);
  assert.ok(res.waveformPeaks.length === 120);
});

test('network engine detects SYN flood and port scan in sample flow CSV', () => {
  const csv = generateSampleFlowCsv();
  const rows = parseFlowCsv(csv);
  const scan = analyzeNetworkTraffic({
    ownerId: 'u1',
    label: 'sample.csv',
    sourceFormat: 'csv',
    rawRecords: rows,
  });
  const details = scan.details as { detectedAttackTypes: string[]; suspiciousFlowCount: number };
  assert.ok(details.suspiciousFlowCount >= 3);
  assert.ok(details.detectedAttackTypes.some((t) => t.includes('SYN') || t.includes('Port Scan')));
  assert.ok(scan.riskScore >= 60);
});

test('unified risk engine classifies severity and correlates multi-vector scans', () => {
  assert.equal(classifySeverity(10), 'Low');
  assert.equal(classifySeverity(45), 'Medium');
  assert.equal(classifySeverity(72), 'High');
  assert.equal(classifySeverity(88), 'Critical');

  const now = new Date().toISOString();
  const p = analyzePhishing({ ownerId: 'u1', url: 'http://paypal-login.xyz/verify' });
  p.createdAt = now;
  const n = analyzeNetworkTraffic({ ownerId: 'u1', label: 'cap.csv', sourceFormat: 'csv', rawRecords: parseFlowCsv(generateSampleFlowCsv()) });
  n.createdAt = now;

  const weighted = computeWeightedPlatformRisk([p, n]);
  assert.ok(weighted >= 50 && weighted <= 100);

  const clusters = correlateThreats([p, n], 72, 45);
  assert.ok(clusters.some((c) => c.clusterKey === 'phishing_to_network_killchain'));
});

test('live monitor engine masks IPs, classifies user agents, and scores benign traffic low', () => {
  assert.equal(maskClientIp('192.168.10.42'), '192.168.10.x');
  assert.equal(maskClientIp('::ffff:10.0.0.5'), '10.0.0.x');
  assert.equal(maskClientIp('::1'), '127.0.0.x (local)');
  assert.equal(classifyUaFamily('Mozilla/5.0 Chrome/126.0.0.0'), 'Chrome');
  assert.equal(classifyUaFamily('sqlmap/1.7'), 'Scanner Tool');

  const benign = scoreLiveEvent({
    source: 'http_server',
    method: 'GET',
    path: '/api/v1/health',
    protocol: 'HTTPS',
    statusCode: 200,
    latencyMs: 12,
    bytes: 256,
    clientIp: '203.0.113.77',
    userAgent: 'Mozilla/5.0 Chrome/126.0.0.0',
  });
  assert.equal(benign.anomalyScore, 0);
  assert.equal(benign.severity, 'Low');
  assert.equal(benign.flags.length, 0);
  assert.equal(benign.clientIpMasked, '203.0.113.x');
});

test('live monitor engine detects probe paths, traversal, scanner UA, and velocity bursts', () => {
  const probe = scoreLiveEvent({
    source: 'http_server',
    method: 'GET',
    path: '/.env?file=../../etc/passwd',
    protocol: 'HTTP',
    statusCode: 404,
    latencyMs: 8,
    bytes: 120,
    clientIp: '198.51.100.9',
    userAgent: 'nikto/2.5',
  });
  assert.ok(probe.anomalyScore >= 75, `Expected high/critical probe score, got ${probe.anomalyScore}`);
  assert.ok(probe.flags.some((f) => f.includes('.env')));
  assert.ok(probe.flags.some((f) => f.includes('traversal')));
  assert.ok(probe.flags.some((f) => f.includes('scanner')));

  const burst = scoreLiveEvent({
    source: 'http_server',
    method: 'POST',
    path: '/api/v1/auth/check',
    protocol: 'HTTPS',
    statusCode: 401,
    latencyMs: 30,
    bytes: 340,
    clientIp: '198.51.100.12',
    recentSameIpCount30s: 52,
    recentSameIpErrors30s: 9,
  });
  assert.ok(burst.anomalyScore >= 70, `Expected high burst score, got ${burst.anomalyScore}`);
  assert.ok(burst.flags.some((f) => f.includes('burst')));
  assert.ok(burst.flags.some((f) => f.includes('Repeated error probing')));
});

test('live monitor summary and snapshot builder produce valid bounded ScanRecord', () => {
  const t0 = new Date('2026-12-28T09:00:00.000Z').toISOString();
  const t1 = new Date('2026-12-28T09:00:30.000Z').toISOString();
  const ev1 = scoreLiveEvent({
    id: 'ev_1',
    timestamp: t0,
    source: 'http_server',
    method: 'GET',
    path: '/api/v1/health',
    protocol: 'HTTPS',
    statusCode: 200,
    latencyMs: 10,
    bytes: 200,
    clientIp: '127.0.0.1',
  });
  const ev2 = scoreLiveEvent({
    id: 'ev_2',
    timestamp: t1,
    source: 'nic_agent',
    method: 'TCP',
    path: '10.0.0.12:4444',
    protocol: 'TCP',
    statusCode: 200,
    latencyMs: 15,
    bytes: 4096,
    clientIp: '10.0.0.88',
    dstPort: 4444,
    extraFlags: ['SYN spike'],
  });
  const summary = summarizeLiveWindow([ev1, ev2]);
  assert.equal(summary.totalEvents, 2);
  assert.equal(summary.httpCount, 1);
  assert.equal(summary.nicAgentCount, 1);
  assert.equal(summary.timelineBuckets.length, 10);

  const scan = buildLiveSnapshotScan('analyst_1', [ev1, ev2]);
  assert.equal(scan.module, 'network');
  assert.equal(scan.ownerId, 'analyst_1');
  assert.ok(scan.riskScore >= 0 && scan.riskScore <= 100);
  assert.ok(scan.targetLabel.includes('live_stream_snapshot'));
});

test('hostNetEngine decodes /proc/net hex, parses interface rates, masks sockets, and checks CAP_NET_RAW', () => {
  assert.equal(decodeProcHexIpv4('0100007F'), '127.0.0.1');
  assert.equal(decodeProcHexIpv4('08080808'), '8.8.8.8');
  assert.equal(decodeProcHexPort('1F90'), 8080);

  assert.equal(hasCapNetRaw('CapEff:\t0000000000000000\n'), false);
  assert.equal(hasCapNetRaw('CapEff:\t0000000000002000\n'), true);

  const sampleDevPrev = [
    'Inter-|   Receive | Transmit',
    ' face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed',
    '  eth1: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0',
  ].join('\n');
  const sampleDevCurr = [
    'Inter-|   Receive | Transmit',
    ' face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed',
    '  eth1: 3000 20 1 0 0 0 0 0 6000 30 0 2 0 0 0 0',
  ].join('\n');
  const prev = parseProcNetDev(sampleDevPrev);
  const curr = parseProcNetDev(sampleDevCurr);
  const rates = computeInterfaceRates(prev, curr, 2);
  assert.equal(rates.length, 1);
  assert.equal(rates[0].rxBytesPerSec, 1000);
  assert.equal(rates[0].txBytesPerSec, 2000);
  assert.equal(rates[0].rxPacketsPerSec, 5);
  assert.equal(rates[0].rxErrors, 1);
  assert.equal(rates[0].txDrops, 2);

  const sampleTcp = [
    '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode',
    '   0: 0100007F:1F90 08080808:115C 03 00000000:00000000 00:00000000 00000000 1000 0 100 1',
  ].join('\n');
  const sockets = parseProcNetSockets(sampleTcp, 'TCP');
  assert.equal(sockets.length, 1);
  assert.equal(sockets[0].state, 'SYN_RECV');
  assert.equal(sockets[0].remoteIpMasked, '8.8.8.x');
  assert.equal(sockets[0].remotePort, 4444);
  assert.equal(sockets[0].flagged, true);
  assert.ok(sockets[0].anomalyFlags.some((f) => f.includes('4444')));
  assert.ok(sockets[0].anomalyFlags.some((f) => f.includes('SYN_RECV')));

  const liveEv = socketToLiveEvent(sockets[0]);
  assert.equal(liveEv.source, 'host_nic');
  assert.ok(liveEv.anomalyScore >= 34);
});



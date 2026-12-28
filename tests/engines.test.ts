import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzePhishing, shannonEntropy, levenshtein } from '../src/utils/phishingEngine.ts';
import { analyzeRgbaFrame, buildDeepfakeScanRecord } from '../src/utils/deepfakeEngine.ts';
import { analyzePcmAudio } from '../src/utils/audioEngine.ts';
import { analyzeNetworkTraffic, generateSampleFlowCsv, parseFlowCsv } from '../src/utils/networkEngine.ts';
import { classifySeverity, computeWeightedPlatformRisk, correlateThreats } from '../src/utils/riskEngine.ts';
import { defangUrl, isValidSafeId } from '../src/utils/validation.ts';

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

import type { AudioDetails, ScanRecord } from '../types/aegis.ts';
import { classifySeverity } from './riskEngine.ts';
import { clampScore, makeSafeId, sanitizeList, truncate } from './validation.ts';

export interface AcousticAnalysisResult {
  details: AudioDetails;
  spectrogram: number[][]; // timeFrames x freqBins normalized 0..1
  waveformPeaks: number[];
  riskScore: number;
  indicators: string[];
}

/**
 * Computes a fast real-valued DFT magnitude spectrum over a Hann-windowed frame.
 */
function frameMagnitudeSpectrum(samples: Float32Array, start: number, frameSize: number): number[] {
  const bins = frameSize / 2;
  const mags = new Array<number>(bins).fill(0);
  // Precompute Hann window
  for (let k = 0; k < bins; k += 1) {
    let re = 0;
    let im = 0;
    const freqFactor = (2 * Math.PI * k) / frameSize;
    for (let n = 0; n < frameSize; n += 1) {
      const sample = start + n < samples.length ? samples[start + n] : 0;
      const w = 0.5 * (1 - Math.cos((2 * Math.PI * n) / (frameSize - 1)));
      const x = sample * w;
      const angle = freqFactor * n;
      re += x * Math.cos(angle);
      im -= x * Math.sin(angle);
    }
    mags[k] = Math.sqrt(re * re + im * im) / frameSize;
  }
  return mags;
}

/**
 * Pure deterministic acoustic DSP analyzer (works in browser and Node tests).
 * Computes ZCR, RMS energy, silence ratio, spectral centroid, rolloff, flatness,
 * high-frequency vocoder cutoff ratio, periodicity stability, and STFT spectrogram.
 */
export function analyzePcmAudio(samples: Float32Array, sampleRate: number, channels = 1): AcousticAnalysisResult {
  const len = samples.length;
  const durationSec = sampleRate > 0 ? len / sampleRate : 0;

  // Waveform downsampling (120 peaks)
  const peakCount = 120;
  const waveformPeaks: number[] = [];
  const blockSize = Math.max(1, Math.floor(len / peakCount));
  for (let i = 0; i < peakCount; i += 1) {
    const start = i * blockSize;
    const end = Math.min(len, start + blockSize);
    let maxAbs = 0;
    for (let j = start; j < end; j += 1) {
      const v = Math.abs(samples[j]);
      if (v > maxAbs) maxAbs = v;
    }
    waveformPeaks.push(Math.round(maxAbs * 1000) / 1000);
  }

  // Zero-Crossing Rate & RMS
  let zcrCount = 0;
  let sumSq = 0;
  let silentFrames = 0;
  const rmsFrameSize = Math.max(128, Math.floor(sampleRate * 0.02));
  let rmsTotalFrames = 0;

  for (let i = 0; i < len; i += 1) {
    const s = samples[i];
    sumSq += s * s;
    if (i > 0 && ((samples[i - 1] >= 0 && s < 0) || (samples[i - 1] < 0 && s >= 0))) {
      zcrCount += 1;
    }
  }
  const zcrMean = len > 1 ? zcrCount / (len - 1) : 0;
  const rmsMean = len > 0 ? Math.sqrt(sumSq / len) : 0;

  for (let start = 0; start + rmsFrameSize <= len; start += rmsFrameSize) {
    let fSum = 0;
    for (let j = 0; j < rmsFrameSize; j += 1) {
      const v = samples[start + j];
      fSum += v * v;
    }
    const fRms = Math.sqrt(fSum / rmsFrameSize);
    rmsTotalFrames += 1;
    if (fRms < Math.max(0.008, rmsMean * 0.14)) {
      silentFrames += 1;
    }
  }
  const silenceRatio = rmsTotalFrames > 0 ? silentFrames / rmsTotalFrames : 0;

  // STFT spectrogram (bounded to 48 frames x 64 bins for fast interactive rendering)
  const frameSize = 128;
  const targetFrames = 48;
  const hop = Math.max(frameSize, Math.floor(Math.max(1, len - frameSize) / Math.max(1, targetFrames - 1)));
  const rawSpectrogram: number[][] = [];

  let maxMag = 1e-6;
  let centroidSum = 0;
  let rolloffSum = 0;
  let flatnessSum = 0;
  let hfCutoffSum = 0;
  let validFrames = 0;
  const bandEnergies = new Array<number>(13).fill(0);
  const nyquist = sampleRate / 2;

  for (let f = 0; f < targetFrames; f += 1) {
    const start = Math.min(Math.max(0, len - frameSize), f * hop);
    if (len < frameSize) break;
    const mags = frameMagnitudeSpectrum(samples, start, frameSize);
    rawSpectrogram.push(mags);

    let energySum = 0;
    let weightedFreq = 0;
    let logSum = 0;
    let lowBand = 0;
    let highBand = 0;

    for (let k = 0; k < mags.length; k += 1) {
      const m = Math.max(mags[k], 1e-9);
      if (m > maxMag) maxMag = m;
      const freq = (k / mags.length) * nyquist;
      energySum += m;
      weightedFreq += freq * m;
      logSum += Math.log(m);
      if (freq <= 4000) lowBand += m;
      else highBand += m;

      const bandIdx = Math.min(12, Math.floor((k / mags.length) * 13));
      bandEnergies[bandIdx] += Math.log(1 + m * 100);
    }

    if (energySum > 1e-7) {
      validFrames += 1;
      centroidSum += weightedFreq / energySum;
      const geoMean = Math.exp(logSum / mags.length);
      const arithMean = energySum / mags.length;
      flatnessSum += arithMean > 0 ? geoMean / arithMean : 0;

      let cumulative = 0;
      let rolloffFreq = nyquist;
      for (let k = 0; k < mags.length; k += 1) {
        cumulative += mags[k];
        if (cumulative >= energySum * 0.85) {
          rolloffFreq = (k / mags.length) * nyquist;
          break;
        }
      }
      rolloffSum += rolloffFreq;
      hfCutoffSum += lowBand > 1e-7 ? highBand / lowBand : 0;
    }
  }

  // Normalize spectrogram 0..1 using log scaling for clean visual contrast
  const denom = Math.log(1 + maxMag * 80);
  const spectrogram = rawSpectrogram.map((frame) =>
    frame.map((m) => (denom > 0 ? Math.min(1, Math.log(1 + m * 80) / denom) : 0)),
  );

  const spectralCentroidHz = validFrames > 0 ? Math.round(centroidSum / validFrames) : 0;
  const spectralRolloffHz = validFrames > 0 ? Math.round(rolloffSum / validFrames) : 0;
  const spectralFlatness = validFrames > 0 ? Math.round((flatnessSum / validFrames) * 1000) / 1000 : 0;
  const highFreqCutoffRatio = validFrames > 0 ? Math.round((hfCutoffSum / validFrames) * 1000) / 1000 : 0;

  // Approximate MFCC-like summary across 13 spectral bands via DCT-II of log energies
  const mfccSummary: number[] = [];
  for (let c = 0; c < 13; c += 1) {
    let acc = 0;
    for (let m = 0; m < 13; m += 1) {
      const val = validFrames > 0 ? bandEnergies[m] / validFrames : 0;
      acc += val * Math.cos((Math.PI * c * (m + 0.5)) / 13);
    }
    mfccSummary.push(Math.round(acc * 100) / 100);
  }

  // Energy stability proxy (synthesized speech often exhibits abnormally uniform dynamics)
  const framePeaks = waveformPeaks.filter((p) => p > 0.03);
  const peakMean = framePeaks.length > 0 ? framePeaks.reduce((s, v) => s + v, 0) / framePeaks.length : 0;
  const peakStd = framePeaks.length > 0
    ? Math.sqrt(framePeaks.reduce((s, v) => s + (v - peakMean) ** 2, 0) / framePeaks.length)
    : 0;
  const cv = peakMean > 0 ? peakStd / peakMean : 0;
  const pitchStabilityScore = Math.round(Math.max(0, Math.min(1, 1 - cv)) * 1000) / 1000;

  // Acoustic heuristic scoring
  let riskScore = 16;
  const indicators: string[] = [];

  if (highFreqCutoffRatio < 0.08 && sampleRate >= 16000) {
    riskScore += 24;
    indicators.push(`Abrupt high-frequency energy drop-off above 4 kHz (HF/LF ratio ${highFreqCutoffRatio}), common in neural vocoders or narrowband resynthesis.`);
  }
  if (spectralFlatness > 0.42) {
    riskScore += 18;
    indicators.push(`Elevated spectral flatness (${spectralFlatness}) indicates unusually uniform or buzz-like harmonic energy.`);
  } else if (spectralFlatness < 0.04) {
    riskScore += 16;
    indicators.push(`Extremely low spectral flatness (${spectralFlatness}) suggests overly clean synthetic tone generation.`);
  }
  if (silenceRatio < 0.04 && durationSec >= 2) {
    riskScore += 14;
    indicators.push(`Near-zero natural pause/silence ratio (${(silenceRatio * 100).toFixed(1)}%), atypical of spontaneous human speech.`);
  }
  if (pitchStabilityScore > 0.82) {
    riskScore += 18;
    indicators.push(`Unusually uniform amplitude envelope stability (${(pitchStabilityScore * 100).toFixed(1)}%), consistent with TTS prosody smoothing.`);
  }
  if (zcrMean > 0.22) {
    riskScore += 10;
    indicators.push(`High zero-crossing rate (${zcrMean.toFixed(3)}) indicates sibilant or phase-noise artifacts.`);
  }

  return {
    details: {
      durationSec: Math.round(durationSec * 100) / 100,
      sampleRate,
      channels,
      zcrMean: Math.round(zcrMean * 10000) / 10000,
      rmsMean: Math.round(rmsMean * 10000) / 10000,
      silenceRatio: Math.round(silenceRatio * 1000) / 1000,
      spectralCentroidHz,
      spectralRolloffHz,
      spectralFlatness,
      highFreqCutoffRatio,
      pitchStabilityScore,
      mfccSummary,
      limitationNote:
        'Live browser mode extracts real STFT spectrograms, MFCC band summaries, and acoustic vocoder heuristics. Attach the companion PyTorch wav2vec2 / XLSR FastAPI service (ML_SERVICE_URL) trained on ASVspoof 2021 / WaveFake for neural voice-spoof classification.',
    },
    spectrogram,
    waveformPeaks,
    riskScore: clampScore(Math.min(92, riskScore)),
    indicators,
  };
}

export function buildAudioScanRecord(params: {
  ownerId: string;
  fileName: string;
  analysis: AcousticAnalysisResult;
}): ScanRecord {
  const { ownerId, fileName, analysis } = params;
  const severity = classifySeverity(analysis.riskScore);
  const confidence = clampScore(50 + Math.min(28, analysis.indicators.length * 6.5));

  let verdict = 'Natural Acoustic Profile (Heuristic)';
  if (analysis.riskScore >= 70) verdict = 'Synthetic Speech Indicators Detected';
  else if (analysis.riskScore >= 45) verdict = 'Inconclusive — Review Acoustic Artifacts';

  return {
    id: makeSafeId('aud'),
    ownerId,
    module: 'audio',
    targetLabel: truncate(fileName, 260),
    verdict,
    riskScore: analysis.riskScore,
    confidence,
    severity,
    engineMode: 'live_heuristic',
    summary: `Analyzed ${analysis.details.durationSec.toFixed(2)}s audio @ ${analysis.details.sampleRate} Hz. Spectral centroid ${analysis.details.spectralCentroidHz} Hz, roll-off ${analysis.details.spectralRolloffHz} Hz, HF/LF ratio ${analysis.details.highFreqCutoffRatio}. Speaker identity recognition is kept separate from synthetic speech detection.`,
    indicators: sanitizeList(
      analysis.indicators.length > 0
        ? analysis.indicators
        : ['Balanced spectral roll-off and natural amplitude dynamics across inspected frames.'],
      15,
    ),
    recommendations: sanitizeList([
      'Confirm high-stakes voice requests using an independent callback or passphrase.',
      'Note that telephony compression (MP3/Opus/G.711) can mimic high-frequency vocoder drop-offs.',
      'Re-evaluate flagged audio with the companion wav2vec2 SSL anti-spoofing pipeline.',
    ], 10),
    details: analysis.details as unknown as Record<string, unknown>,
    createdAt: new Date().toISOString(),
  };
}

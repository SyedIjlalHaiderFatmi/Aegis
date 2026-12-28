import type { DeepfakeDetails, DeepfakeFrameMetric, ScanRecord } from '../types/aegis.ts';
import { classifySeverity } from './riskEngine.ts';
import { clampScore, makeSafeId, sanitizeList, truncate } from './validation.ts';

const SYNTHETIC_MARKERS = [
  'midjourney',
  'stable diffusion',
  'sdxl',
  'comfyui',
  'automatic1111',
  'dall-e',
  'dalle',
  'firefly',
  'adobe firefly',
  'flux',
  'c2pa',
  'generative fill',
  'ai generated',
  'synthid',
];

const EDITOR_MARKERS = [
  'photoshop',
  'gimp',
  'after effects',
  'premiere',
  'ffmpeg',
  'lavf',
  'capcut',
  'faceapp',
  'faceswap',
];

export interface PixelAnalysisInput {
  rgba: Uint8ClampedArray;
  width: number;
  height: number;
}

export interface FrameForensicStats {
  elaMean: number;
  elaVariance: number;
  noiseResidualScore: number;
  channelCorrelation: number;
  skinSmoothnessRatio: number;
  syntheticProb: number;
}

/**
 * Pure deterministic pixel-level forensic analyzer.
 * Computes block-boundary energy (JPEG/ELA proxy), Laplacian noise residual,
 * RGB inter-channel correlation, and smooth-texture dominance.
 */
export function analyzeRgbaFrame(input: PixelAnalysisInput): FrameForensicStats {
  const { rgba, width, height } = input;
  if (width < 16 || height < 16 || rgba.length < width * height * 4) {
    return {
      elaMean: 0,
      elaVariance: 0,
      noiseResidualScore: 0,
      channelCorrelation: 0.9,
      skinSmoothnessRatio: 0,
      syntheticProb: 20,
    };
  }

  const luma = new Float32Array(width * height);
  let sumR = 0;
  let sumG = 0;
  let sumB = 0;
  const total = width * height;

  for (let i = 0; i < total; i += 1) {
    const idx = i * 4;
    const r = rgba[idx];
    const g = rgba[idx + 1];
    const b = rgba[idx + 2];
    sumR += r;
    sumG += g;
    sumB += b;
    luma[i] = 0.299 * r + 0.587 * g + 0.114 * b;
  }

  const meanR = sumR / total;
  const meanG = sumG / total;
  const meanB = sumB / total;

  // Compute R-G Pearson correlation across sampled pixels
  let covRG = 0;
  let varR = 0;
  let varG = 0;
  const step = Math.max(1, Math.floor(total / 15000));
  for (let i = 0; i < total; i += step) {
    const idx = i * 4;
    const dr = rgba[idx] - meanR;
    const dg = rgba[idx + 1] - meanG;
    covRG += dr * dg;
    varR += dr * dr;
    varG += dg * dg;
  }
  const channelCorrelation = varR > 0 && varG > 0
    ? Math.max(0, Math.min(1, covRG / Math.sqrt(varR * varG)))
    : 0.9;

  // 8x8 block residual energy (proxy for compression inconsistency / ELA variance)
  const blockEnergies: number[] = [];
  let lapSum = 0;
  let lapCount = 0;
  let ultraSmoothPixels = 0;
  let midTonePixels = 0;

  for (let y = 1; y < height - 1; y += 2) {
    for (let x = 1; x < width - 1; x += 2) {
      const c = luma[y * width + x];
      const lap = Math.abs(
        4 * c -
        luma[y * width + (x - 1)] -
        luma[y * width + (x + 1)] -
        luma[(y - 1) * width + x] -
        luma[(y + 1) * width + x],
      );
      lapSum += lap;
      lapCount += 1;
      if (c > 45 && c < 220) {
        midTonePixels += 1;
        if (lap < 4.5) ultraSmoothPixels += 1;
      }
    }
  }

  for (let by = 0; by + 8 <= height; by += 8) {
    for (let bx = 0; bx + 8 <= width; bx += 8) {
      let edgeDiff = 0;
      let innerDiff = 0;
      for (let k = 0; k < 8; k += 1) {
        if (bx + 8 < width) {
          edgeDiff += Math.abs(luma[(by + k) * width + (bx + 7)] - luma[(by + k) * width + (bx + 8)]);
        }
        innerDiff += Math.abs(luma[(by + k) * width + (bx + 3)] - luma[(by + k) * width + (bx + 4)]);
      }
      blockEnergies.push(Math.abs(edgeDiff - innerDiff) / 8);
    }
  }

  const elaMean = blockEnergies.length > 0
    ? blockEnergies.reduce((s, v) => s + v, 0) / blockEnergies.length
    : 0;
  const elaVariance = blockEnergies.length > 0
    ? blockEnergies.reduce((s, v) => s + (v - elaMean) ** 2, 0) / blockEnergies.length
    : 0;

  const noiseResidualScore = lapCount > 0 ? lapSum / lapCount : 0;
  const skinSmoothnessRatio = midTonePixels > 0 ? ultraSmoothPixels / midTonePixels : 0;

  // Combine anomalies into a cautious probabilistic heuristic (never claiming 100% certainty)
  let prob = 18;
  // Unusually low or erratic high-frequency sensor noise
  if (noiseResidualScore < 5.5) prob += 22;
  else if (noiseResidualScore > 40) prob += 14;
  // Elevated block compression variance (localized splicing / re-compression)
  if (elaVariance > 18) prob += 22;
  else if (elaVariance > 9) prob += 12;
  // Over-smooth mid-tones (common in GAN/diffusion skin blending)
  if (skinSmoothnessRatio > 0.62) prob += 18;
  else if (skinSmoothnessRatio > 0.45) prob += 9;
  // Extreme RGB correlation or unusual decoupling
  if (channelCorrelation < 0.42 || channelCorrelation > 0.992) prob += 10;

  return {
    elaMean: Math.round(elaMean * 100) / 100,
    elaVariance: Math.round(elaVariance * 100) / 100,
    noiseResidualScore: Math.round(noiseResidualScore * 100) / 100,
    channelCorrelation: Math.round(channelCorrelation * 1000) / 1000,
    skinSmoothnessRatio: Math.round(skinSmoothnessRatio * 1000) / 1000,
    syntheticProb: clampScore(Math.min(89, prob)),
  };
}

export function scanBinaryMetadataMarkers(bytes: Uint8Array): { syntheticHits: string[]; editorHits: string[]; hasExif: boolean } {
  const cap = Math.min(bytes.length, 262144); // Inspect first 256 KB header only
  const decoder = new TextDecoder('latin1');
  const headerText = decoder.decode(bytes.subarray(0, cap)).toLowerCase();

  const syntheticHits = SYNTHETIC_MARKERS.filter((m) => headerText.includes(m));
  const editorHits = EDITOR_MARKERS.filter((m) => headerText.includes(m));
  const hasExif = headerText.includes('exif') || headerText.includes('canon') || headerText.includes('nikon') || headerText.includes('sony') || headerText.includes('iphone');
  return { syntheticHits, editorHits, hasExif };
}

export function buildDeepfakeScanRecord(params: {
  ownerId: string;
  fileName: string;
  mediaType: 'image' | 'video';
  width: number;
  height: number;
  fileSizeBytes: number;
  mimeType: string;
  frameMetrics: DeepfakeFrameMetric[];
  headerBytes?: Uint8Array;
}): ScanRecord {
  const { ownerId, fileName, mediaType, width, height, fileSizeBytes, mimeType, frameMetrics, headerBytes } = params;
  const meta = headerBytes ? scanBinaryMetadataMarkers(headerBytes) : { syntheticHits: [], editorHits: [], hasExif: false };

  const count = frameMetrics.length || 1;
  const avgElaMean = frameMetrics.reduce((s, f) => s + f.elaAnomaly, 0) / count;
  const avgHighFreq = frameMetrics.reduce((s, f) => s + f.highFreqEnergy, 0) / count;
  const avgColorCorr = frameMetrics.reduce((s, f) => s + f.colorCorrAnomaly, 0) / count;
  const avgSmooth = frameMetrics.reduce((s, f) => s + f.smoothnessAnomaly, 0) / count;
  const peakProb = frameMetrics.length > 0 ? Math.max(...frameMetrics.map((f) => f.syntheticProb)) : 20;
  const meanProb = frameMetrics.length > 0 ? frameMetrics.reduce((s, f) => s + f.syntheticProb, 0) / count : 20;

  let riskScore = meanProb * 0.6 + peakProb * 0.4;
  const indicators: string[] = [];
  const metadataFlags: string[] = [];

  if (meta.syntheticHits.length > 0) {
    riskScore += 32;
    const hitStr = meta.syntheticHits.join(', ');
    metadataFlags.push(`AI generator marker: ${hitStr}`);
    indicators.push(`Embedded file metadata contains generative software marker(s): ${hitStr}.`);
  }
  if (meta.editorHits.length > 0) {
    riskScore += 10;
    const hitStr = meta.editorHits.join(', ');
    metadataFlags.push(`Post-processing tool: ${hitStr}`);
    indicators.push(`Post-processing / editing tool signature found in header: ${hitStr}.`);
  }
  if (!meta.hasExif) {
    riskScore += 6;
    metadataFlags.push('No camera EXIF header detected');
    indicators.push('Missing camera EXIF metadata (common in exported, social-media, or synthesized media).');
  } else {
    metadataFlags.push('Camera EXIF header present');
  }

  if (avgElaMean > 9) {
    indicators.push(`Elevated 8x8 block compression discontinuity (ELA proxy score ${avgElaMean.toFixed(2)}).`);
  }
  if (avgSmooth > 0.5) {
    indicators.push(`High mid-tone smoothness ratio (${(avgSmooth * 100).toFixed(1)}%), indicating low micro-texture variance.`);
  }
  if (avgHighFreq < 6) {
    indicators.push(`Suppressed high-frequency noise residual (${avgHighFreq.toFixed(2)}), atypical of raw camera sensors.`);
  }
  if (width >= 512 && height >= 512 && width === height && !meta.hasExif) {
    riskScore += 6;
    indicators.push(`Square resolution (${width}x${height}) without camera metadata matches common diffusion/GAN output sizes.`);
  }

  riskScore = clampScore(Math.min(95, riskScore));
  const severity = classifySeverity(riskScore);
  // Keep confidence conservative for heuristic forensics
  const confidence = clampScore(meta.syntheticHits.length > 0 ? 84 : 48 + Math.min(28, indicators.length * 6));

  let verdict = 'Low Synthetic Indicators';
  if (riskScore >= 72) verdict = 'High Manipulation Likelihood (Heuristic)';
  else if (riskScore >= 48) verdict = 'Inconclusive — Manual Verification Required';

  const details: DeepfakeDetails = {
    mediaType,
    width,
    height,
    fileSizeBytes,
    mimeType,
    elaMean: Math.round(avgElaMean * 100) / 100,
    elaVariance: frameMetrics.length > 1
      ? Math.round((frameMetrics.reduce((s, f) => s + (f.elaAnomaly - avgElaMean) ** 2, 0) / count) * 100) / 100
      : 0,
    noiseResidualScore: Math.round(avgHighFreq * 100) / 100,
    channelCorrelation: Math.round((1 - avgColorCorr) * 1000) / 1000,
    skinSmoothnessRatio: Math.round(avgSmooth * 1000) / 1000,
    metadataFlags,
    frameMetrics,
    limitationNote:
      'Live browser mode runs deterministic pixel-residual, ELA block-boundary, and metadata forensics only. Attach the companion PyTorch EfficientNet-ViT / ViT FastAPI service (ML_SERVICE_URL) for neural deepfake classification trained on FaceForensics++ or Celeb-DF.',
  };

  return {
    id: makeSafeId('df'),
    ownerId,
    module: 'deepfake',
    targetLabel: truncate(fileName, 260),
    verdict,
    riskScore,
    confidence,
    severity,
    engineMode: 'live_heuristic',
    summary: `Analyzed ${frameMetrics.length} ${mediaType === 'video' ? 'extracted video frame(s)' : 'image frame'} (${width}x${height}). Probabilistic forensic risk is ${riskScore.toFixed(1)}/100 (${severity}). Always corroborate media authenticity with source provenance.`,
    indicators: sanitizeList(
      indicators.length > 0 ? indicators : ['Consistent noise residual and block-boundary distribution across inspected regions.'],
      15,
    ),
    recommendations: sanitizeList([
      'Treat heuristic pixel scores as triage signals rather than standalone proof of forgery.',
      'Perform reverse image search and verify original publisher provenance or C2PA credentials.',
      'Re-run suspicious media through the companion EfficientNet-ViT or FaceForensics++-validated model in Docker.',
    ], 10),
    details: details as unknown as Record<string, unknown>,
    createdAt: new Date().toISOString(),
  };
}

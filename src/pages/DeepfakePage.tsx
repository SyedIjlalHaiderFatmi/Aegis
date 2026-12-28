import React, { useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Upload } from 'lucide-react';
import type { DeepfakeDetails, DeepfakeFrameMetric, ScanRecord } from '../types/aegis.ts';
import { analyzeRgbaFrame, buildDeepfakeScanRecord } from '../utils/deepfakeEngine.ts';
import { LIMITS } from '../utils/validation.ts';
import { PageHeading, ScanResultCard } from '../components/UiPrimitives.tsx';

export function DeepfakePage({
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
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [latest, setLatest] = useState<ScanRecord | null>(
    () => scans.find((s) => s.module === 'deepfake') ?? null,
  );

  const history = scans.filter((s) => s.module === 'deepfake');

  const analyzeImageElement = (img: HTMLImageElement, fileName: string, fileSize: number, mimeType: string, headerBytes?: Uint8Array) => {
    const maxDim = 384;
    const scale = Math.min(1, maxDim / Math.max(img.naturalWidth || 1, img.naturalHeight || 1));
    const w = Math.max(32, Math.round((img.naturalWidth || 256) * scale));
    const h = Math.max(32, Math.round((img.naturalHeight || 256) * scale));
    const canvas = document.createElement('canvas');
    canvas.width = w;
    canvas.height = h;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas 2D context unavailable.');
    ctx.drawImage(img, 0, 0, w, h);
    const data = ctx.getImageData(0, 0, w, h);
    const stats = analyzeRgbaFrame({ rgba: data.data, width: w, height: h });
    const frameMetric: DeepfakeFrameMetric = {
      frameIndex: 0,
      timestampSec: 0,
      elaAnomaly: stats.elaMean,
      highFreqEnergy: stats.noiseResidualScore,
      colorCorrAnomaly: Math.round((1 - stats.channelCorrelation) * 1000) / 1000,
      smoothnessAnomaly: stats.skinSmoothnessRatio,
      syntheticProb: stats.syntheticProb,
    };

    return buildDeepfakeScanRecord({
      ownerId,
      fileName,
      mediaType: 'image',
      width: img.naturalWidth || w,
      height: img.naturalHeight || h,
      fileSizeBytes: fileSize,
      mimeType,
      frameMetrics: [frameMetric],
      headerBytes,
    });
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setBusy(true);

    try {
      const isImage = file.type.startsWith('image/');
      const isVideo = file.type.startsWith('video/');
      if (!isImage && !isVideo) {
        throw new Error('Please upload a valid image (PNG/JPEG/WebP) or video (MP4/WebM) file.');
      }
      if (isImage && file.size > LIMITS.maxImageBytes) {
        throw new Error('Image exceeds the 12 MB analysis limit.');
      }
      if (isVideo && file.size > LIMITS.maxVideoBytes) {
        throw new Error('Video exceeds the 40 MB analysis limit.');
      }

      const buf = await file.arrayBuffer();
      const headerBytes = new Uint8Array(buf);
      const objectUrl = URL.createObjectURL(file);
      if (isImage) setPreviewUrl(objectUrl);
      else setPreviewUrl(null);

      if (isImage) {
        const img = new Image();
        img.src = objectUrl;
        await new Promise<void>((resolve, reject) => {
          img.onload = () => resolve();
          img.onerror = () => reject(new Error('Could not decode uploaded image.'));
        });
        const record = analyzeImageElement(img, file.name, file.size, file.type, headerBytes);
        setLatest(record);
        await onSaveScan(record);
      } else {
        const video = document.createElement('video');
        video.muted = true;
        video.playsInline = true;
        video.preload = 'metadata';
        video.src = objectUrl;
        await new Promise<void>((resolve, reject) => {
          video.onloadedmetadata = () => resolve();
          video.onerror = () => reject(new Error('Could not decode video container.'));
        });

        const duration = Math.max(0.5, video.duration || 4);
        const frameCount = Math.min(6, Math.max(2, Math.floor(duration)));
        const w = Math.min(320, video.videoWidth || 320);
        const h = Math.min(240, video.videoHeight || 240);
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) throw new Error('Canvas 2D context unavailable.');

        const metrics: DeepfakeFrameMetric[] = [];
        for (let i = 0; i < frameCount; i += 1) {
          const ts = Math.min(duration - 0.1, (i / frameCount) * duration);
          video.currentTime = ts;
          await new Promise<void>((resolve) => {
            video.onseeked = () => resolve();
            setTimeout(resolve, 600);
          });
          ctx.drawImage(video, 0, 0, w, h);
          const imgData = ctx.getImageData(0, 0, w, h);
          const stats = analyzeRgbaFrame({ rgba: imgData.data, width: w, height: h });
          metrics.push({
            frameIndex: i,
            timestampSec: Math.round(ts * 10) / 10,
            elaAnomaly: stats.elaMean,
            highFreqEnergy: stats.noiseResidualScore,
            colorCorrAnomaly: Math.round((1 - stats.channelCorrelation) * 1000) / 1000,
            smoothnessAnomaly: stats.skinSmoothnessRatio,
            syntheticProb: stats.syntheticProb,
          });
        }

        const record = buildDeepfakeScanRecord({
          ownerId,
          fileName: file.name,
          mediaType: 'video',
          width: video.videoWidth || w,
          height: video.videoHeight || h,
          fileSizeBytes: file.size,
          mimeType: file.type,
          frameMetrics: metrics,
          headerBytes,
        });
        setLatest(record);
        await onSaveScan(record);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Media forensic analysis failed.');
    } finally {
      setBusy(false);
    }
  };

  const runProceduralSample = async () => {
    setBusy(true);
    setError(null);
    try {
      const canvas = document.createElement('canvas');
      canvas.width = 256;
      canvas.height = 256;
      const ctx = canvas.getContext('2d');
      if (!ctx) throw new Error('Canvas unavailable.');
      const grad = ctx.createLinearGradient(0, 0, 256, 256);
      grad.addColorStop(0, '#1e293b');
      grad.addColorStop(0.5, '#64748b');
      grad.addColorStop(1, '#334155');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, 256, 256);
      // Add subtle synthetic patch block to trigger ELA/smoothness contrast
      ctx.fillStyle = '#94a3b8';
      ctx.fillRect(72, 64, 112, 128);
      const data = ctx.getImageData(0, 0, 256, 256);
      const stats = analyzeRgbaFrame({ rgba: data.data, width: 256, height: 256 });
      setPreviewUrl(canvas.toDataURL('image/png'));
      const record = buildDeepfakeScanRecord({
        ownerId,
        fileName: 'synthetic_splice_lab_test.png',
        mediaType: 'image',
        width: 256,
        height: 256,
        fileSizeBytes: data.data.byteLength,
        mimeType: 'image/png',
        frameMetrics: [{
          frameIndex: 0,
          timestampSec: 0,
          elaAnomaly: stats.elaMean,
          highFreqEnergy: stats.noiseResidualScore,
          colorCorrAnomaly: Math.round((1 - stats.channelCorrelation) * 1000) / 1000,
          smoothnessAnomaly: stats.skinSmoothnessRatio,
          syntheticProb: stats.syntheticProb,
        }],
      });
      setLatest(record);
      await onSaveScan(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate lab sample.');
    } finally {
      setBusy(false);
    }
  };

  const details = latest?.details as DeepfakeDetails | undefined;

  return (
    <div className="space-y-8">
      <PageHeading
        title="Deepfake image & video forensics"
        description="Inspect uploaded media using real frame extraction, 8x8 block compression variance (ELA proxy), Laplacian noise residuals, and binary metadata checks."
        actions={
          <button
            type="button"
            disabled={busy}
            onClick={runProceduralSample}
            className="px-4 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Run synthetic splice sample
          </button>
        }
      />

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <label
          htmlFor="deepfake-file"
          className="flex flex-col items-center justify-center gap-3 border border-dashed border-slate-700 hover:border-blue-500/70 rounded-xl p-8 cursor-pointer bg-[#080D1A]/60 transition-colors text-center"
        >
          <Upload className="w-6 h-6 text-blue-400" />
          <div className="space-y-1">
            <div className="text-sm font-medium text-white">
              {busy ? 'Inspecting media frames…' : 'Select image or video for forensic analysis'}
            </div>
            <div className="text-xs text-slate-400">
              PNG, JPEG, WebP (max 12 MB) · MP4, WebM (max 40 MB) · Files are analyzed locally in memory and never executed
            </div>
          </div>
          <input
            id="deepfake-file"
            type="file"
            accept="image/png,image/jpeg,image/webp,video/mp4,video/webm"
            onChange={handleFileChange}
            className="sr-only"
          />
        </label>

        {error && (
          <div role="alert" className="text-xs text-red-300 bg-red-950/40 border border-red-900/60 rounded-lg p-3">
            {error}
          </div>
        )}

        <p className="text-xs text-amber-300/90 leading-relaxed">
          Honest limitation notice: live browser forensics evaluate compression, smoothness, noise residuals, and file headers. Connect the companion PyTorch EfficientNet-ViT FastAPI server (<span className="font-mono text-amber-200">ML_SERVICE_URL</span>) for neural deepfake classification trained on FaceForensics++ or Celeb-DF.
        </p>
      </div>

      {latest && (
        <div className="space-y-6">
          <ScanResultCard
            scan={latest}
            onAskAssistant={onAskAssistant}
            onEscalateIncident={onEscalateIncident}
          />

          {details && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
                <h3 className="text-sm font-semibold text-white">Forensic frame metrics</h3>
                {previewUrl && (
                  <img
                    src={previewUrl}
                    alt="Uploaded media preview"
                    className="w-full h-44 object-contain rounded-lg bg-[#080D1A] border border-slate-800"
                  />
                )}
                <div className="grid grid-cols-2 gap-3 text-xs">
                  {[
                    ['Resolution', `${details.width} × ${details.height}`],
                    ['Media type', details.mediaType],
                    ['ELA proxy mean', details.elaMean.toFixed(2)],
                    ['Noise residual', details.noiseResidualScore.toFixed(2)],
                    ['RGB correlation', details.channelCorrelation.toFixed(3)],
                    ['Smoothness ratio', `${(details.skinSmoothnessRatio * 100).toFixed(1)}%`],
                  ].map(([k, v]) => (
                    <div key={k} className="pb-2 border-b border-slate-800/70">
                      <div className="text-slate-500">{k}</div>
                      <div className="font-mono tabular-nums text-slate-100 mt-0.5">{v}</div>
                    </div>
                  ))}
                </div>
                <div className="text-xs text-slate-400">
                  Metadata flags: {details.metadataFlags.join(' · ')}
                </div>
              </div>

              <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
                <div>
                  <h3 className="text-sm font-semibold text-white">Frame-by-frame synthetic likelihood</h3>
                  <p className="text-xs text-slate-400">Probabilistic heuristic score per extracted frame (0–100)</p>
                </div>
                <div className="h-64 w-full min-w-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={details.frameMetrics.map((f) => ({ name: `F${f.frameIndex + 1} (${f.timestampSec}s)`, prob: f.syntheticProb, ela: f.elaAnomaly }))}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                      <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis domain={[0, 100]} tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0A1020',
                          borderColor: 'rgba(148,163,184,0.2)',
                          borderRadius: 8,
                          fontSize: 12,
                          color: '#F1F5F9',
                        }}
                      />
                      <Bar dataKey="prob" name="Synthetic risk" fill="#F59E0B" radius={[6, 6, 0, 0]} maxBarSize={42} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {history.length > 0 && (
        <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Media analysis history ({history.length})</h3>
          <div className="divide-y divide-slate-800/70">
            {history.map((h) => (
              <button
                key={h.id}
                type="button"
                onClick={() => setLatest(h)}
                className="w-full py-2.5 flex items-center justify-between gap-4 text-left hover:text-blue-300 transition-colors"
              >
                <span className="text-xs font-mono text-slate-200 truncate">{h.targetLabel}</span>
                <span className="text-xs font-mono tabular-nums text-slate-400 shrink-0">{h.riskScore.toFixed(1)} · {h.severity}</span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

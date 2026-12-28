import React, { useEffect, useRef } from 'react';

export function SpectrogramCanvas({
  spectrogram,
  sampleRate,
}: {
  spectrogram: number[][];
  sampleRate: number;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || spectrogram.length === 0) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = canvas.width;
    const height = canvas.height;
    const timeCols = spectrogram.length;
    const freqBins = spectrogram[0]?.length || 1;
    const cellW = width / timeCols;
    const cellH = height / freqBins;

    ctx.fillStyle = '#080D1A';
    ctx.fillRect(0, 0, width, height);

    for (let t = 0; t < timeCols; t += 1) {
      const col = spectrogram[t];
      for (let f = 0; f < freqBins; f += 1) {
        const val = Math.max(0, Math.min(1, col[f] ?? 0));
        // Clean restrained deep-navy -> slate-blue -> sky -> amber palette
        const r = Math.round(val < 0.55 ? 8 + val * 40 : 30 + (val - 0.55) * 440);
        const g = Math.round(val < 0.55 ? 16 + val * 165 : 107 + (val - 0.55) * 210);
        const b = Math.round(val < 0.55 ? 42 + val * 300 : 207 - (val - 0.55) * 140);
        ctx.fillStyle = `rgb(${Math.min(255, r)}, ${Math.min(255, g)}, ${Math.min(255, b)})`;
        const y = height - (f + 1) * cellH;
        ctx.fillRect(Math.floor(t * cellW), Math.floor(y), Math.ceil(cellW + 0.5), Math.ceil(cellH + 0.5));
      }
    }
  }, [spectrogram]);

  const nyquistKhz = (sampleRate / 2000).toFixed(1);

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>STFT Magnitude Spectrogram</span>
        <span className="font-mono tabular-nums">0 – {nyquistKhz} kHz</span>
      </div>
      <canvas
        ref={canvasRef}
        width={640}
        height={220}
        data-testid="audio-spectrogram-canvas"
        className="w-full h-48 sm:h-56 rounded-lg border border-slate-800/80 block bg-[#080D1A]"
      />
      <div className="flex items-center justify-between text-[11px] font-mono text-slate-500">
        <span>0.0s</span>
        <span>Time Window (48 Hann frames × 64 bins)</span>
        <span>End</span>
      </div>
    </div>
  );
}

export function WaveformCanvas({ peaks }: { peaks: number[] }) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || peaks.length === 0) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const w = canvas.width;
    const h = canvas.height;
    ctx.fillStyle = '#080D1A';
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = 'rgba(148,163,184,0.18)';
    ctx.beginPath();
    ctx.moveTo(0, h / 2);
    ctx.lineTo(w, h / 2);
    ctx.stroke();

    const barW = w / peaks.length;
    ctx.fillStyle = '#3B82F6';
    for (let i = 0; i < peaks.length; i += 1) {
      const amp = Math.max(0.03, Math.min(1, peaks[i]));
      const barH = amp * (h * 0.84);
      ctx.fillRect(i * barW + 0.5, (h - barH) / 2, Math.max(1.5, barW - 1.5), barH);
    }
  }, [peaks]);

  return (
    <div className="space-y-2">
      <div className="text-xs text-slate-400">Amplitude Envelope Waveform</div>
      <canvas
        ref={canvasRef}
        width={640}
        height={110}
        data-testid="audio-waveform-canvas"
        className="w-full h-24 rounded-lg border border-slate-800/80 block bg-[#080D1A]"
      />
    </div>
  );
}

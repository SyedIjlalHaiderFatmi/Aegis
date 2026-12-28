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
import type { AudioDetails, ScanRecord } from '../types/aegis.ts';
import { analyzePcmAudio, buildAudioScanRecord } from '../utils/audioEngine.ts';
import { LIMITS } from '../utils/validation.ts';
import { PageHeading, ScanResultCard } from '../components/UiPrimitives.tsx';
import { SpectrogramCanvas, WaveformCanvas } from '../components/SpectrogramCanvas.tsx';

export function AudioPage({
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
    () => scans.find((s) => s.module === 'audio') ?? null,
  );
  const [spectrogram, setSpectrogram] = useState<number[][]>([]);
  const [waveform, setWaveform] = useState<number[]>([]);
  const [sampleRate, setSampleRate] = useState(16000);

  const history = scans.filter((s) => s.module === 'audio');

  const processSamples = async (samples: Float32Array, sr: number, channels: number, label: string) => {
    // Cap to first 12 seconds for fast responsive browser STFT rendering
    const maxSamples = Math.min(samples.length, sr * 12);
    const sliced = samples.subarray(0, maxSamples);
    const analysis = analyzePcmAudio(sliced, sr, channels);
    setSpectrogram(analysis.spectrogram);
    setWaveform(analysis.waveformPeaks);
    setSampleRate(sr);
    const record = buildAudioScanRecord({ ownerId, fileName: label, analysis });
    setLatest(record);
    await onSaveScan(record);
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError(null);
    setBusy(true);
    try {
      if (!file.type.startsWith('audio/')) {
        throw new Error('Please upload a supported audio file (WAV, MP3, OGG, FLAC, or M4A).');
      }
      if (file.size > LIMITS.maxAudioBytes) {
        throw new Error('Audio clip exceeds the 25 MB limit.');
      }
      const arrBuf = await file.arrayBuffer();
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      const ctx = new AudioCtx();
      try {
        const decoded = await ctx.decodeAudioData(arrBuf);
        const channelData = decoded.getChannelData(0);
        await processSamples(channelData, decoded.sampleRate, decoded.numberOfChannels, file.name);
      } finally {
        await ctx.close().catch(() => {});
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to decode audio file.');
    } finally {
      setBusy(false);
    }
  };

  const runSyntheticLabClip = async () => {
    setBusy(true);
    setError(null);
    try {
      const sr = 16000;
      const duration = 2.5;
      const samples = new Float32Array(sr * duration);
      // Generate a smooth synthetic formant tone mimicking narrowband TTS vocoder cutoff
      for (let i = 0; i < samples.length; i += 1) {
        const t = i / sr;
        const env = 0.65 + 0.1 * Math.sin(2 * Math.PI * 3 * t);
        samples[i] = env * (0.45 * Math.sin(2 * Math.PI * 220 * t) + 0.28 * Math.sin(2 * Math.PI * 660 * t) + 0.14 * Math.sin(2 * Math.PI * 1320 * t));
      }
      await processSamples(samples, sr, 1, 'synthetic_vocoder_lab_tone.wav');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate acoustic lab sample.');
    } finally {
      setBusy(false);
    }
  };

  const details = latest?.details as AudioDetails | undefined;
  const mfccData = details?.mfccSummary?.map((v, i) => ({ band: `C${i + 1}`, value: v })) ?? [];

  return (
    <div className="space-y-8">
      <PageHeading
        title="Audio authenticity & voice spoof detection"
        description="Analyze uploaded audio for synthetic speech artifacts using live STFT spectrograms, MFCC band energy summaries, spectral roll-off, and vocoder cutoff metrics."
        actions={
          <button
            type="button"
            disabled={busy}
            onClick={runSyntheticLabClip}
            className="px-4 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Test synthetic tone sample
          </button>
        }
      />

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
        <label
          htmlFor="audio-file"
          className="flex flex-col items-center justify-center gap-3 border border-dashed border-slate-700 hover:border-blue-500/70 rounded-xl p-8 cursor-pointer bg-[#080D1A]/60 transition-colors text-center"
        >
          <Upload className="w-6 h-6 text-blue-400" />
          <div className="space-y-1">
            <div className="text-sm font-medium text-white">
              {busy ? 'Decoding audio & computing STFT…' : 'Upload audio clip for acoustic analysis'}
            </div>
            <div className="text-xs text-slate-400">
              WAV, MP3, OGG, FLAC, M4A (max 25 MB) · Speaker recognition is kept strictly separate from spoof detection
            </div>
          </div>
          <input
            id="audio-file"
            type="file"
            accept="audio/*"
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
          Honest limitation notice: telephony compression (Opus/MP3/G.711) can mimic high-frequency vocoder drop-offs. Attach the companion PyTorch wav2vec2 / XLSR FastAPI service (<span className="font-mono text-amber-200">ML_SERVICE_URL</span>) trained on ASVspoof 2021 / WaveFake for deep anti-spoofing inference.
        </p>
      </div>

      {spectrogram.length > 0 && (
        <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-6">
          <WaveformCanvas peaks={waveform} />
          <SpectrogramCanvas spectrogram={spectrogram} sampleRate={sampleRate} />
        </div>
      )}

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
                <h3 className="text-sm font-semibold text-white">Acoustic feature summary</h3>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  {[
                    ['Duration', `${details.durationSec.toFixed(2)} s`],
                    ['Sample rate', `${details.sampleRate} Hz`],
                    ['Spectral centroid', `${details.spectralCentroidHz} Hz`],
                    ['Spectral roll-off', `${details.spectralRolloffHz} Hz`],
                    ['Spectral flatness', String(details.spectralFlatness)],
                    ['HF / LF cutoff ratio', String(details.highFreqCutoffRatio)],
                    ['Silence ratio', `${(details.silenceRatio * 100).toFixed(1)}%`],
                    ['Zero-crossing rate', String(details.zcrMean)],
                  ].map(([k, v]) => (
                    <div key={k} className="pb-2 border-b border-slate-800/70">
                      <div className="text-slate-500">{k}</div>
                      <div className="font-mono tabular-nums text-slate-100 mt-0.5">{v}</div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
                <div>
                  <h3 className="text-sm font-semibold text-white">MFCC cepstral band summary (13 coefficients)</h3>
                  <p className="text-xs text-slate-400">DCT-II projection of average log sub-band energies</p>
                </div>
                <div className="h-56 w-full min-w-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={mfccData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.1)" vertical={false} />
                      <XAxis dataKey="band" tick={{ fill: '#94A3B8', fontSize: 11 }} axisLine={false} tickLine={false} />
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
                      <Bar dataKey="value" name="Coefficient" fill="#3B82F6" radius={[4, 4, 0, 0]} />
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
          <h3 className="text-sm font-semibold text-white">Audio scan history ({history.length})</h3>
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

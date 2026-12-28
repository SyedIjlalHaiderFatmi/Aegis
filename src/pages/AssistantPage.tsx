import React, { useEffect, useState } from 'react';
import { Send } from 'lucide-react';
import type { AssistantMessage, Incident, RiskWeights, ScanRecord } from '../types/aegis.ts';
import { askAegisAssistant } from '../services/api.ts';
import { computeWeightedPlatformRisk } from '../utils/riskEngine.ts';
import { makeSafeId } from '../utils/validation.ts';
import { PageHeading } from '../components/UiPrimitives.tsx';

const SUGGESTIONS = [
  'Summarize my highest-risk detections and explain why they matter.',
  'Are any current phishing, audio, deepfake, or network events correlated?',
  'Give me a prioritized remediation checklist for the open incidents.',
  'Explain the limitations of our current live heuristic detections.',
];

export function AssistantPage({
  scans,
  incidents,
  weights,
  prefillPrompt,
  onClearPrefill,
}: {
  scans: ScanRecord[];
  incidents: Incident[];
  weights: RiskWeights;
  prefillPrompt: string | null;
  onClearPrefill: () => void;
}) {
  const [messages, setMessages] = useState<AssistantMessage[]>([]);
  const [input, setInput] = useState('');
  const [mode, setMode] = useState<'deep_thinking' | 'standard'>('deep_thinking');
  const [busy, setBusy] = useState(false);

  const platformRisk = computeWeightedPlatformRisk(scans, weights);

  const sendQuestion = async (questionText: string) => {
    const q = questionText.trim();
    if (!q || busy) return;
    setInput('');
    const userMsg: AssistantMessage = {
      id: makeSafeId('msg'),
      role: 'user',
      content: q,
      createdAt: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setBusy(true);

    try {
      const res = await askAegisAssistant({
        question: q,
        mode,
        scans,
        incidents,
        platformRisk,
      });
      setMessages((prev) => [
        ...prev,
        {
          id: makeSafeId('msg'),
          role: 'assistant',
          content: res.answer,
          modelUsed: res.modelUsed,
          thinkingSummary: res.thinkingSummary,
          structuredFindings: res.structuredFindings,
          createdAt: new Date().toISOString(),
        },
      ]);
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: makeSafeId('msg'),
          role: 'assistant',
          content: err instanceof Error ? err.message : 'Unable to reach the AI security assistant.',
          error: true,
          createdAt: new Date().toISOString(),
        },
      ]);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    if (prefillPrompt) {
      setInput(prefillPrompt);
      onClearPrefill();
    }
  }, [prefillPrompt, onClearPrefill]);

  return (
    <div className="space-y-6">
      <PageHeading
        title="AI security assistant"
        description="Powered server-side by free-tier Gemini Helium with structured JSON output grounded strictly in your stored scans and incidents."
        actions={
          <div className="flex items-center gap-1 p-1 bg-[#0F172A] border border-slate-800 rounded-lg">
            <button
              type="button"
              onClick={() => setMode('deep_thinking')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'deep_thinking' ? 'bg-blue-600 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Deep thinking (High)
            </button>
            <button
              type="button"
              onClick={() => setMode('standard')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'standard' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-white'
              }`}
            >
              Fast response
            </button>
          </div>
        }
      />

      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-6 min-h-[420px] flex flex-col">
        <div className="text-xs text-slate-400 border-b border-slate-800/70 pb-3">
          Context attached: {Math.min(20, scans.length)} scans · {Math.min(10, incidents.length)} incidents · Composite risk {platformRisk.toFixed(1)}/100
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto">
          {messages.length === 0 && (
            <div className="space-y-4 py-6">
              <p className="text-sm text-slate-300">
                Ask about your recorded detections, incident correlations, or prioritized mitigation steps. The assistant cannot fabricate unseen scans or override ML classifiers.
              </p>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {SUGGESTIONS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => void sendQuestion(s)}
                    className="p-4 text-left text-xs text-slate-300 bg-[#080D1A] hover:bg-slate-800/60 border border-slate-800 rounded-lg transition-colors leading-relaxed"
                  >
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((m) => (
            <div
              key={m.id}
              className={`space-y-3 ${
                m.role === 'user'
                  ? 'ml-auto max-w-2xl bg-blue-600/15 border border-blue-500/30 rounded-xl p-4'
                  : m.error
                    ? 'max-w-3xl bg-red-950/40 border border-red-900/60 rounded-xl p-4'
                    : 'max-w-3xl bg-[#080D1A] border border-slate-800 rounded-xl p-5'
              }`}
            >
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>{m.role === 'user' ? 'Analyst' : m.error ? 'Assistant error' : 'Aegis Assistant'}</span>
                {m.modelUsed && <span className="font-mono">{m.modelUsed}</span>}
              </div>
              <p className="text-sm text-slate-100 leading-relaxed whitespace-pre-wrap">{m.content}</p>

              {m.structuredFindings && (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-800/70 text-xs">
                  {m.structuredFindings.keyFindings.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="font-medium text-white">Key findings</div>
                      <ul className="space-y-1 text-slate-300">
                        {m.structuredFindings.keyFindings.map((f, i) => (
                          <li key={i}>• {f}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {m.structuredFindings.mitigations.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="font-medium text-white">Prioritized mitigations</div>
                      <ul className="space-y-1 text-slate-300">
                        {m.structuredFindings.mitigations.map((mit, i) => (
                          <li key={i}>{i + 1}. {mit}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {m.structuredFindings.severityAssessment && (
                    <div className="md:col-span-2 text-slate-300">
                      <span className="font-medium text-white">Severity assessment: </span>
                      {m.structuredFindings.severityAssessment}
                    </div>
                  )}
                  {m.structuredFindings.limitations.length > 0 && (
                    <div className="md:col-span-2 text-amber-300/90">
                      <span className="font-medium">Limitations: </span>
                      {m.structuredFindings.limitations.join(' ')}
                    </div>
                  )}
                </div>
              )}

              {m.thinkingSummary && (
                <details className="pt-2 border-t border-slate-800/60 text-xs text-slate-400">
                  <summary className="cursor-pointer hover:text-slate-200">View reasoning summary</summary>
                  <p className="mt-2 whitespace-pre-wrap leading-relaxed">{m.thinkingSummary}</p>
                </details>
              )}
            </div>
          ))}

          {busy && (
            <div className="max-w-md bg-[#080D1A] border border-slate-800 rounded-xl p-4 text-xs text-slate-400">
              Analyzing stored detections with Gemini Helium ({mode === 'deep_thinking' ? 'high thinking' : 'fast'})…
            </div>
          )}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void sendQuestion(input);
          }}
          className="flex gap-2.5 pt-3 border-t border-slate-800/70"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Ask about scans, correlation patterns, or remediation steps…"
            className="flex-1 bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-4 py-2.5 text-sm text-white placeholder:text-slate-500"
          />
          <button
            type="submit"
            disabled={busy || !input.trim()}
            aria-label="Send message to AI assistant"
            className="inline-flex items-center gap-1.5 px-4 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <Send className="w-4 h-4" />
            Send
          </button>
        </form>
      </div>
    </div>
  );
}

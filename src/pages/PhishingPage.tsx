import React, { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import type { PhishingFeatureVector, ScanRecord } from '../types/aegis.ts';
import { analyzePhishingViaServer } from '../services/api.ts';
import { analyzePhishing } from '../utils/phishingEngine.ts';
import { PageHeading, ScanResultCard, SeverityLabel } from '../components/UiPrimitives.tsx';

export function PhishingPage({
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
  const [url, setUrl] = useState('');
  const [emailText, setEmailText] = useState('');
  const [senderHeader, setSenderHeader] = useState('');
  const [replyToHeader, setReplyToHeader] = useState('');
  const [attachmentNames, setAttachmentNames] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [latest, setLatest] = useState<ScanRecord | null>(null);

  const history = scans.filter((s) => s.module === 'phishing');

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!url.trim() && !emailText.trim() && !attachmentNames.trim()) {
      setError('Enter a URL, email body text, or attachment filename to analyze.');
      return;
    }
    setBusy(true);
    try {
      let record: ScanRecord;
      try {
        record = await analyzePhishingViaServer({
          ownerId,
          url: url.trim() || undefined,
          emailText: emailText.trim() || undefined,
          senderHeader: senderHeader.trim() || undefined,
          replyToHeader: replyToHeader.trim() || undefined,
          attachmentNames: attachmentNames.trim() || undefined,
        });
      } catch {
        // Fallback to identical pure deterministic module if server endpoint unreachable
        record = analyzePhishing({
          ownerId,
          url: url.trim() || undefined,
          emailText: emailText.trim() || undefined,
          senderHeader: senderHeader.trim() || undefined,
          replyToHeader: replyToHeader.trim() || undefined,
          attachmentNames: attachmentNames.trim() || undefined,
        });
      }
      setLatest(record);
      await onSaveScan(record);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze submission.');
    } finally {
      setBusy(false);
    }
  };

  const loadPhishSample = () => {
    setUrl('http://paypa1-secure.account-verify.xyz/webscr/login.php?auth=9f8e1a2b');
    setSenderHeader('security@paypa1-notice.xyz');
    setReplyToHeader('drop@verify-collect.top');
    setAttachmentNames('Security_Statement.pdf.exe');
    setEmailText(
      'Dear Customer, Urgent action required: your account will be suspended within 24 hours due to unauthorized login attempts. Please verify immediately and enter your password using the link below.',
    );
    setError(null);
  };

  const loadSafeSample = () => {
    setUrl('https://www.unb.ca/cic/datasets/ids-2017.html');
    setSenderHeader('');
    setReplyToHeader('');
    setAttachmentNames('');
    setEmailText('');
    setError(null);
  };

  const features = latest?.details?.features as PhishingFeatureVector | undefined;

  return (
    <div className="space-y-8">
      <PageHeading
        title="Phishing & malicious URL detection"
        description="Safe static lexical, entropy, brand-impersonation, and email header analysis. Submitted links are never fetched or opened."
        actions={
          <>
            <button
              type="button"
              onClick={loadPhishSample}
              className="px-3.5 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Load phishing sample
            </button>
            <button
              type="button"
              onClick={loadSafeSample}
              className="px-3.5 py-2 text-xs font-medium bg-[#0F172A] hover:bg-slate-800 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Load benign sample
            </button>
          </>
        }
      />

      <form onSubmit={handleAnalyze} className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-5">
        <div className="flex items-center gap-2 text-xs text-emerald-400">
          <ShieldCheck className="w-4 h-4 shrink-0" />
          <span>Safe static inspection — links are defanged and never requested over the network.</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="phish-url" className="block text-xs font-medium text-slate-300">
              Suspicious URL
            </label>
            <input
              id="phish-url"
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="e.g. http://paypal-verify.xyz/login"
              className="w-full bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="phish-sender" className="block text-xs font-medium text-slate-300">
              Sender header (From)
            </label>
            <input
              id="phish-sender"
              type="text"
              value={senderHeader}
              onChange={(e) => setSenderHeader(e.target.value)}
              placeholder="alerts@example-domain.com"
              className="w-full bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="phish-reply" className="block text-xs font-medium text-slate-300">
              Reply-To header
            </label>
            <input
              id="phish-reply"
              type="text"
              value={replyToHeader}
              onChange={(e) => setReplyToHeader(e.target.value)}
              placeholder="reply@different-domain.xyz"
              className="w-full bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>

          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="phish-email" className="block text-xs font-medium text-slate-300">
              Email or message text
            </label>
            <textarea
              id="phish-email"
              rows={4}
              value={emailText}
              onChange={(e) => setEmailText(e.target.value)}
              placeholder="Paste suspicious email content or SMS message here for urgency, credential cue, and embedded URL extraction…"
              className="w-full bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-600 resize-y"
            />
          </div>

          <div className="md:col-span-2 space-y-1.5">
            <label htmlFor="phish-attach" className="block text-xs font-medium text-slate-300">
              Attachment filenames (optional, comma-separated)
            </label>
            <input
              id="phish-attach"
              type="text"
              value={attachmentNames}
              onChange={(e) => setAttachmentNames(e.target.value)}
              placeholder="invoice.pdf.exe, statement.zip"
              className="w-full bg-[#080D1A] border border-slate-800 focus:border-blue-500 rounded-lg px-3.5 py-2.5 text-sm font-mono text-slate-100 placeholder:text-slate-600"
            />
          </div>
        </div>

        {error && (
          <div role="alert" className="text-xs text-red-300 bg-red-950/40 border border-red-900/60 rounded-lg p-3">
            {error}
          </div>
        )}

        <div className="flex items-center gap-3">
          <button
            type="submit"
            disabled={busy}
            className="px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            {busy ? 'Analyzing…' : 'Analyze threat'}
          </button>
          <button
            type="button"
            onClick={() => {
              setUrl('');
              setEmailText('');
              setSenderHeader('');
              setReplyToHeader('');
              setAttachmentNames('');
              setError(null);
            }}
            className="px-4 py-2.5 text-sm font-medium text-slate-400 hover:text-slate-200 transition-colors whitespace-nowrap shrink-0"
          >
            Clear
          </button>
        </div>
      </form>

      {latest && (
        <div className="space-y-6">
          <ScanResultCard
            scan={latest}
            onAskAssistant={onAskAssistant}
            onEscalateIncident={onEscalateIncident}
          />
          {features && (
            <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
              <h3 className="text-sm font-semibold text-white">Extracted lexical &amp; domain feature vector</h3>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
                {[
                  ['URL length', `${features.urlLength} chars`],
                  ['Domain entropy', `${features.domainEntropy} bits`],
                  ['Subdomains', String(features.subdomainCount)],
                  ['TLD risk tier', features.tldRisk],
                  ['TLS / HTTPS', features.hasHttps ? 'Present' : 'Missing'],
                  ['IP host', features.hasIpHost ? 'Yes' : 'No'],
                  ['Punycode / @', features.hasPunycode || features.hasAtSymbol ? 'Flagged' : 'Clean'],
                  ['Reply-To mismatch', features.replyToMismatch ? 'Detected' : 'None'],
                ].map(([label, val]) => (
                  <div key={label} className="pb-2 border-b border-slate-800/70">
                    <div className="text-slate-500">{label}</div>
                    <div className="font-mono tabular-nums text-slate-100 mt-0.5">{val}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Module history */}
      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800/80">
          <h3 className="text-sm font-semibold text-white">Phishing scan history ({history.length})</h3>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
              <tr>
                <th className="py-3 px-6 font-medium">Defanged target</th>
                <th className="py-3 px-4 font-medium">Verdict</th>
                <th className="py-3 px-4 font-medium">Severity</th>
                <th className="py-3 px-6 font-medium text-right">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {history.map((h) => (
                <tr
                  key={h.id}
                  onClick={() => setLatest(h)}
                  className="hover:bg-slate-800/30 cursor-pointer transition-colors"
                >
                  <td className="py-3 px-6 font-mono text-slate-200 max-w-xs truncate">{h.targetLabel}</td>
                  <td className="py-3 px-4 text-slate-300">{h.verdict}</td>
                  <td className="py-3 px-4"><SeverityLabel severity={h.severity} /></td>
                  <td className="py-3 px-6 font-mono tabular-nums text-right text-white">{h.riskScore.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

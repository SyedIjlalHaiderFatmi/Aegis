import React, { useState } from 'react';
import type { AnalystSettings, AuditLog, RiskWeights, UserProfile } from '../types/aegis.ts';
import { PageHeading } from '../components/UiPrimitives.tsx';

export function SettingsPage({
  settings,
  userProfile,
  isCloudSynced,
  auditLogs,
  onSaveSettings,
  onResetLabData,
  onSignIn,
}: {
  settings: AnalystSettings;
  userProfile: UserProfile | null;
  isCloudSynced: boolean;
  auditLogs: AuditLog[];
  onSaveSettings: (next: AnalystSettings) => Promise<void>;
  onResetLabData: () => void;
  onSignIn: () => void;
}) {
  const [weights, setWeights] = useState<RiskWeights>(settings.weights);
  const [windowHours, setWindowHours] = useState(settings.correlationWindowHours);
  const [threshold, setThreshold] = useState(settings.autoIncidentThreshold);
  const [savedNotice, setSavedNotice] = useState(false);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await onSaveSettings({
      ...settings,
      weights,
      correlationWindowHours: windowHours,
      autoIncidentThreshold: threshold,
      updatedAt: new Date().toISOString(),
    });
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 2500);
  };

  return (
    <div className="space-y-8">
      <PageHeading
        title="Platform settings"
        description="Configure unified risk weights, cross-modal correlation windows, account synchronization, and review immutable audit logs."
      />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <form onSubmit={handleSave} className="lg:col-span-7 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-5">
          <h2 className="text-base font-semibold text-white">Unified risk calculation weights</h2>
          <div className="space-y-4">
            {(['phishing', 'deepfake', 'audio', 'network'] as Array<keyof RiskWeights>).map((key) => (
              <div key={key} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor={`weight-${key}`} className="capitalize text-slate-300">{key} weight</label>
                  <span className="font-mono tabular-nums text-white">{weights[key]}</span>
                </div>
                <input
                  id={`weight-${key}`}
                  type="range"
                  min={0}
                  max={60}
                  value={weights[key]}
                  onChange={(e) => setWeights((prev) => ({ ...prev, [key]: Number(e.target.value) }))}
                  className="w-full accent-blue-500"
                />
              </div>
            ))}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2 border-t border-slate-800/70">
            <div className="space-y-1.5">
              <label htmlFor="corr-window" className="block text-xs text-slate-300">Correlation window (hours)</label>
              <input
                id="corr-window"
                type="number"
                min={1}
                max={720}
                value={windowHours}
                onChange={(e) => setWindowHours(Number(e.target.value) || 72)}
                className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm font-mono tabular-nums text-white"
              />
            </div>
            <div className="space-y-1.5">
              <label htmlFor="auto-thresh" className="block text-xs text-slate-300">Incident escalation threshold</label>
              <input
                id="auto-thresh"
                type="number"
                min={10}
                max={100}
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value) || 70)}
                className="w-full bg-[#080D1A] border border-slate-800 rounded-lg px-3 py-2 text-sm font-mono tabular-nums text-white"
              />
            </div>
          </div>

          <div className="flex items-center gap-3">
            <button type="submit" className="px-4 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg transition-colors whitespace-nowrap shrink-0">
              Save configuration
            </button>
            {savedNotice && <span className="text-xs text-emerald-400">Saved</span>}
          </div>
        </form>

        <div className="lg:col-span-5 bg-[#0F172A] border border-slate-800/80 rounded-xl p-6 space-y-4">
          <h2 className="text-base font-semibold text-white">Account &amp; storage</h2>
          <div className="space-y-2 text-xs text-slate-300">
            <div className="flex justify-between py-2 border-b border-slate-800/70">
              <span className="text-slate-400">Workspace mode</span>
              <span className="text-white">{isCloudSynced ? 'Cloud Firestore' : 'Local Lab Preview'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/70">
              <span className="text-slate-400">Account</span>
              <span className="font-mono text-white truncate max-w-[200px]">
                {userProfile?.email ?? 'Guest session'}
              </span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/70">
              <span className="text-slate-400">Role</span>
              <span className="capitalize text-white">{userProfile?.role ?? 'analyst'}</span>
            </div>
            <div className="flex justify-between py-2 border-b border-slate-800/70">
              <span className="text-slate-400">Assistant model</span>
              <span className="font-mono text-white">gemini-helium</span>
            </div>
          </div>

          <div className="flex flex-wrap gap-2.5 pt-2">
            {!isCloudSynced && (
              <button
                type="button"
                onClick={onSignIn}
                className="px-3.5 py-2 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-lg whitespace-nowrap shrink-0"
              >
                Sign in with Google
              </button>
            )}
            <button
              type="button"
              onClick={onResetLabData}
              className="px-3.5 py-2 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg whitespace-nowrap shrink-0"
            >
              Restore sample lab data
            </button>
          </div>
        </div>
      </div>

      {/* Audit Logs */}
      <div className="bg-[#0F172A] border border-slate-800/80 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800/80">
          <h2 className="text-sm font-semibold text-white">Analyst audit log ({auditLogs.length})</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-slate-400 border-b border-slate-800/80 bg-[#0B1224]">
              <tr>
                <th className="py-3 px-6 font-medium">Timestamp</th>
                <th className="py-3 px-4 font-medium">Action</th>
                <th className="py-3 px-4 font-medium">Resource</th>
                <th className="py-3 px-6 font-medium">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {auditLogs.slice(0, 20).map((log) => (
                <tr key={log.id}>
                  <td className="py-2.5 px-6 font-mono text-slate-400 whitespace-nowrap">
                    {log.createdAt.slice(0, 19).replace('T', ' ')}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-blue-300 whitespace-nowrap">{log.action}</td>
                  <td className="py-2.5 px-4 text-slate-300 whitespace-nowrap">{log.resourceType}</td>
                  <td className="py-2.5 px-6 text-slate-300">{log.summary}</td>
                </tr>
              ))}
              {auditLogs.length === 0 && (
                <tr>
                  <td colSpan={4} className="py-8 text-center text-slate-400">
                    No analyst actions logged yet. Run a scan or update an incident to populate the trail.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

import React, { useState } from 'react';
import { ArrowRight, Shield } from 'lucide-react';

export function AuthPage({
  onGoogleSignIn,
  onEnterPreview,
  authError,
  busy,
}: {
  onGoogleSignIn: () => Promise<void>;
  onEnterPreview: () => void;
  authError: string | null;
  busy: boolean;
}) {
  const [tab, setTab] = useState<'login' | 'register'>('login');

  return (
    <div className="min-h-screen bg-[#080D1A] text-slate-100 grid grid-cols-1 lg:grid-cols-12">
      {/* Left architectural brand panel */}
      <div className="relative hidden lg:flex lg:col-span-7 flex-col justify-between p-12 overflow-hidden border-r border-slate-800/80">
        <img
          src="/src/assets/images/aegis_auth_backdrop_1798475071615.jpg"
          alt="Deep navy architectural glass facade"
          referrerPolicy="no-referrer"
          className="absolute inset-0 w-full h-full object-cover opacity-55"
        />
        <div className="absolute inset-0 bg-gradient-to-t from-[#080D1A] via-[#080D1A]/75 to-[#080D1A]/50" />

        <div className="relative z-10 flex items-center gap-3">
          <span className="w-9 h-9 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <Shield className="w-5 h-5" />
          </span>
          <span className="text-lg font-semibold text-white font-display tracking-tight">Aegis AI</span>
        </div>

        <div className="relative z-10 max-w-xl space-y-6">
          <h1 className="text-4xl font-semibold text-white leading-tight tracking-tight">
            Unified threat detection across phishing, media, voice, and network traffic.
          </h1>
          <p className="text-base text-slate-300 leading-relaxed">
            Deterministic forensic analyzers feed a single risk scoring and correlation engine.
            A grounded security assistant explains verified scan records without inventing detections.
          </p>
          <div className="grid grid-cols-2 gap-6 pt-4 border-t border-slate-700/60 text-xs text-slate-300">
            <div className="space-y-1">
              <div className="font-medium text-white">Multimodal engines</div>
              <div className="text-slate-400">Lexical URLs · Pixel ELA · STFT Audio · CSV &amp; PCAP Flows</div>
            </div>
            <div className="space-y-1">
              <div className="font-medium text-white">Safe by design</div>
              <div className="text-slate-400">No auto-fetching links · No file execution · Offline captures</div>
            </div>
          </div>
        </div>

        <div className="relative z-10 text-xs text-slate-400">
          Cloud-ready research workspace · Free-tier Gemini Helium high-thinking assistant
        </div>
      </div>

      {/* Right auth form panel */}
      <div className="lg:col-span-5 flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-md space-y-8">
          <div className="flex lg:hidden items-center gap-2.5">
            <span className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Shield className="w-4 h-4" />
            </span>
            <span className="text-base font-semibold text-white font-display">Aegis AI</span>
          </div>

          <div className="space-y-2">
            <h2 className="text-2xl font-semibold text-white tracking-tight">
              {tab === 'login' ? 'Sign in to Aegis AI' : 'Create analyst workspace'}
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              {tab === 'login'
                ? 'Authenticate with Google to sync scans, incidents, reports, and audit logs to Cloud Firestore.'
                : 'New accounts are provisioned automatically with the Analyst role using verified Google Sign-In.'}
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-[#0F172A] border border-slate-800 rounded-lg" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'login'}
              onClick={() => setTab('login')}
              className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === 'login' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sign in
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'register'}
              onClick={() => setTab('register')}
              className={`flex-1 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                tab === 'register' ? 'bg-slate-800 text-white' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Registration
            </button>
          </div>

          {authError && (
            <div role="alert" className="bg-red-950/50 border border-red-900/70 rounded-lg p-3.5 text-xs text-red-200 leading-relaxed">
              {authError}
            </div>
          )}

          <div className="space-y-3">
            <button
              type="button"
              disabled={busy}
              onClick={onGoogleSignIn}
              className="w-full flex items-center justify-center gap-2.5 px-4 py-3 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              {busy ? 'Opening Google Sign-In…' : tab === 'login' ? 'Continue with Google' : 'Register with Google'}
            </button>

            <div className="relative py-2 flex items-center">
              <div className="grow border-t border-slate-800" />
              <span className="shrink mx-3 text-[11px] text-slate-500">or explore locally</span>
              <div className="grow border-t border-slate-800" />
            </div>

            <button
              type="button"
              onClick={onEnterPreview}
              className="w-full flex items-center justify-center gap-2 px-4 py-3 text-sm font-medium bg-[#0F172A] hover:bg-slate-800/80 border border-slate-800 text-slate-200 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Open interactive lab workspace
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          <p className="text-xs text-slate-500 leading-relaxed">
            Google Sign-In enables persistent Cloud Firestore storage with per-user security rules. Lab preview runs all detection engines immediately inside your current browser session.
          </p>
        </div>
      </div>
    </div>
  );
}

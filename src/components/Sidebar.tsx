import React from 'react';
import {
  Activity,
  BarChart3,
  Bot,
  FileText,
  History,
  LayoutDashboard,
  Link2,
  LogOut,
  Menu,
  Mic,
  ScanFace,
  Settings,
  Shield,
  ShieldAlert,
  Radar,
  X,
} from 'lucide-react';
import type { PageRoute, UserProfile } from '../types/aegis.ts';

interface NavGroup {
  label: string;
  items: Array<{ id: PageRoute; label: string; icon: React.ComponentType<{ className?: string }> }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Overview',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { id: 'threat-intel', label: 'Threat Intelligence', icon: Radar },
      { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
    ],
  },
  {
    label: 'Detection Engines',
    items: [
      { id: 'phishing', label: 'Phishing & URLs', icon: Link2 },
      { id: 'deepfake', label: 'Deepfake Media', icon: ScanFace },
      { id: 'audio', label: 'Audio Authenticity', icon: Mic },
      { id: 'network', label: 'Network Security', icon: Activity },
    ],
  },
  {
    label: 'Records & AI',
    items: [
      { id: 'history', label: 'Scan History', icon: History },
      { id: 'analytics', label: 'Analytics', icon: BarChart3 },
      { id: 'reports', label: 'Reports', icon: FileText },
      { id: 'assistant', label: 'AI Assistant', icon: Bot },
    ],
  },
  {
    label: 'System',
    items: [{ id: 'settings', label: 'Settings', icon: Settings }],
  },
];

export function Sidebar({
  active,
  onSelect,
  mobileOpen,
  onToggleMobile,
  userProfile,
  isCloudSynced,
  onSignIn,
  onSignOut,
  openIncidentsCount,
}: {
  active: PageRoute;
  onSelect: (route: PageRoute) => void;
  mobileOpen: boolean;
  onToggleMobile: (open: boolean) => void;
  userProfile: UserProfile | null;
  isCloudSynced: boolean;
  onSignIn: () => void;
  onSignOut: () => void;
  openIncidentsCount: number;
}) {
  const navContent = (
    <div className="flex flex-col h-full bg-[#0A1020] border-r border-slate-800/80 w-64">
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-800/80 shrink-0">
        <button
          type="button"
          onClick={() => {
            onSelect('dashboard');
            onToggleMobile(false);
          }}
          className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0"
        >
          <span className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <Shield className="w-4 h-4" />
          </span>
          <span className="text-base font-semibold text-white tracking-tight font-display">Aegis AI</span>
        </button>
        <button
          type="button"
          aria-label="Close navigation menu"
          onClick={() => onToggleMobile(false)}
          className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded-md"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-6" aria-label="Primary navigation">
        {NAV_GROUPS.map((group) => (
          <div key={group.label} className="space-y-1">
            <div className="px-3 pb-1.5 text-[11px] font-medium text-slate-500 tracking-wide">
              {group.label}
            </div>
            {group.items.map((item) => {
              const Icon = item.icon;
              const isActive = active === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelect(item.id);
                    onToggleMobile(false);
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-2 text-sm rounded-lg transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'bg-blue-600/15 text-blue-300 font-medium'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50'
                  }`}
                >
                  <span className="flex items-center gap-2.5 min-w-0">
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-400' : 'text-slate-500'}`} />
                    <span className="truncate">{item.label}</span>
                  </span>
                  {item.id === 'incidents' && openIncidentsCount > 0 && (
                    <span className="text-[11px] font-mono tabular-nums text-amber-400 shrink-0">
                      {openIncidentsCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-slate-800/80 space-y-3 shrink-0">
        <div className="flex items-center gap-3 min-w-0">
          <img
            src="/src/assets/images/analyst_avatar_1798475072045.jpg"
            alt="Analyst profile avatar"
            referrerPolicy="no-referrer"
            className="w-9 h-9 rounded-full object-cover border border-slate-700 shrink-0 bg-slate-800"
          />
          <div className="min-w-0">
            <div className="text-sm font-medium text-white truncate">
              {userProfile ? userProfile.displayName : 'Lab Preview Analyst'}
            </div>
            <div className="text-[11px] text-slate-400 truncate">
              {isCloudSynced ? 'Cloud Sync Active' : 'Local Lab Session'}
            </div>
          </div>
        </div>

        {isCloudSynced ? (
          <button
            type="button"
            onClick={onSignOut}
            className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800/60 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign out
          </button>
        ) : (
          <button
            type="button"
            onClick={onSignIn}
            className="w-full px-3 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Sign in with Google
          </button>
        )}
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile top bar */}
      <div className="lg:hidden sticky top-0 z-30 h-14 bg-[#0A1020]/95 backdrop-blur border-b border-slate-800/80 px-4 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <button
            type="button"
            aria-label="Open navigation menu"
            onClick={() => onToggleMobile(true)}
            className="p-2 text-slate-300 hover:text-white rounded-lg -ml-2"
          >
            <Menu className="w-5 h-5" />
          </button>
          <span className="text-base font-semibold text-white font-display whitespace-nowrap shrink-0">
            Aegis AI
          </span>
        </div>
        <button
          type="button"
          onClick={() => onSelect('assistant')}
          className="px-3 py-1.5 text-xs font-medium text-blue-300 bg-blue-600/15 rounded-lg whitespace-nowrap shrink-0"
        >
          AI Assistant
        </button>
      </div>

      {/* Desktop fixed sidebar */}
      <aside className="hidden lg:block fixed inset-y-0 left-0 z-20 w-64">{navContent}</aside>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <button
            type="button"
            aria-label="Dismiss navigation overlay"
            onClick={() => onToggleMobile(false)}
            className="fixed inset-0 bg-black/60 backdrop-blur-xs"
          />
          <div className="relative z-10 h-full">{navContent}</div>
        </div>
      )}
    </>
  );
}

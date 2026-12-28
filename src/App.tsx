import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { onAuthStateChanged, type User } from 'firebase/auth';
import type {
  AnalystSettings,
  AuditLog,
  Incident,
  IncidentStatus,
  PageRoute,
  ScanRecord,
  ThreatReport,
  UserProfile,
} from './types/aegis.ts';
import { auth, logoutUser, signInWithGoogle, testConnection } from './services/firebase.ts';
import {
  ensureUserProfile,
  fetchAnalystSettings,
  fetchAuditLogs,
  fetchUserIncidents,
  fetchUserReports,
  fetchUserScans,
  persistIncident,
  persistReport,
  persistScan,
  removeIncident,
  removeScan,
  saveAnalystSettings,
  updateIncidentFields,
  writeAuditLog,
} from './services/dataStore.ts';
import { correlateThreats, DEFAULT_RISK_WEIGHTS } from './utils/riskEngine.ts';
import { buildInitialIncidents, buildInitialLabScans } from './utils/seedData.ts';
import { makeSafeId } from './utils/validation.ts';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { Sidebar } from './components/Sidebar.tsx';
import { AuthPage } from './pages/AuthPage.tsx';
import { DashboardPage } from './pages/DashboardPage.tsx';
import { PhishingPage } from './pages/PhishingPage.tsx';
import { DeepfakePage } from './pages/DeepfakePage.tsx';
import { AudioPage } from './pages/AudioPage.tsx';
import { NetworkPage } from './pages/NetworkPage.tsx';
import { ThreatIntelPage } from './pages/ThreatIntelPage.tsx';
import { IncidentsPage } from './pages/IncidentsPage.tsx';
import { HistoryPage } from './pages/HistoryPage.tsx';
import { AnalyticsPage } from './pages/AnalyticsPage.tsx';
import { ReportsPage } from './pages/ReportsPage.tsx';
import { AssistantPage } from './pages/AssistantPage.tsx';
import { SettingsPage } from './pages/SettingsPage.tsx';

const LOCAL_OWNER = 'lab_preview_analyst';

const STORAGE_KEYS = {
  scans: 'aegis_lab_scans_v1',
  incidents: 'aegis_lab_incidents_v1',
  reports: 'aegis_lab_reports_v1',
  logs: 'aegis_lab_logs_v1',
  settings: 'aegis_lab_settings_v1',
};

function readLocal<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    return raw ? (JSON.parse(raw) as T) : fallback;
  } catch {
    return fallback;
  }
}

function AegisApp() {
  const [authReady, setAuthReady] = useState(false);
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [userProfile, setUserProfile] = useState<UserProfile | null>(null);
  const [previewMode, setPreviewMode] = useState(() => {
    if (typeof window === 'undefined') return false;
    return window.location.search.includes('autostart=1');
  });
  const [authError, setAuthError] = useState<string | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [dataError, setDataError] = useState<string | null>(null);

  const [route, setRoute] = useState<PageRoute>('dashboard');
  const [mobileOpen, setMobileOpen] = useState(false);
  const [assistantPrefill, setAssistantPrefill] = useState<string | null>(null);

  const [scans, setScans] = useState<ScanRecord[]>(() =>
    readLocal<ScanRecord[]>(STORAGE_KEYS.scans, buildInitialLabScans(LOCAL_OWNER)),
  );
  const [incidents, setIncidents] = useState<Incident[]>(() =>
    readLocal<Incident[]>(STORAGE_KEYS.incidents, buildInitialIncidents(LOCAL_OWNER)),
  );
  const [reports, setReports] = useState<ThreatReport[]>(() =>
    readLocal<ThreatReport[]>(STORAGE_KEYS.reports, []),
  );
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>(() =>
    readLocal<AuditLog[]>(STORAGE_KEYS.logs, []),
  );
  const [settings, setSettings] = useState<AnalystSettings>(() =>
    readLocal<AnalystSettings>(STORAGE_KEYS.settings, {
      ownerId: LOCAL_OWNER,
      weights: { ...DEFAULT_RISK_WEIGHTS },
      correlationWindowHours: 72,
      autoIncidentThreshold: 70,
      updatedAt: new Date().toISOString(),
    }),
  );

  const isCloudSynced = Boolean(firebaseUser);
  const activeOwnerId = firebaseUser?.uid ?? LOCAL_OWNER;

  // Startup Firestore connectivity probe
  useEffect(() => {
    void testConnection();
  }, []);

  // Auth listener and cloud data sync
  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (user) => {
      setFirebaseUser(user);
      setAuthReady(true);
      if (!user) {
        setUserProfile(null);
        return;
      }
      try {
        setDataError(null);
        const profile = await ensureUserProfile(
          user.uid,
          user.displayName || 'Security Analyst',
          user.email || '',
        );
        setUserProfile(profile);
        setPreviewMode(false);
        const [cloudScans, cloudInc, cloudReports, cloudLogs, cloudSettings] = await Promise.all([
          fetchUserScans(user.uid),
          fetchUserIncidents(user.uid),
          fetchUserReports(user.uid),
          fetchAuditLogs(user.uid),
          fetchAnalystSettings(user.uid),
        ]);
        // Show user's saved cloud records (or fall back visually to sample baseline if brand new)
        setScans(cloudScans.length > 0 ? cloudScans : buildInitialLabScans(user.uid));
        setIncidents(cloudInc.length > 0 ? cloudInc : buildInitialIncidents(user.uid));
        setReports(cloudReports);
        setAuditLogs(cloudLogs);
        setSettings(cloudSettings);
      } catch (err) {
        setDataError(err instanceof Error ? err.message : 'Unable to sync workspace with Cloud Firestore.');
      }
    });
    return unsub;
  }, []);

  // Persist local preview session changes cleanly
  useEffect(() => {
    if (isCloudSynced) return;
    try {
      localStorage.setItem(STORAGE_KEYS.scans, JSON.stringify(scans));
      localStorage.setItem(STORAGE_KEYS.incidents, JSON.stringify(incidents));
      localStorage.setItem(STORAGE_KEYS.reports, JSON.stringify(reports));
      localStorage.setItem(STORAGE_KEYS.logs, JSON.stringify(auditLogs));
      localStorage.setItem(STORAGE_KEYS.settings, JSON.stringify(settings));
    } catch {
      // Ignore quota errors in restricted sandboxes
    }
  }, [isCloudSynced, scans, incidents, reports, auditLogs, settings]);

  const appendLog = useCallback(
    async (action: string, resourceType: string, summary: string, resourceId?: string) => {
      if (firebaseUser) {
        const log = await writeAuditLog(firebaseUser.uid, action, resourceType, summary, resourceId);
        setAuditLogs((prev) => [log, ...prev]);
      } else {
        setAuditLogs((prev) => [
          {
            id: makeSafeId('audlog'),
            ownerId: LOCAL_OWNER,
            action,
            resourceType,
            resourceId,
            summary,
            createdAt: new Date().toISOString(),
          },
          ...prev,
        ]);
      }
    },
    [firebaseUser],
  );

  const handleGoogleSignIn = async () => {
    setAuthError(null);
    setAuthBusy(true);
    try {
      await signInWithGoogle();
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : 'Google Sign-In was cancelled or blocked.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    await logoutUser();
    setPreviewMode(true);
    setScans(readLocal(STORAGE_KEYS.scans, buildInitialLabScans(LOCAL_OWNER)));
    setIncidents(readLocal(STORAGE_KEYS.incidents, buildInitialIncidents(LOCAL_OWNER)));
  };

  const handleSaveScan = async (scan: ScanRecord) => {
    setDataError(null);
    try {
      const saved = firebaseUser ? await persistScan(scan, firebaseUser.uid) : scan;
      setScans((prev) => [saved, ...prev.filter((s) => s.id !== saved.id)]);
      await appendLog('SCAN_COMPLETED', saved.module, `Analyzed ${saved.targetLabel} (${saved.severity}, ${saved.riskScore.toFixed(1)})`, saved.id);
    } catch (err) {
      setDataError(err instanceof Error ? err.message : 'Failed to save scan record.');
      setScans((prev) => [scan, ...prev]);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    if (firebaseUser && !scanId.startsWith('sample_')) {
      await removeScan(scanId);
      await appendLog('SCAN_DELETED', 'scan', `Deleted scan ${scanId}`, scanId);
    }
    setScans((prev) => prev.filter((s) => s.id !== scanId));
  };

  const handleCreateIncident = async (inc: Incident) => {
    const saved = firebaseUser ? await persistIncident(inc, firebaseUser.uid) : inc;
    setIncidents((prev) => [saved, ...prev]);
    await appendLog('INCIDENT_CREATED', 'incident', `Created incident: ${saved.title}`, saved.id);
  };

  const handleUpdateIncident = async (
    incidentId: string,
    patch: { status: IncidentStatus; notes: string; assignee: string },
  ) => {
    if (firebaseUser && !incidentId.startsWith('sample_')) {
      await updateIncidentFields(incidentId, patch);
    }
    setIncidents((prev) =>
      prev.map((i) =>
        i.id === incidentId ? { ...i, ...patch, updatedAt: new Date().toISOString() } : i,
      ),
    );
    await appendLog('INCIDENT_UPDATED', 'incident', `Updated incident ${incidentId} -> ${patch.status}`, incidentId);
  };

  const handleDeleteIncident = async (incidentId: string) => {
    if (firebaseUser && !incidentId.startsWith('sample_')) {
      await removeIncident(incidentId);
    }
    setIncidents((prev) => prev.filter((i) => i.id !== incidentId));
    await appendLog('INCIDENT_DELETED', 'incident', `Removed incident ${incidentId}`, incidentId);
  };

  const handleSaveReport = async (report: ThreatReport) => {
    const saved = firebaseUser ? await persistReport(report, firebaseUser.uid) : report;
    setReports((prev) => [saved, ...prev]);
    await appendLog('REPORT_GENERATED', 'report', `Generated ${saved.reportType} report: ${saved.title}`, saved.id);
  };

  const handleSaveSettings = async (next: AnalystSettings) => {
    if (firebaseUser) {
      await saveAnalystSettings(next, firebaseUser.uid);
    }
    setSettings(next);
    await appendLog('SETTINGS_UPDATED', 'settings', `Updated weights & correlation window (${next.correlationWindowHours}h)`);
  };

  const handleResetLabData = () => {
    const uid = activeOwnerId;
    setScans(buildInitialLabScans(uid));
    setIncidents(buildInitialIncidents(uid));
  };

  const handleAskAssistant = (scan: ScanRecord) => {
    setAssistantPrefill(
      `Explain the ${scan.module} detection for "${scan.targetLabel}" (verdict: ${scan.verdict}, risk: ${scan.riskScore.toFixed(1)}/100, severity: ${scan.severity}) and recommend prioritized mitigations.`,
    );
    setRoute('assistant');
  };

  const handleEscalateScanToIncident = (scan: ScanRecord) => {
    const now = new Date().toISOString();
    void handleCreateIncident({
      id: makeSafeId('inc'),
      ownerId: activeOwnerId,
      title: `Escalated ${scan.module} finding: ${scan.verdict}`,
      description: `${scan.targetLabel} — ${scan.summary}`,
      severity: scan.severity,
      status: 'open',
      riskScore: scan.riskScore,
      relatedScanIds: [scan.id],
      modules: [scan.module],
      assignee: userProfile?.displayName ?? 'Lab Analyst',
      notes: 'Created directly from scan result panel.',
      createdAt: now,
      updatedAt: now,
    }).then(() => setRoute('incidents'));
  };

  const correlations = useMemo(
    () => correlateThreats(scans, settings.correlationWindowHours, 48),
    [scans, settings.correlationWindowHours],
  );

  const openIncidentsCount = incidents.filter((i) => i.status !== 'resolved' && i.status !== 'closed').length;

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#080D1A] text-slate-400 flex items-center justify-center text-sm">
        Initializing Aegis AI workspace…
      </div>
    );
  }

  if (!firebaseUser && !previewMode) {
    return (
      <AuthPage
        onGoogleSignIn={handleGoogleSignIn}
        onEnterPreview={() => setPreviewMode(true)}
        authError={authError}
        busy={authBusy}
      />
    );
  }

  return (
    <div className="min-h-screen bg-[#080D1A] text-slate-100">
      <Sidebar
        active={route}
        onSelect={setRoute}
        mobileOpen={mobileOpen}
        onToggleMobile={setMobileOpen}
        userProfile={userProfile}
        isCloudSynced={isCloudSynced}
        onSignIn={() => void handleGoogleSignIn()}
        onSignOut={() => void handleSignOut()}
        openIncidentsCount={openIncidentsCount}
      />

      <main className="lg:pl-64 min-h-screen">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-10 py-6 lg:py-8 space-y-6">
          {dataError && (
            <div role="alert" className="bg-red-950/40 border border-red-900/60 rounded-lg p-3.5 text-xs text-red-200 flex items-center justify-between gap-4">
              <span className="truncate">{dataError}</span>
              <button type="button" onClick={() => setDataError(null)} className="text-red-300 hover:text-white shrink-0">
                Dismiss
              </button>
            </div>
          )}

          {route === 'dashboard' && (
            <DashboardPage
              scans={scans}
              incidents={incidents}
              correlations={correlations}
              weights={settings.weights}
              onNavigate={setRoute}
              onOpenScanInAssistant={handleAskAssistant}
            />
          )}
          {route === 'phishing' && (
            <PhishingPage
              ownerId={activeOwnerId}
              scans={scans}
              onSaveScan={handleSaveScan}
              onAskAssistant={handleAskAssistant}
              onEscalateIncident={handleEscalateScanToIncident}
            />
          )}
          {route === 'deepfake' && (
            <DeepfakePage
              ownerId={activeOwnerId}
              scans={scans}
              onSaveScan={handleSaveScan}
              onAskAssistant={handleAskAssistant}
              onEscalateIncident={handleEscalateScanToIncident}
            />
          )}
          {route === 'audio' && (
            <AudioPage
              ownerId={activeOwnerId}
              scans={scans}
              onSaveScan={handleSaveScan}
              onAskAssistant={handleAskAssistant}
              onEscalateIncident={handleEscalateScanToIncident}
            />
          )}
          {route === 'network' && (
            <NetworkPage
              ownerId={activeOwnerId}
              scans={scans}
              onSaveScan={handleSaveScan}
              onAskAssistant={handleAskAssistant}
              onEscalateIncident={handleEscalateScanToIncident}
            />
          )}
          {route === 'threat-intel' && (
            <ThreatIntelPage
              ownerId={activeOwnerId}
              scans={scans}
              correlations={correlations}
              weights={settings.weights}
              onCreateIncident={handleCreateIncident}
              onNavigateIncidents={() => setRoute('incidents')}
            />
          )}
          {route === 'incidents' && (
            <IncidentsPage
              ownerId={activeOwnerId}
              incidents={incidents}
              onCreateIncident={handleCreateIncident}
              onUpdateIncident={handleUpdateIncident}
              onDeleteIncident={handleDeleteIncident}
            />
          )}
          {route === 'history' && (
            <HistoryPage
              scans={scans}
              onDeleteScan={handleDeleteScan}
              onAskAssistant={handleAskAssistant}
              onEscalateIncident={handleEscalateScanToIncident}
            />
          )}
          {route === 'analytics' && <AnalyticsPage scans={scans} incidents={incidents} />}
          {route === 'reports' && (
            <ReportsPage
              ownerId={activeOwnerId}
              scans={scans}
              incidents={incidents}
              weights={settings.weights}
              reports={reports}
              onSaveReport={handleSaveReport}
            />
          )}
          {route === 'assistant' && (
            <AssistantPage
              scans={scans}
              incidents={incidents}
              weights={settings.weights}
              prefillPrompt={assistantPrefill}
              onClearPrefill={() => setAssistantPrefill(null)}
            />
          )}
          {route === 'settings' && (
            <SettingsPage
              settings={settings}
              userProfile={userProfile}
              isCloudSynced={isCloudSynced}
              auditLogs={auditLogs}
              onSaveSettings={handleSaveSettings}
              onResetLabData={handleResetLabData}
              onSignIn={() => void handleGoogleSignIn()}
            />
          )}
        </div>
      </main>
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AegisApp />
    </ErrorBoundary>
  );
}

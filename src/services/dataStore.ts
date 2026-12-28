import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
} from 'firebase/firestore';
import type {
  AnalystSettings,
  AuditLog,
  Incident,
  IncidentStatus,
  ScanRecord,
  ThreatReport,
  UserProfile,
} from '../types/aegis.ts';
import { DEFAULT_RISK_WEIGHTS } from '../utils/riskEngine.ts';
import { LIMITS, clampScore, makeSafeId, sanitizeList, truncate } from '../utils/validation.ts';
import { db, handleFirestoreError, OperationType } from './firebase.ts';

function toIso(val: unknown): string {
  if (val instanceof Timestamp) return val.toDate().toISOString();
  if (typeof val === 'string') return val;
  if (val && typeof val === 'object' && 'toDate' in val && typeof (val as { toDate: () => Date }).toDate === 'function') {
    return (val as { toDate: () => Date }).toDate().toISOString();
  }
  return new Date().toISOString();
}

export async function ensureUserProfile(uid: string, displayName: string, email: string): Promise<UserProfile> {
  const path = 'users';
  const ref = doc(db, path, uid);
  try {
    const snap = await getDoc(ref);
    if (snap.exists()) {
      const d = snap.data();
      return {
        uid: String(d.uid),
        displayName: String(d.displayName ?? displayName),
        email: String(d.email ?? email),
        role: (d.role as UserProfile['role']) ?? 'analyst',
        organization: d.organization ? String(d.organization) : undefined,
        createdAt: toIso(d.createdAt),
        updatedAt: toIso(d.updatedAt),
      };
    }
    const payload = {
      uid,
      displayName: truncate(displayName || 'Security Analyst', LIMITS.displayNameMax),
      email: truncate(email, LIMITS.emailMax),
      role: 'analyst' as const,
      organization: 'Aegis AI Research Lab',
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    };
    await setDoc(ref, payload);
    const now = new Date().toISOString();
    return {
      uid,
      displayName: payload.displayName,
      email: payload.email,
      role: 'analyst',
      organization: payload.organization,
      createdAt: now,
      updatedAt: now,
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `${path}/${uid}`);
  }
}

export async function fetchUserScans(uid: string): Promise<ScanRecord[]> {
  const path = 'scans';
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(100));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id ?? d.id),
          ownerId: String(data.ownerId),
          module: data.module as ScanRecord['module'],
          targetLabel: String(data.targetLabel ?? ''),
          verdict: String(data.verdict ?? ''),
          riskScore: Number(data.riskScore ?? 0),
          confidence: Number(data.confidence ?? 0),
          severity: data.severity as ScanRecord['severity'],
          engineMode: (data.engineMode as ScanRecord['engineMode']) ?? 'live_heuristic',
          summary: String(data.summary ?? ''),
          indicators: Array.isArray(data.indicators) ? data.indicators.map(String) : [],
          recommendations: Array.isArray(data.recommendations) ? data.recommendations.map(String) : [],
          details: data.details && typeof data.details === 'object' ? (data.details as Record<string, unknown>) : undefined,
          createdAt: toIso(data.createdAt),
        };
      })
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function persistScan(scan: ScanRecord, uid: string): Promise<ScanRecord> {
  const path = 'scans';
  const id = scan.id.startsWith('sample_') ? makeSafeId(scan.module) : scan.id;
  // Compact details object to respect Firestore rule size <= 40 top-level keys and 1MB doc limit
  const safeDetails = scan.details
    ? Object.fromEntries(Object.entries(scan.details).slice(0, 35))
    : undefined;

  const docPayload: Record<string, unknown> = {
    id,
    ownerId: uid,
    module: scan.module,
    targetLabel: truncate(scan.targetLabel, LIMITS.targetLabelMax),
    verdict: truncate(scan.verdict, LIMITS.verdictMax),
    riskScore: clampScore(scan.riskScore),
    confidence: clampScore(scan.confidence),
    severity: scan.severity,
    engineMode: scan.engineMode,
    summary: truncate(scan.summary, LIMITS.summaryMax),
    indicators: sanitizeList(scan.indicators, LIMITS.indicatorsMax, 280),
    recommendations: sanitizeList(scan.recommendations, LIMITS.recommendationsMax, 280),
    createdAt: serverTimestamp(),
  };
  if (safeDetails) {
    docPayload.details = safeDetails;
  }

  try {
    await setDoc(doc(db, path, id), docPayload);
    return { ...scan, id, ownerId: uid, isSample: false };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `${path}/${id}`);
  }
}

export async function removeScan(scanId: string): Promise<void> {
  const path = 'scans';
  try {
    await deleteDoc(doc(db, path, scanId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `${path}/${scanId}`);
  }
}

export async function fetchUserIncidents(uid: string): Promise<Incident[]> {
  const path = 'incidents';
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(80));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id ?? d.id),
          ownerId: String(data.ownerId),
          title: String(data.title ?? ''),
          description: String(data.description ?? ''),
          severity: data.severity as Incident['severity'],
          status: data.status as IncidentStatus,
          riskScore: Number(data.riskScore ?? 0),
          relatedScanIds: Array.isArray(data.relatedScanIds) ? data.relatedScanIds.map(String) : [],
          modules: Array.isArray(data.modules) ? (data.modules as Incident['modules']) : [],
          assignee: data.assignee ? String(data.assignee) : undefined,
          notes: data.notes ? String(data.notes) : undefined,
          createdAt: toIso(data.createdAt),
          updatedAt: toIso(data.updatedAt),
        };
      })
      .sort((a, b) => new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime());
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function persistIncident(incident: Incident, uid: string): Promise<Incident> {
  const path = 'incidents';
  const id = incident.id.startsWith('sample_') ? makeSafeId('inc') : incident.id;
  const payload: Record<string, unknown> = {
    id,
    ownerId: uid,
    title: truncate(incident.title, LIMITS.incidentTitleMax),
    description: truncate(incident.description, LIMITS.incidentDescMax),
    severity: incident.severity,
    status: incident.status,
    riskScore: clampScore(incident.riskScore),
    relatedScanIds: sanitizeList(incident.relatedScanIds, LIMITS.relatedScansMax, 128),
    modules: incident.modules.slice(0, 4),
    assignee: truncate(incident.assignee ?? 'Unassigned', 120),
    notes: truncate(incident.notes ?? '', LIMITS.incidentNotesMax),
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  };

  try {
    await setDoc(doc(db, path, id), payload);
    return { ...incident, id, ownerId: uid, isSample: false };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `${path}/${id}`);
  }
}

export async function updateIncidentFields(
  incidentId: string,
  patch: { status: IncidentStatus; notes: string; assignee: string },
): Promise<void> {
  const path = 'incidents';
  try {
    await updateDoc(doc(db, path, incidentId), {
      status: patch.status,
      notes: truncate(patch.notes, LIMITS.incidentNotesMax),
      assignee: truncate(patch.assignee, 120),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.UPDATE, `${path}/${incidentId}`);
  }
}

export async function removeIncident(incidentId: string): Promise<void> {
  const path = 'incidents';
  try {
    await deleteDoc(doc(db, path, incidentId));
  } catch (err) {
    handleFirestoreError(err, OperationType.DELETE, `${path}/${incidentId}`);
  }
}

export async function fetchUserReports(uid: string): Promise<ThreatReport[]> {
  const path = 'reports';
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(50));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id ?? d.id),
          ownerId: String(data.ownerId),
          title: String(data.title ?? ''),
          reportType: data.reportType as ThreatReport['reportType'],
          contentMarkdown: String(data.contentMarkdown ?? ''),
          scanCount: Number(data.scanCount ?? 0),
          incidentCount: Number(data.incidentCount ?? 0),
          createdAt: toIso(data.createdAt),
        };
      })
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function persistReport(report: ThreatReport, uid: string): Promise<ThreatReport> {
  const path = 'reports';
  const payload = {
    id: report.id,
    ownerId: uid,
    title: truncate(report.title, LIMITS.reportTitleMax),
    reportType: report.reportType,
    contentMarkdown: truncate(report.contentMarkdown, LIMITS.reportBodyMax),
    scanCount: Math.max(0, Math.min(100000, Math.round(report.scanCount))),
    incidentCount: Math.max(0, Math.min(100000, Math.round(report.incidentCount))),
    createdAt: serverTimestamp(),
  };
  try {
    await setDoc(doc(db, path, report.id), payload);
    return { ...report, ownerId: uid };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `${path}/${report.id}`);
  }
}

export async function fetchAuditLogs(uid: string): Promise<AuditLog[]> {
  const path = 'auditLogs';
  try {
    const q = query(collection(db, path), where('ownerId', '==', uid), limit(60));
    const snap = await getDocs(q);
    return snap.docs
      .map((d) => {
        const data = d.data();
        return {
          id: String(data.id ?? d.id),
          ownerId: String(data.ownerId),
          action: String(data.action ?? ''),
          resourceType: String(data.resourceType ?? ''),
          resourceId: data.resourceId ? String(data.resourceId) : undefined,
          summary: String(data.summary ?? ''),
          createdAt: toIso(data.createdAt),
        };
      })
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
  } catch (err) {
    handleFirestoreError(err, OperationType.LIST, path);
  }
}

export async function writeAuditLog(uid: string, action: string, resourceType: string, summary: string, resourceId?: string): Promise<AuditLog> {
  const id = makeSafeId('audlog');
  const path = 'auditLogs';
  const payload: Record<string, unknown> = {
    id,
    ownerId: uid,
    action: truncate(action, 80),
    resourceType: truncate(resourceType, 60),
    summary: truncate(summary, LIMITS.auditSummaryMax),
    createdAt: serverTimestamp(),
  };
  if (resourceId) payload.resourceId = truncate(resourceId, 128);
  try {
    await setDoc(doc(db, path, id), payload);
    return {
      id,
      ownerId: uid,
      action: String(payload.action),
      resourceType: String(payload.resourceType),
      resourceId,
      summary: String(payload.summary),
      createdAt: new Date().toISOString(),
    };
  } catch (err) {
    handleFirestoreError(err, OperationType.CREATE, `${path}/${id}`);
  }
}

export async function fetchAnalystSettings(uid: string): Promise<AnalystSettings> {
  const path = 'settings';
  try {
    const snap = await getDoc(doc(db, path, uid));
    if (snap.exists()) {
      const d = snap.data();
      return {
        ownerId: uid,
        weights: (d.weights as AnalystSettings['weights']) ?? DEFAULT_RISK_WEIGHTS,
        correlationWindowHours: Number(d.correlationWindowHours ?? 72),
        autoIncidentThreshold: Number(d.autoIncidentThreshold ?? 70),
        updatedAt: toIso(d.updatedAt),
      };
    }
  } catch (err) {
    handleFirestoreError(err, OperationType.GET, `${path}/${uid}`);
  }
  return {
    ownerId: uid,
    weights: { ...DEFAULT_RISK_WEIGHTS },
    correlationWindowHours: 72,
    autoIncidentThreshold: 70,
    updatedAt: new Date().toISOString(),
  };
}

export async function saveAnalystSettings(settings: AnalystSettings, uid: string): Promise<void> {
  const path = 'settings';
  try {
    await setDoc(doc(db, path, uid), {
      ownerId: uid,
      weights: {
        phishing: clampScore(settings.weights.phishing),
        deepfake: clampScore(settings.weights.deepfake),
        audio: clampScore(settings.weights.audio),
        network: clampScore(settings.weights.network),
      },
      correlationWindowHours: Math.max(1, Math.min(720, Math.round(settings.correlationWindowHours))),
      autoIncidentThreshold: Math.max(10, Math.min(100, Math.round(settings.autoIncidentThreshold))),
      updatedAt: serverTimestamp(),
    });
  } catch (err) {
    handleFirestoreError(err, OperationType.WRITE, `${path}/${uid}`);
  }
}

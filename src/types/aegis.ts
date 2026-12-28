export type ScanModule = 'phishing' | 'deepfake' | 'audio' | 'network';

export type SeverityLevel = 'Low' | 'Medium' | 'High' | 'Critical';

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed';

export type EngineMode = 'live_heuristic' | 'ml_service';

export type UserRole = 'analyst' | 'senior_analyst' | 'admin';

export type ReportType = 'executive' | 'incident' | 'forensic' | 'compliance';

export type PageRoute =
  | 'dashboard'
  | 'phishing'
  | 'deepfake'
  | 'audio'
  | 'network'
  | 'threat-intel'
  | 'incidents'
  | 'history'
  | 'analytics'
  | 'reports'
  | 'assistant'
  | 'settings';

export interface UserProfile {
  uid: string;
  displayName: string;
  email: string;
  role: UserRole;
  organization?: string;
  createdAt: string;
  updatedAt: string;
}

export interface PhishingFeatureVector {
  urlLength: number;
  domainLength: number;
  subdomainCount: number;
  pathDepth: number;
  dotCount: number;
  hyphenCount: number;
  digitRatio: number;
  hasIpHost: boolean;
  hasAtSymbol: boolean;
  hasPunycode: boolean;
  hasHttps: boolean;
  isShortener: boolean;
  hasDoubleSlashRedirect: boolean;
  domainEntropy: number;
  pathEntropy: number;
  tldRisk: 'low' | 'elevated' | 'high';
  impersonatedBrand?: string;
  brandDistance?: number;
  suspiciousKeywords: string[];
  urgencyScore: number;
  credentialCueScore: number;
  extractedUrlsCount: number;
  riskyAttachments: string[];
  replyToMismatch: boolean;
}

export interface DeepfakeFrameMetric {
  frameIndex: number;
  timestampSec: number;
  elaAnomaly: number;
  highFreqEnergy: number;
  colorCorrAnomaly: number;
  smoothnessAnomaly: number;
  syntheticProb: number;
}

export interface DeepfakeDetails {
  mediaType: 'image' | 'video';
  width: number;
  height: number;
  fileSizeBytes: number;
  mimeType: string;
  elaMean: number;
  elaVariance: number;
  noiseResidualScore: number;
  channelCorrelation: number;
  skinSmoothnessRatio: number;
  metadataFlags: string[];
  frameMetrics: DeepfakeFrameMetric[];
  limitationNote: string;
}

export interface AudioDetails {
  durationSec: number;
  sampleRate: number;
  channels: number;
  zcrMean: number;
  rmsMean: number;
  silenceRatio: number;
  spectralCentroidHz: number;
  spectralRolloffHz: number;
  spectralFlatness: number;
  highFreqCutoffRatio: number;
  pitchStabilityScore: number;
  mfccSummary: number[];
  limitationNote: string;
}

export interface NetworkFlowSummary {
  srcIp: string;
  dstIp: string;
  dstPort: number;
  protocol: string;
  packets: number;
  bytes: number;
  synCount: number;
  ackCount: number;
  durationSec: number;
  anomalyScore: number;
  flags: string[];
}

export interface NetworkDetails {
  sourceFormat: 'csv' | 'pcap';
  totalPackets: number;
  totalFlows: number;
  totalBytes: number;
  suspiciousFlowCount: number;
  protocolCounts: Record<string, number>;
  detectedAttackTypes: string[];
  topSourceIps: Array<{ ip: string; flows: number; bytes: number; anomalyCount: number }>;
  timelineBuckets: Array<{ bucket: string; totalFlows: number; anomalousFlows: number; bytes: number }>;
  flaggedFlows: NetworkFlowSummary[];
}

export interface ScanRecord {
  id: string;
  ownerId: string;
  module: ScanModule;
  targetLabel: string;
  verdict: string;
  riskScore: number;
  confidence: number;
  severity: SeverityLevel;
  engineMode: EngineMode;
  summary: string;
  indicators: string[];
  recommendations: string[];
  details?: Record<string, unknown>;
  createdAt: string;
  isSample?: boolean;
}

export interface Incident {
  id: string;
  ownerId: string;
  title: string;
  description: string;
  severity: SeverityLevel;
  status: IncidentStatus;
  riskScore: number;
  relatedScanIds: string[];
  modules: ScanModule[];
  assignee?: string;
  notes?: string;
  createdAt: string;
  updatedAt: string;
  isSample?: boolean;
}

export interface ThreatReport {
  id: string;
  ownerId: string;
  title: string;
  reportType: ReportType;
  contentMarkdown: string;
  scanCount: number;
  incidentCount: number;
  createdAt: string;
}

export interface AuditLog {
  id: string;
  ownerId: string;
  action: string;
  resourceType: string;
  resourceId?: string;
  summary: string;
  createdAt: string;
}

export interface RiskWeights {
  phishing: number;
  deepfake: number;
  audio: number;
  network: number;
}

export interface AnalystSettings {
  ownerId: string;
  weights: RiskWeights;
  correlationWindowHours: number;
  autoIncidentThreshold: number;
  updatedAt: string;
}

export interface CorrelationCluster {
  clusterKey: string;
  title: string;
  modules: ScanModule[];
  scanIds: string[];
  compositeRisk: number;
  severity: SeverityLevel;
  rationale: string;
}

export interface AssistantMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  modelUsed?: string;
  thinkingSummary?: string;
  structuredFindings?: {
    keyFindings: string[];
    severityAssessment: string;
    mitigations: string[];
    limitations: string[];
  };
  createdAt: string;
  error?: boolean;
}

export interface ModelMeta {
  module: ScanModule;
  liveEngineName: string;
  liveEngineStatus: 'active_heuristic' | 'connected_ml';
  companionArchitecture: string;
  datasets: string[];
  licenseNote: string;
  trainingStatus: string;
  evaluationMetrics: {
    accuracy: string;
    precision: string;
    recall: string;
    f1: string;
    rocAuc: string;
  };
}

export type LiveTrafficSource = 'http_server' | 'host_nic' | 'nic_agent';

export interface HostInterfaceStats {
  iface: string;
  rxBytes: number;
  rxPackets: number;
  rxErrors: number;
  rxDrops: number;
  txBytes: number;
  txPackets: number;
  txErrors: number;
  txDrops: number;
  rxBytesPerSec: number;
  txBytesPerSec: number;
  rxPacketsPerSec: number;
  txPacketsPerSec: number;
}

export interface HostSocketSummary {
  key: string;
  protocol: 'TCP' | 'UDP';
  state: string;
  localPort: number;
  remoteIpMasked: string;
  remotePort: number;
  flagged: boolean;
  anomalyFlags: string[];
}

export interface HostNetworkTelemetry {
  available: boolean;
  rawCaptureSupported: boolean;
  captureMode: 'proc_net' | 'unavailable';
  capturedAt: string;
  interfaces: HostInterfaceStats[];
  activeSockets: HostSocketSummary[];
  stateCounts: Record<string, number>;
  totalRxBytesPerSec: number;
  totalTxBytesPerSec: number;
  totalPacketsPerSec: number;
}

export interface LiveTrafficEvent {
  id: string;
  timestamp: string;
  source: LiveTrafficSource;
  method: string;
  path: string;
  protocol: string;
  statusCode: number;
  latencyMs: number;
  bytes: number;
  clientIpMasked: string;
  userAgentFamily: string;
  dstPort?: number;
  anomalyScore: number;
  severity: SeverityLevel;
  flags: string[];
}

export interface LiveMonitorSummary {
  totalEvents: number;
  flaggedEvents: number;
  avgLatencyMs: number;
  totalBytes: number;
  requestsPerMinute: number;
  riskScore: number;
  severity: SeverityLevel;
  detectedPatterns: string[];
  httpCount: number;
  hostNicCount: number;
  nicAgentCount: number;
  statusCounts: { ok: number; clientError: number; serverError: number };
  timelineBuckets: Array<{ bucket: string; total: number; flagged: number }>;
}

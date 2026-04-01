export type MonitorMode = 'demo' | 'live';
export type ThemeMode = 'dark' | 'light';
export type DiscoverySource = 'ARP' | 'mDNS' | 'SSDP' | 'Gateway' | 'Demo';

export type DeviceClass =
  | 'router'
  | 'switch'
  | 'wifi-access-point'
  | 'pc'
  | 'laptop'
  | 'phone'
  | 'tablet'
  | 'tv'
  | 'streaming-device'
  | 'game-console'
  | 'printer'
  | 'camera'
  | 'smart-home'
  | 'nas-server'
  | 'speaker'
  | 'iot-bulb'
  | 'unknown';

export type PageId =
  | 'overview'
  | 'devices'
  | 'traffic'
  | 'topology'
  | 'vulnerabilities'
  | 'speed-tests'
  | 'alerts'
  | 'history'
  | 'settings';

export interface InterfaceInfo {
  id: string;
  name: string;
  friendlyName: string;
  description: string;
  macAddress: string;
  ipv4: string[];
  ipv6: string[];
  dnsServers: string[];
  gateway?: string;
  subnetMask?: string;
  linkSpeedMbps?: number;
  wifiSsid?: string;
  isWireless: boolean;
  isLoopback: boolean;
  supportsCapture: boolean;
  captureReadiness: 'ready' | 'driver-missing' | 'permission-needed' | 'unsupported';
}

export interface HeuristicEvidence {
  source: 'mac-oui' | 'hostname' | 'mdns' | 'ssdp' | 'traffic-pattern' | 'dhcp' | 'ttl' | 'manual';
  detail: string;
}

export interface DeviceRecord {
  id: string;
  displayName: string;
  hostname?: string;
  ipAddress: string;
  macAddress: string;
  vendor: string;
  deviceClass: DeviceClass;
  confidence: number;
  confidenceLabel: 'low' | 'medium' | 'high';
  confidenceReasons: HeuristicEvidence[];
  connectionTypeGuess: 'wired' | 'wireless' | 'virtual' | 'unknown';
  iconKey: DeviceClass;
  lastSeenIso: string;
  firstSeenIso: string;
  currentDownloadMbps: number;
  currentUploadMbps: number;
  dailyUsageGb: number;
  tags: string[];
  notes?: string;
  active: boolean;
  upstreamId?: string;
  inferred: boolean;
  discoverySources: DiscoverySource[];
}

export interface TimelinePoint {
  label: string;
  uploadMbps: number;
  downloadMbps: number;
  internetMbps: number;
  localMbps: number;
}

export interface ProtocolUsage {
  protocol: string;
  value: number;
  displayColor: string;
}

export interface SpeedTestRecord {
  id: string;
  provider: string;
  timestampIso: string;
  downloadMbps: number;
  uploadMbps: number;
  latencyMs: number;
  jitterMs: number;
  packetLossPct: number;
}

export interface AlertRecord {
  id: string;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  reason: string;
  recommendedAction: string;
  timestampIso: string;
  deviceId?: string;
  category:
    | 'discovery'
    | 'traffic'
    | 'router'
    | 'wifi'
    | 'speedtest'
    | 'configuration'
    | 'behavior';
}

export interface InsightRecord {
  id: string;
  title: string;
  description: string;
  impact: 'low' | 'medium' | 'high';
  confidence: number;
}

export interface TopologyNode {
  id: string;
  label: string;
  nodeType: 'internet' | 'gateway' | 'switch' | 'ap' | 'device';
  inferred: boolean;
  health: 'healthy' | 'busy' | 'warning';
}

export interface TopologyEdge {
  id: string;
  source: string;
  target: string;
  relationship: 'uplink' | 'wireless' | 'wired' | 'inferred';
  inferred: boolean;
}

export interface CaptureStatus {
  npcapInstalled: boolean;
  canCapture: boolean;
  demoModeReason?: string;
  routerFlowConfigured: boolean;
  ntopngConnected: boolean;
  ntopngState: 'connected' | 'connecting' | 'disconnected' | 'error' | string;
  ntopngMessage: string;
  message: string;
}

export interface NtopngConfigInput {
  enabled: boolean;
  baseUrl: string;
  username: string;
  password: string;
  selectedIfid?: string;
  pollingIntervalSeconds: number;
  verifyTls: boolean;
}

export interface NtopngInterfaceSummary {
  ifid: string;
  name: string;
}

export interface NtopngStatus {
  configured: boolean;
  connected: boolean;
  state: string;
  message: string;
  selectedIfid?: string;
  pollingIntervalSeconds: number;
  lastPollIso?: string;
}

export interface DashboardSnapshot {
  monitorMode: MonitorMode;
  inventoryMode: MonitorMode;
  generatedAtIso: string;
  discoveryLastScanIso: string;
  discoveryWarnings: string[];
  activeDevices: number;
  internetUsageNowMbps: number;
  topTalkerId: string;
  busiestProtocol: string;
  alertsToday: number;
  trafficHistory: TimelinePoint[];
  protocolShare: ProtocolUsage[];
  speedTests: SpeedTestRecord[];
  alerts: AlertRecord[];
  insights: InsightRecord[];
  devices: DeviceRecord[];
  interfaces: InterfaceInfo[];
  topologyNodes: TopologyNode[];
  topologyEdges: TopologyEdge[];
}

export interface AppBootstrap {
  snapshot: DashboardSnapshot;
  captureStatus: CaptureStatus;
}

export interface ActiveScanTarget {
  deviceId: string;
  displayName: string;
  ipAddress: string;
  discoverySources: DiscoverySource[];
}

export type ActiveScanProfile = 'quick' | 'balanced' | 'deep';

export interface ActiveScanOptions {
  profile: ActiveScanProfile;
  maxTargets: number;
}

export interface OpenPortFinding {
  port: number;
  serviceHint: string;
  productHint?: string;
  versionHint?: string;
  advisories: SecurityAdvisory[];
}

export interface SecurityAdvisory {
  id: string;
  title: string;
  severity: 'info' | 'warning' | 'high' | 'critical' | string;
  summary: string;
  remediation: string;
  references: string[];
}

export interface ActiveScanDeviceResult {
  deviceId: string;
  displayName: string;
  ipAddress: string;
  openPorts: OpenPortFinding[];
  reachable: boolean;
  warning?: string;
  scannedAtIso: string;
}

export interface ActiveScanReport {
  scannedAtIso: string;
  profile: ActiveScanProfile;
  requestedTargets: number;
  scannedTargets: number;
  warnings: string[];
  devices: ActiveScanDeviceResult[];
}

export type ExportSeverity = 'info' | 'warning' | 'high' | 'critical';

export interface ScanHistorySummary {
  id: string;
  scannedAtIso: string;
  profile: string;
  requestedTargets: number;
  scannedTargets: number;
  hostsReachable: number;
  advisoryCountCritical: number;
  advisoryCountHigh: number;
  advisoryCountWarning: number;
  advisoryCountInfo: number;
  /** Display names of the top affected hosts (up to 5) */
  topAffectedHosts: string[];
}

export interface ScanHistoryEntry {
  summary: ScanHistorySummary;
  report: ActiveScanReport;
}

export interface RuleReloadResult {
  success: boolean;
  usedFallback: boolean;
  message: string;
  activeRuleCount: number;
  sourcePath?: string;
}

export interface RuleValidationReport {
  valid: boolean;
  totalRules: number;
  enabledRules: number;
  disabledRules: number;
  duplicateIds: string[];
  errors: string[];
  warnings: string[];
}

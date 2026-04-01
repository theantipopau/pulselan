use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MonitorMode {
    Demo,
    Live,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfidenceLabel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeviceClass {
    Router,
    Switch,
    WifiAccessPoint,
    Pc,
    Laptop,
    Phone,
    Tablet,
    Tv,
    StreamingDevice,
    GameConsole,
    Printer,
    Camera,
    SmartHome,
    NasServer,
    Speaker,
    IotBulb,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceInfo {
    pub id: String,
    pub name: String,
    pub friendly_name: String,
    pub description: String,
    pub mac_address: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub dns_servers: Vec<String>,
    pub gateway: Option<String>,
    pub subnet_mask: Option<String>,
    pub link_speed_mbps: Option<u32>,
    pub wifi_ssid: Option<String>,
    pub is_wireless: bool,
    pub is_loopback: bool,
    pub supports_capture: bool,
    pub capture_readiness: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeuristicEvidence {
    pub source: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub id: String,
    pub display_name: String,
    pub hostname: Option<String>,
    pub ip_address: String,
    pub mac_address: String,
    pub vendor: String,
    pub device_class: DeviceClass,
    pub confidence: u8,
    pub confidence_label: ConfidenceLabel,
    pub confidence_reasons: Vec<HeuristicEvidence>,
    pub connection_type_guess: String,
    pub icon_key: String,
    pub last_seen_iso: String,
    pub first_seen_iso: String,
    pub current_download_mbps: f32,
    pub current_upload_mbps: f32,
    pub daily_usage_gb: f32,
    pub tags: Vec<String>,
    pub notes: Option<String>,
    pub active: bool,
    pub upstream_id: Option<String>,
    pub inferred: bool,
    pub discovery_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelinePoint {
    pub label: String,
    pub upload_mbps: f32,
    pub download_mbps: f32,
    pub internet_mbps: f32,
    pub local_mbps: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolUsage {
    pub protocol: String,
    pub value: u32,
    pub display_color: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestRecord {
    pub id: String,
    pub provider: String,
    pub timestamp_iso: String,
    pub download_mbps: f32,
    pub upload_mbps: f32,
    pub latency_ms: f32,
    pub jitter_ms: f32,
    pub packet_loss_pct: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlertRecord {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub reason: String,
    pub recommended_action: String,
    pub timestamp_iso: String,
    pub device_id: Option<String>,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InsightRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    pub impact: String,
    pub confidence: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub node_type: String,
    pub inferred: bool,
    pub health: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TopologyEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relationship: String,
    pub inferred: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatus {
    pub npcap_installed: bool,
    pub can_capture: bool,
    pub demo_mode_reason: Option<String>,
    pub router_flow_configured: bool,
    pub ntopng_connected: bool,
    pub ntopng_state: String,
    pub ntopng_message: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardSnapshot {
    pub monitor_mode: MonitorMode,
    pub inventory_mode: MonitorMode,
    pub generated_at_iso: String,
    pub discovery_last_scan_iso: String,
    pub discovery_warnings: Vec<String>,
    pub active_devices: usize,
    pub internet_usage_now_mbps: f32,
    pub top_talker_id: String,
    pub busiest_protocol: String,
    pub alerts_today: usize,
    pub traffic_history: Vec<TimelinePoint>,
    pub protocol_share: Vec<ProtocolUsage>,
    pub speed_tests: Vec<SpeedTestRecord>,
    pub alerts: Vec<AlertRecord>,
    pub insights: Vec<InsightRecord>,
    pub devices: Vec<DeviceRecord>,
    pub interfaces: Vec<InterfaceInfo>,
    pub topology_nodes: Vec<TopologyNode>,
    pub topology_edges: Vec<TopologyEdge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppBootstrap {
    pub snapshot: DashboardSnapshot,
    pub capture_status: CaptureStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScanTarget {
    pub device_id: String,
    pub display_name: String,
    pub ip_address: String,
    pub discovery_sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActiveScanProfile {
    Quick,
    Balanced,
    Deep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScanOptions {
    pub profile: ActiveScanProfile,
    pub max_targets: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenPortFinding {
    pub port: u16,
    pub service_hint: String,
    pub product_hint: Option<String>,
    pub version_hint: Option<String>,
    pub advisories: Vec<SecurityAdvisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityAdvisory {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub summary: String,
    pub remediation: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScanDeviceResult {
    pub device_id: String,
    pub display_name: String,
    pub ip_address: String,
    pub open_ports: Vec<OpenPortFinding>,
    pub reachable: bool,
    pub warning: Option<String>,
    pub scanned_at_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActiveScanReport {
    pub scanned_at_iso: String,
    pub profile: ActiveScanProfile,
    pub requested_targets: usize,
    pub scanned_targets: usize,
    pub warnings: Vec<String>,
    pub devices: Vec<ActiveScanDeviceResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistorySummary {
    pub id: String,
    pub scanned_at_iso: String,
    pub profile: String,
    pub requested_targets: usize,
    pub scanned_targets: usize,
    pub hosts_reachable: usize,
    pub advisory_count_critical: usize,
    pub advisory_count_high: usize,
    pub advisory_count_warning: usize,
    pub advisory_count_info: usize,
    /// Display names of the top affected hosts (up to 5)
    pub top_affected_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryEntry {
    pub summary: ScanHistorySummary,
    pub report: ActiveScanReport,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleReloadResult {
    pub success: bool,
    pub used_fallback: bool,
    pub message: String,
    pub active_rule_count: usize,
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleValidationReport {
    pub valid: bool,
    pub total_rules: usize,
    pub enabled_rules: usize,
    pub disabled_rules: usize,
    pub duplicate_ids: Vec<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngConfigInput {
    pub enabled: bool,
    pub base_url: String,
    pub username: String,
    pub password: String,
    pub selected_ifid: Option<String>,
    pub polling_interval_seconds: u64,
    pub verify_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngInterfaceSummary {
    pub ifid: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngStatus {
    pub configured: bool,
    pub connected: bool,
    pub state: String,
    pub message: String,
    pub selected_ifid: Option<String>,
    pub polling_interval_seconds: u64,
    pub last_poll_iso: Option<String>,
}

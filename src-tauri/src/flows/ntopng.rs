use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use reqwest::StatusCode;
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::AppHandle;
use tauri::Emitter;

use crate::models::{
    AlertRecord, CaptureStatus, DashboardSnapshot, DeviceRecord, NtopngConfigInput,
    NtopngInterfaceSummary, NtopngStatus, ProtocolUsage, TimelinePoint,
};

const NTOPNG_STATUS_EVENT: &str = "ntopng://status";
const DEFAULT_POLL_SECS: u64 = 5;

#[derive(Debug, Clone)]
struct NtopngRuntimeConfig {
    enabled: bool,
    base_url: String,
    username: String,
    password: String,
    selected_ifid: Option<String>,
    polling_interval_seconds: u64,
    verify_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngHostSample {
    pub ip_address: String,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub tx_mbps: f32,
    pub rx_mbps: f32,
    pub last_seen_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngTalkerSample {
    pub ip_address: String,
    pub bytes: u64,
    pub throughput_mbps: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngFlowSample {
    pub source_ip: String,
    pub destination_ip: String,
    pub protocol: String,
    pub bytes: u64,
    pub packets: u64,
    pub first_seen_iso: String,
    pub last_seen_iso: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngAlertSample {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub timestamp_iso: String,
    pub host_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngSnapshot {
    pub generated_at_iso: String,
    pub ifid: String,
    pub hosts: Vec<NtopngHostSample>,
    pub top_talkers: Vec<NtopngTalkerSample>,
    pub flows: Vec<NtopngFlowSample>,
    pub alerts: Vec<NtopngAlertSample>,
}

#[derive(Debug, Clone)]
struct NtopngRuntime {
    config: Option<NtopngRuntimeConfig>,
    status: NtopngStatus,
    last_snapshot: Option<NtopngSnapshot>,
}

static NTOPNG_RUNTIME: OnceLock<Arc<Mutex<NtopngRuntime>>> = OnceLock::new();

fn runtime() -> Arc<Mutex<NtopngRuntime>> {
    NTOPNG_RUNTIME
        .get_or_init(|| {
            Arc::new(Mutex::new(NtopngRuntime {
                config: None,
                status: default_status(),
                last_snapshot: None,
            }))
        })
        .clone()
}

pub fn default_status() -> NtopngStatus {
    NtopngStatus {
        configured: false,
        connected: false,
        state: "disconnected".to_string(),
        message: "ntopng is not configured.".to_string(),
        selected_ifid: None,
        polling_interval_seconds: DEFAULT_POLL_SECS,
        last_poll_iso: None,
    }
}

fn normalize_base_url(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_string()
}

fn interval_clamped(seconds: u64) -> u64 {
    seconds.clamp(5, 10)
}

fn config_from_input(input: NtopngConfigInput) -> NtopngRuntimeConfig {
    NtopngRuntimeConfig {
        enabled: input.enabled,
        base_url: normalize_base_url(&input.base_url),
        username: input.username.trim().to_string(),
        password: input.password,
        selected_ifid: input.selected_ifid.and_then(|value| {
            let trimmed = value.trim().to_string();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            }
        }),
        polling_interval_seconds: interval_clamped(input.polling_interval_seconds),
        verify_tls: input.verify_tls,
    }
}

fn build_client(config: &NtopngRuntimeConfig) -> Result<Client, String> {
    reqwest::blocking::ClientBuilder::new()
        .danger_accept_invalid_certs(!config.verify_tls)
        .timeout(Duration::from_secs(8))
        .build()
        .map_err(|error| format!("Failed to build ntopng client: {error}"))
}

fn request_json(
    client: &Client,
    config: &NtopngRuntimeConfig,
    endpoint: &str,
    query: &[(&str, String)],
) -> Result<Value, String> {
    let url = format!("{}/lua/rest/v2/{}", config.base_url, endpoint.trim_start_matches('/'));
    let response = client
        .get(url)
        .basic_auth(&config.username, Some(&config.password))
        .query(query)
        .send()
        .map_err(|error| format!("ntopng network error: {error}"))?;

    let status = response.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return Err("ntopng authentication failed. Verify username/password.".to_string());
    }
    if !status.is_success() {
        return Err(format!("ntopng responded with HTTP status {}.", status));
    }

    let body = response
        .text()
        .map_err(|error| format!("Failed reading ntopng response: {error}"))?;
    if body.trim().is_empty() {
        return Ok(Value::Array(Vec::new()));
    }

    serde_json::from_str::<Value>(&body)
        .map_err(|error| format!("Invalid ntopng JSON payload: {error}"))
}

fn extract_array<'a>(value: &'a Value, keys: &[&str]) -> Vec<&'a Value> {
    if let Some(array) = value.as_array() {
        return array.iter().collect();
    }

    for key in keys {
        if let Some(array) = value.get(*key).and_then(Value::as_array) {
            return array.iter().collect();
        }
    }

    if let Some(rsp) = value.get("rsp") {
        for key in keys {
            if let Some(array) = rsp.get(*key).and_then(Value::as_array) {
                return array.iter().collect();
            }
        }
        if let Some(array) = rsp.as_array() {
            return array.iter().collect();
        }
    }

    Vec::new()
}

fn str_field(item: &Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| item.get(*key).and_then(Value::as_str))
        .map(ToString::to_string)
}

fn u64_field(item: &Value, keys: &[&str]) -> u64 {
    for key in keys {
        if let Some(value) = item.get(*key) {
            if let Some(parsed) = value.as_u64() {
                return parsed;
            }
            if let Some(text) = value.as_str() {
                if let Ok(parsed) = text.parse::<u64>() {
                    return parsed;
                }
            }
        }
    }
    0
}

fn f32_field(item: &Value, keys: &[&str]) -> f32 {
    for key in keys {
        if let Some(value) = item.get(*key) {
            if let Some(parsed) = value.as_f64() {
                return parsed as f32;
            }
            if let Some(parsed) = value.as_u64() {
                return parsed as f32;
            }
            if let Some(text) = value.as_str() {
                if let Ok(parsed) = text.parse::<f32>() {
                    return parsed;
                }
            }
        }
    }
    0.0
}

pub fn test_connection_with_config(config: &NtopngConfigInput) -> Result<NtopngStatus, String> {
    let runtime_config = config_from_input(config.clone());
    if runtime_config.base_url.is_empty() {
        return Err("ntopng base URL is required.".to_string());
    }
    if runtime_config.username.is_empty() {
        return Err("ntopng username is required.".to_string());
    }

    let client = build_client(&runtime_config)?;
    let interfaces = get_interfaces(&client, &runtime_config)?;
    Ok(NtopngStatus {
        configured: true,
        connected: true,
        state: "connected".to_string(),
        message: format!(
            "Connected to ntopng. {} interface(s) visible.",
            interfaces.len()
        ),
        selected_ifid: runtime_config
            .selected_ifid
            .clone()
            .or_else(|| interfaces.first().map(|item| item.ifid.clone())),
        polling_interval_seconds: runtime_config.polling_interval_seconds,
        last_poll_iso: Some(Utc::now().to_rfc3339()),
    })
}

pub fn save_config(config: NtopngConfigInput) -> Result<NtopngStatus, String> {
    let runtime_config = config_from_input(config);
    let runtime = runtime();
    let mut guard = runtime
        .lock()
        .map_err(|_| "ntopng runtime lock poisoned".to_string())?;

    if !runtime_config.enabled {
        guard.config = Some(runtime_config);
        guard.last_snapshot = None;
        guard.status = NtopngStatus {
            configured: true,
            connected: false,
            state: "disconnected".to_string(),
            message: "ntopng integration disabled by user.".to_string(),
            selected_ifid: None,
            polling_interval_seconds: DEFAULT_POLL_SECS,
            last_poll_iso: None,
        };
        return Ok(guard.status.clone());
    }

    if runtime_config.base_url.is_empty() {
        return Err("ntopng base URL is required when integration is enabled.".to_string());
    }
    if runtime_config.username.is_empty() {
        return Err("ntopng username is required when integration is enabled.".to_string());
    }

    guard.status = NtopngStatus {
        configured: true,
        connected: false,
        state: "connecting".to_string(),
        message: "ntopng configuration saved. Polling will begin shortly.".to_string(),
        selected_ifid: runtime_config.selected_ifid.clone(),
        polling_interval_seconds: runtime_config.polling_interval_seconds,
        last_poll_iso: guard.status.last_poll_iso.clone(),
    };
    guard.config = Some(runtime_config);
    Ok(guard.status.clone())
}

pub fn list_interfaces() -> Result<Vec<NtopngInterfaceSummary>, String> {
    let runtime = runtime();
    let guard = runtime
        .lock()
        .map_err(|_| "ntopng runtime lock poisoned".to_string())?;
    let Some(config) = &guard.config else {
        return Err("ntopng is not configured yet.".to_string());
    };
    let client = build_client(config)?;
    get_interfaces(&client, config)
}

pub fn current_status() -> NtopngStatus {
    let runtime = runtime();
    let result = match runtime.lock() {
        Ok(guard) => guard.status.clone(),
        Err(_) => default_status(),
    };
    result
}

pub fn start_background_poller(app: AppHandle) {
    let app_handle = app.clone();
    thread::spawn(move || loop {
        let (config, previous_status) = {
            let runtime = runtime();
            let lock_result = runtime.lock();
            match lock_result {
                Ok(guard) => (guard.config.clone(), guard.status.clone()),
                Err(_) => {
                    thread::sleep(Duration::from_secs(DEFAULT_POLL_SECS));
                    continue;
                }
            }
        };

        let Some(config) = config else {
            thread::sleep(Duration::from_secs(DEFAULT_POLL_SECS));
            continue;
        };

        let sleep_seconds = interval_clamped(config.polling_interval_seconds);
        if !config.enabled {
            thread::sleep(Duration::from_secs(sleep_seconds));
            continue;
        }

        let mut next_status = previous_status;

        match poll_once(&config) {
            Ok(snapshot) => {
                next_status.configured = true;
                next_status.connected = true;
                next_status.state = "connected".to_string();
                next_status.message = format!(
                    "ntopng polling active ({} host(s), {} flow(s)).",
                    snapshot.hosts.len(),
                    snapshot.flows.len()
                );
                next_status.selected_ifid = Some(snapshot.ifid.clone());
                next_status.polling_interval_seconds = sleep_seconds;
                next_status.last_poll_iso = Some(snapshot.generated_at_iso.clone());

                let runtime = runtime();
                match runtime.lock() {
                    Ok(mut guard) => {
                        guard.last_snapshot = Some(snapshot);
                        guard.status = next_status.clone();
                    }
                    Err(_) => {}
                };
            }
            Err(error) => {
                eprintln!("PulseLAN ntopng poll warning: {error}");
                next_status.configured = true;
                next_status.connected = false;
                next_status.state = "error".to_string();
                next_status.message = error;
                next_status.polling_interval_seconds = sleep_seconds;
                let runtime = runtime();
                match runtime.lock() {
                    Ok(mut guard) => {
                        guard.status = next_status.clone();
                    }
                    Err(_) => {}
                };
            }
        }

        let _ = app_handle.emit(NTOPNG_STATUS_EVENT, &next_status);
        thread::sleep(Duration::from_secs(sleep_seconds));
    });
}

fn poll_once(config: &NtopngRuntimeConfig) -> Result<NtopngSnapshot, String> {
    let client = build_client(config)?;
    let interfaces = get_interfaces(&client, config)?;
    let chosen_ifid = config
        .selected_ifid
        .clone()
        .or_else(|| interfaces.first().map(|item| item.ifid.clone()))
        .ok_or_else(|| "ntopng returned no interfaces to poll.".to_string())?;

    let hosts = get_hosts(&client, config, &chosen_ifid)?;
    let talkers = get_top_talkers(&client, config, &chosen_ifid)?;
    let flows = get_flows(&client, config, &chosen_ifid)?;
    let alerts = get_alerts(&client, config)?;

    Ok(NtopngSnapshot {
        generated_at_iso: Utc::now().to_rfc3339(),
        ifid: chosen_ifid,
        hosts,
        top_talkers: talkers,
        flows,
        alerts,
    })
}

pub fn apply_overlay(snapshot: &mut DashboardSnapshot, capture_status: &mut CaptureStatus) {
    let runtime = runtime();
    let (status, cached) = match runtime.lock() {
        Ok(guard) => (guard.status.clone(), guard.last_snapshot.clone()),
        Err(_) => (default_status(), None),
    };

    capture_status.ntopng_connected = status.connected;
    capture_status.ntopng_state = status.state.clone();
    capture_status.ntopng_message = status.message.clone();

    let Some(cached) = cached else {
        return;
    };

    if !status.connected {
        return;
    }

    apply_host_traffic(snapshot, &cached.hosts, &cached.top_talkers);
    apply_timeline(snapshot, &cached.hosts, &cached.top_talkers);
    apply_busiest_protocol(snapshot, &cached.flows);
    apply_alerts(snapshot, &cached.alerts);
}

fn apply_host_traffic(
    snapshot: &mut DashboardSnapshot,
    hosts: &[NtopngHostSample],
    talkers: &[NtopngTalkerSample],
) {
    for device in &mut snapshot.devices {
        if let Some(host) = find_host_for_device(hosts, device) {
            device.current_upload_mbps = host.tx_mbps;
            device.current_download_mbps = host.rx_mbps;
        }

        if let Some(talker) = talkers.iter().find(|item| item.ip_address == device.ip_address) {
            if (device.current_download_mbps + device.current_upload_mbps) <= 0.0 {
                device.current_download_mbps = talker.throughput_mbps;
            }
        }
    }

    if let Some(top) = snapshot
        .devices
        .iter()
        .max_by(|a, b| {
            (a.current_download_mbps + a.current_upload_mbps)
                .partial_cmp(&(b.current_download_mbps + b.current_upload_mbps))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    {
        snapshot.top_talker_id = top.id.clone();
    }
}

fn find_host_for_device<'a>(hosts: &'a [NtopngHostSample], device: &DeviceRecord) -> Option<&'a NtopngHostSample> {
    if let Some(by_ip) = hosts.iter().find(|host| host.ip_address == device.ip_address) {
        return Some(by_ip);
    }

    hosts.iter().find(|host| {
        host.mac_address
            .as_ref()
            .is_some_and(|mac| mac.eq_ignore_ascii_case(&device.mac_address))
    })
}

fn apply_timeline(
    snapshot: &mut DashboardSnapshot,
    hosts: &[NtopngHostSample],
    talkers: &[NtopngTalkerSample],
) {
    let host_upload: f32 = hosts.iter().map(|host| host.tx_mbps).sum();
    let host_download: f32 = hosts.iter().map(|host| host.rx_mbps).sum();
    let talker_total: f32 = talkers.iter().map(|item| item.throughput_mbps).sum();

    let upload = if host_upload > 0.0 {
        host_upload
    } else {
        talker_total * 0.35
    };
    let download = if host_download > 0.0 {
        host_download
    } else {
        talker_total * 0.65
    };

    let next_point = TimelinePoint {
        label: "Now (ntopng)".to_string(),
        upload_mbps: upload,
        download_mbps: download,
        internet_mbps: upload + download,
        local_mbps: 0.0,
    };

    if let Some(last) = snapshot.traffic_history.last_mut() {
        *last = next_point;
    } else {
        snapshot.traffic_history.push(next_point);
    }

    snapshot.internet_usage_now_mbps = upload + download;
}

fn apply_busiest_protocol(snapshot: &mut DashboardSnapshot, flows: &[NtopngFlowSample]) {
    let mut counts = std::collections::BTreeMap::<String, u32>::new();
    for flow in flows {
        *counts.entry(flow.protocol.to_uppercase()).or_insert(0) += 1;
    }

    if let Some((protocol, _)) = counts.iter().max_by_key(|(_, count)| *count) {
        snapshot.busiest_protocol = protocol.clone();
    }

    if !counts.is_empty() {
        let total: u32 = counts.values().sum();
        let colors = ["#0ea5e9", "#22c55e", "#f97316", "#a855f7", "#facc15", "#64748b"];
        snapshot.protocol_share = counts
            .into_iter()
            .enumerate()
            .map(|(index, (protocol, count))| ProtocolUsage {
                protocol,
                value: if total > 0 { ((count as f32 / total as f32) * 100.0).round() as u32 } else { 0 },
                display_color: colors[index % colors.len()].to_string(),
            })
            .collect();
    }
}

fn apply_alerts(snapshot: &mut DashboardSnapshot, alerts: &[NtopngAlertSample]) {
    let mapped: Vec<AlertRecord> = alerts
        .iter()
        .take(10)
        .map(|alert| AlertRecord {
            id: format!("ntopng-{}", alert.id),
            severity: normalize_alert_severity(&alert.severity),
            title: alert.title.clone(),
            reason: alert.message.clone(),
            recommended_action: "Review ntopng details and validate host policy for this traffic pattern.".to_string(),
            timestamp_iso: alert.timestamp_iso.clone(),
            device_id: None,
            category: "behavior".to_string(),
        })
        .collect();

    if !mapped.is_empty() {
        snapshot.alerts = mapped;
        snapshot.alerts_today = snapshot.alerts.len();
    }
}

fn normalize_alert_severity(value: &str) -> String {
    let normalized = value.to_lowercase();
    if normalized.contains("critical") || normalized.contains("error") || normalized.contains("high") {
        return "critical".to_string();
    }
    if normalized.contains("warn") || normalized.contains("medium") {
        return "warning".to_string();
    }
    "info".to_string()
}

fn get_interfaces(
    client: &Client,
    config: &NtopngRuntimeConfig,
) -> Result<Vec<NtopngInterfaceSummary>, String> {
    let payload = request_json(client, config, "get/ntopng/interfaces.lua", &[])?;
    let items = extract_array(&payload, &["interfaces", "data", "results"]);

    let mut interfaces = Vec::new();
    for item in items {
        let ifid = str_field(item, &["ifid", "id"]).unwrap_or_default();
        if ifid.is_empty() {
            continue;
        }
        let name = str_field(item, &["name", "ifname", "label"]).unwrap_or_else(|| format!("Interface {ifid}"));
        interfaces.push(NtopngInterfaceSummary { ifid, name });
    }

    if interfaces.is_empty() {
        return Err("ntopng returned no interfaces.".to_string());
    }

    Ok(interfaces)
}

fn get_hosts(
    client: &Client,
    config: &NtopngRuntimeConfig,
    ifid: &str,
) -> Result<Vec<NtopngHostSample>, String> {
    let payload = request_json(
        client,
        config,
        "get/host/active.lua",
        &[("ifid", ifid.to_string())],
    )?;
    let items = extract_array(&payload, &["hosts", "data", "results"]);

    let now = Utc::now().to_rfc3339();
    let hosts = items
        .into_iter()
        .filter_map(|item| {
            let ip_address = str_field(item, &["ip", "ip_address", "host"]).unwrap_or_default();
            if ip_address.is_empty() {
                return None;
            }
            Some(NtopngHostSample {
                ip_address,
                mac_address: str_field(item, &["mac", "mac_address"]),
                hostname: str_field(item, &["name", "hostname", "host_name"]),
                vendor: str_field(item, &["vendor", "manufacturer"]),
                bytes_sent: u64_field(item, &["bytes.sent", "bytes_sent", "sent_bytes", "bytesSent"]),
                bytes_received: u64_field(item, &["bytes.rcvd", "bytes_received", "recv_bytes", "bytesReceived"]),
                tx_mbps: f32_field(item, &["throughput_bps_sent", "tx_mbps", "sent_mbps"]),
                rx_mbps: f32_field(item, &["throughput_bps_rcvd", "rx_mbps", "recv_mbps"]),
                last_seen_iso: str_field(item, &["last_seen", "lastSeen", "seen"]).unwrap_or_else(|| now.clone()),
            })
        })
        .collect();

    Ok(hosts)
}

fn get_top_talkers(
    client: &Client,
    config: &NtopngRuntimeConfig,
    ifid: &str,
) -> Result<Vec<NtopngTalkerSample>, String> {
    let payload = request_json(
        client,
        config,
        "get/host/top_talkers.lua",
        &[("ifid", ifid.to_string())],
    )?;
    let items = extract_array(&payload, &["talkers", "hosts", "data", "results"]);

    Ok(items
        .into_iter()
        .filter_map(|item| {
            let ip_address = str_field(item, &["ip", "ip_address", "host"]).unwrap_or_default();
            if ip_address.is_empty() {
                return None;
            }
            Some(NtopngTalkerSample {
                ip_address,
                bytes: u64_field(item, &["bytes", "total_bytes", "traffic_bytes"]),
                throughput_mbps: f32_field(item, &["throughput_mbps", "throughput", "mbps"]),
            })
        })
        .collect())
}

fn get_flows(
    client: &Client,
    config: &NtopngRuntimeConfig,
    ifid: &str,
) -> Result<Vec<NtopngFlowSample>, String> {
    let payload = request_json(
        client,
        config,
        "get/flow/active.lua",
        &[("ifid", ifid.to_string())],
    )?;
    let items = extract_array(&payload, &["flows", "data", "results"]);
    let now = Utc::now().to_rfc3339();

    Ok(items
        .into_iter()
        .filter_map(|item| {
            let source_ip = str_field(item, &["cli_ip", "src_ip", "source_ip"]).unwrap_or_default();
            let destination_ip = str_field(item, &["srv_ip", "dst_ip", "destination_ip"]).unwrap_or_default();
            if source_ip.is_empty() || destination_ip.is_empty() {
                return None;
            }
            Some(NtopngFlowSample {
                source_ip,
                destination_ip,
                protocol: str_field(item, &["proto", "protocol", "l7_proto"]).unwrap_or_else(|| "unknown".to_string()),
                bytes: u64_field(item, &["bytes", "total_bytes", "flow_bytes"]),
                packets: u64_field(item, &["packets", "total_packets"]),
                first_seen_iso: str_field(item, &["first_seen", "firstSeen"]).unwrap_or_else(|| now.clone()),
                last_seen_iso: str_field(item, &["last_seen", "lastSeen"]).unwrap_or_else(|| now.clone()),
            })
        })
        .collect())
}

fn get_alerts(
    client: &Client,
    config: &NtopngRuntimeConfig,
) -> Result<Vec<NtopngAlertSample>, String> {
    let payload = request_json(client, config, "get/alerts.lua", &[])?;
    let items = extract_array(&payload, &["alerts", "data", "results"]);
    let now = Utc::now().to_rfc3339();

    Ok(items
        .into_iter()
        .enumerate()
        .map(|(index, item)| NtopngAlertSample {
            id: str_field(item, &["id", "alert_id"]).unwrap_or_else(|| format!("alert-{index}")),
            severity: str_field(item, &["severity", "alert_severity"]).unwrap_or_else(|| "warning".to_string()),
            title: str_field(item, &["title", "message_type", "type"]).unwrap_or_else(|| "ntopng alert".to_string()),
            message: str_field(item, &["message", "description", "details"]).unwrap_or_else(|| "No details available.".to_string()),
            timestamp_iso: str_field(item, &["timestamp", "when", "time"]).unwrap_or_else(|| now.clone()),
            host_ip: str_field(item, &["ip", "host_ip"]),
        })
        .collect())
}

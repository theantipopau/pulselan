use chrono::Utc;
use std::sync::mpsc;
use std::time::Duration;

use crate::alerts::demo_alerts;
use crate::analytics::{demo_insights, demo_protocol_share};
use crate::capture::{detect_capture_status, enumerate_interfaces};
use crate::discovery::{demo_devices, run_live_discovery};
use crate::flows::demo_traffic_history;
use crate::flows::ntopng;
use crate::discovery::merge::merge_inventory;
use crate::models::{
    ActiveScanOptions, ActiveScanReport, ActiveScanTarget, AppBootstrap, DashboardSnapshot,
    MonitorMode, NtopngConfigInput, NtopngInterfaceSummary, NtopngStatus, RuleReloadResult,
    RuleValidationReport, ScanHistoryEntry, ScanHistorySummary,
};
use crate::security::{reload_advisory_rules_dev, run_active_port_scan, validate_advisory_rules_json};
use crate::speedtest::demo_speed_tests;
use crate::storage::{
    delete_scan_history_entry, get_scan_history_entry, initialize_storage, list_scan_history,
    save_scan_history_entry,
};
use crate::topology::{demo_topology, topology_from_devices};

#[tauri::command]
pub fn get_app_bootstrap() -> Result<AppBootstrap, String> {
    build_bootstrap()
}

#[tauri::command]
pub fn refresh_discovery() -> Result<AppBootstrap, String> {
    build_bootstrap()
}

#[tauri::command]
pub fn run_active_scan(targets: Vec<ActiveScanTarget>, options: Option<ActiveScanOptions>) -> Result<ActiveScanReport, String> {
    run_active_port_scan(targets, options)
}

#[tauri::command]
pub fn reload_advisory_rules() -> Result<RuleReloadResult, String> {
    reload_advisory_rules_dev()
}

#[tauri::command]
pub fn validate_advisory_rules(content: String) -> Result<RuleValidationReport, String> {
    Ok(validate_advisory_rules_json(&content))
}

#[tauri::command]
pub fn save_scan_history(report: ActiveScanReport) -> Result<ScanHistorySummary, String> {
    save_scan_history_entry(&report)
}

#[tauri::command]
pub fn list_scan_history_entries(limit: Option<usize>) -> Result<Vec<ScanHistorySummary>, String> {
    list_scan_history(limit.unwrap_or(50))
}

#[tauri::command]
pub fn get_scan_history_entry_by_id(id: String) -> Result<Option<ScanHistoryEntry>, String> {
    get_scan_history_entry(&id)
}

#[tauri::command]
pub fn delete_scan_history_entry_by_id(id: String) -> Result<(), String> {
    delete_scan_history_entry(&id)
}

#[tauri::command]
pub fn test_ntopng_connection(config: NtopngConfigInput) -> Result<NtopngStatus, String> {
    ntopng::test_connection_with_config(&config)
}

#[tauri::command]
pub fn list_ntopng_interfaces() -> Result<Vec<NtopngInterfaceSummary>, String> {
    ntopng::list_interfaces()
}

#[tauri::command]
pub fn save_ntopng_config(config: NtopngConfigInput) -> Result<NtopngStatus, String> {
    ntopng::save_config(config)
}

#[tauri::command]
pub fn get_ntopng_status() -> Result<NtopngStatus, String> {
    Ok(ntopng::current_status())
}

fn build_bootstrap() -> Result<AppBootstrap, String> {
    let capture_status = detect_capture_status();
    let interfaces = enumerate_interfaces();
    let alerts = demo_alerts();
    let speed_tests = demo_speed_tests();

    initialize_storage()?;

    let (devices, topology_nodes, topology_edges, inventory_mode, discovery_warnings, discovery_last_scan_iso) =
        build_inventory_snapshot(&interfaces);

    let top_talker_id = devices
        .iter()
        .max_by(|left, right| {
            (left.current_download_mbps + left.current_upload_mbps)
                .partial_cmp(&(right.current_download_mbps + right.current_upload_mbps))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .map(|device| device.id.clone())
        .unwrap_or_else(|| "inventory-empty".to_string());

    let snapshot = DashboardSnapshot {
        monitor_mode: if capture_status.can_capture {
            MonitorMode::Live
        } else {
            MonitorMode::Demo
        },
        inventory_mode,
        generated_at_iso: Utc::now().to_rfc3339(),
        discovery_last_scan_iso,
        discovery_warnings,
        active_devices: devices.iter().filter(|device| device.active).count(),
        internet_usage_now_mbps: 486.0,
        top_talker_id,
        busiest_protocol: "HTTPS".to_string(),
        alerts_today: alerts.len(),
        traffic_history: demo_traffic_history(),
        protocol_share: demo_protocol_share(),
        speed_tests,
        alerts,
        insights: demo_insights(),
        devices,
        interfaces,
        topology_nodes,
        topology_edges,
    };

    let mut capture_status = capture_status;
    let mut snapshot = snapshot;
    ntopng::apply_overlay(&mut snapshot, &mut capture_status);

    Ok(AppBootstrap {
        snapshot,
        capture_status,
    })
}

fn build_inventory_snapshot(
    interfaces: &[crate::models::InterfaceInfo],
) -> (
    Vec<crate::models::DeviceRecord>,
    Vec<crate::models::TopologyNode>,
    Vec<crate::models::TopologyEdge>,
    MonitorMode,
    Vec<String>,
    String,
) {
    let (sender, receiver) = mpsc::channel();
    let interface_clone = interfaces.to_vec();

    std::thread::spawn(move || {
        let result = {
            let (observations, mut warnings) = run_live_discovery(&interface_clone);
            let merged = merge_inventory(observations, &interface_clone, Vec::new());
            let devices = merged.devices;
            let scan_iso = merged.scan.scanned_at_iso;

            if devices.is_empty() {
                warnings.push("Live discovery returned no local observations. Demo inventory is shown.".to_string());
            }

            (devices, warnings, scan_iso)
        };

        let _ = sender.send(result);
    });

    match receiver.recv_timeout(Duration::from_millis(1700)) {
        Ok((devices, warnings, scan_iso)) if !devices.is_empty() => {
            let (topology_nodes, topology_edges) = topology_from_devices(&devices);
            (
                devices,
                topology_nodes,
                topology_edges,
                MonitorMode::Live,
                warnings,
                scan_iso,
            )
        }
        Ok((_devices, mut warnings, _scan_iso)) => {
            warnings.push("PulseLAN fell back to demo inventory because no live devices were identified yet.".to_string());
            let devices = demo_devices();
            let (topology_nodes, topology_edges) = demo_topology();
            (
                devices,
                topology_nodes,
                topology_edges,
                MonitorMode::Demo,
                warnings,
                Utc::now().to_rfc3339(),
            )
        }
        Err(_) => {
            let devices = demo_devices();
            let (topology_nodes, topology_edges) = demo_topology();
            (
                devices,
                topology_nodes,
                topology_edges,
                MonitorMode::Demo,
                vec!["Live discovery exceeded the startup time budget, so demo inventory is shown while discovery remains under stabilization.".to_string()],
                Utc::now().to_rfc3339(),
            )
        }
    }
}

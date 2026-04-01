#![allow(dead_code)]

use serde::{Deserialize, Serialize};

use crate::models::{DeviceRecord, TimelinePoint};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngConfig {
    pub enabled: bool,
    pub base_url: String,
    pub username: String,
    pub password_secret_ref: String,
    pub poll_interval_seconds: u64,
    pub verify_tls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngStatus {
    pub configured: bool,
    pub available: bool,
    pub message: String,
    pub last_poll_iso: Option<String>,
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
    pub last_seen_iso: String,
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
pub struct NtopngSnapshot {
    pub generated_at_iso: String,
    pub hosts: Vec<NtopngHostSample>,
    pub flows: Vec<NtopngFlowSample>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NtopngMergeHint {
    pub device_id: String,
    pub source_ip: String,
    pub matched_by: String,
    pub confidence: u8,
}

pub fn recommended_poll_interval_seconds() -> u64 {
    5
}

pub fn default_status() -> NtopngStatus {
    NtopngStatus {
        configured: false,
        available: false,
        message: "ntopng integration is planned but not active yet.".to_string(),
        last_poll_iso: None,
    }
}

pub fn normalize_base_url(base_url: &str) -> String {
    base_url.trim().trim_end_matches('/').to_string()
}

pub fn build_merge_hints(hosts: &[NtopngHostSample], inventory: &[DeviceRecord]) -> Vec<NtopngMergeHint> {
    let mut hints = Vec::new();

    for host in hosts {
        if let Some(device) = inventory.iter().find(|device| device.ip_address == host.ip_address) {
            hints.push(NtopngMergeHint {
                device_id: device.id.clone(),
                source_ip: host.ip_address.clone(),
                matched_by: "ip".to_string(),
                confidence: 100,
            });
            continue;
        }

        if let Some(mac) = &host.mac_address {
            if let Some(device) = inventory
                .iter()
                .find(|device| device.mac_address.eq_ignore_ascii_case(mac))
            {
                hints.push(NtopngMergeHint {
                    device_id: device.id.clone(),
                    source_ip: host.ip_address.clone(),
                    matched_by: "mac".to_string(),
                    confidence: 95,
                });
                continue;
            }
        }

        if let Some(hostname) = &host.hostname {
            if let Some(device) = inventory.iter().find(|device| {
                device
                    .hostname
                    .as_ref()
                    .is_some_and(|candidate| candidate.eq_ignore_ascii_case(hostname))
            }) {
                hints.push(NtopngMergeHint {
                    device_id: device.id.clone(),
                    source_ip: host.ip_address.clone(),
                    matched_by: "hostname".to_string(),
                    confidence: 80,
                });
                continue;
            }
        }

        if let Some(vendor) = &host.vendor {
            if let Some(device) = inventory
                .iter()
                .find(|device| device.vendor.eq_ignore_ascii_case(vendor))
            {
                hints.push(NtopngMergeHint {
                    device_id: device.id.clone(),
                    source_ip: host.ip_address.clone(),
                    matched_by: "vendor".to_string(),
                    confidence: 40,
                });
            }
        }
    }

    hints
}

pub fn snapshot_to_timeline_points(snapshot: &NtopngSnapshot) -> Vec<TimelinePoint> {
    let total_bytes_sent: u64 = snapshot.hosts.iter().map(|host| host.bytes_sent).sum();
    let total_bytes_received: u64 = snapshot.hosts.iter().map(|host| host.bytes_received).sum();

    vec![TimelinePoint {
        label: "ntopng".to_string(),
        upload_mbps: bytes_to_megabits_per_second(total_bytes_sent),
        download_mbps: bytes_to_megabits_per_second(total_bytes_received),
        internet_mbps: bytes_to_megabits_per_second(total_bytes_sent + total_bytes_received),
        local_mbps: 0.0,
    }]
}

fn bytes_to_megabits_per_second(bytes: u64) -> f32 {
    ((bytes as f64 * 8.0) / 1_000_000.0) as f32
}

#[allow(dead_code)]
pub mod arp;
#[allow(dead_code)]
pub mod mdns;
#[allow(dead_code)]
pub mod merge;
#[allow(dead_code)]
pub mod ssdp;

use chrono::Utc;

use crate::heuristics::evidence;
use crate::inventory::model::DiscoveryObservation;
use crate::models::{ConfidenceLabel, DeviceClass, DeviceRecord, InterfaceInfo};

#[allow(dead_code)]
pub fn run_live_discovery(interfaces: &[InterfaceInfo]) -> (Vec<DiscoveryObservation>, Vec<String>) {
    let mut observations = gateway_observations(interfaces);
    let mut warnings = Vec::new();

    match arp::scan_arp_table(interfaces) {
        Ok(mut items) => observations.append(&mut items),
        Err(error) => warnings.push(format!("ARP discovery was unavailable: {error}")),
    }

    match ssdp::scan_ssdp() {
        Ok(mut items) => observations.append(&mut items),
        Err(error) => warnings.push(format!("SSDP discovery was unavailable: {error}")),
    }

    warnings.push("mDNS discovery is deferred to a future update.".to_string());

    (observations, warnings)
}

#[allow(dead_code)]
fn gateway_observations(interfaces: &[InterfaceInfo]) -> Vec<DiscoveryObservation> {
    interfaces
        .iter()
        .filter_map(|interface| {
            interface.gateway.as_ref().map(|gateway| {
                let mut observation = DiscoveryObservation::new("Gateway");
                observation.ip_address = Some(gateway.clone());
                observation.hostname = Some(interface.name.clone());
                observation.is_gateway = true;
                observation.interface_id = Some(interface.id.clone());
                observation.connection_type_hint = Some(if interface.is_wireless {
                    "wireless".to_string()
                } else {
                    "wired".to_string()
                });
                observation
                    .evidence
                    .push("Correlated from the configured default gateway on a monitored interface.".to_string());
                observation
            })
        })
        .collect()
}

pub fn demo_devices() -> Vec<DeviceRecord> {
    let now = Utc::now().to_rfc3339();

    vec![
        DeviceRecord {
            id: "dev-router".into(),
            display_name: "Main Gateway".into(),
            hostname: Some("uxg-pro".into()),
            ip_address: "192.168.1.1".into(),
            mac_address: "74-83-C2-10-01-01".into(),
            vendor: "Ubiquiti Inc.".into(),
            device_class: DeviceClass::Router,
            confidence: 97,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("hostname", "Hostname indicates a known gateway appliance."),
                evidence("traffic-pattern", "Observed as the default route for WAN-bound sessions."),
            ],
            connection_type_guess: "wired".into(),
            icon_key: "router".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-02-08T07:14:00Z".into(),
            current_download_mbps: 312.0,
            current_upload_mbps: 74.0,
            daily_usage_gb: 428.4,
            tags: vec!["Gateway".into(), "Confirmed".into()],
            notes: None,
            active: true,
            upstream_id: None,
            inferred: false,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-ap".into(),
            display_name: "Hallway Access Point".into(),
            hostname: Some("u6-pro-hall".into()),
            ip_address: "192.168.1.3".into(),
            mac_address: "74-83-C2-10-11-03".into(),
            vendor: "Ubiquiti Inc.".into(),
            device_class: DeviceClass::WifiAccessPoint,
            confidence: 93,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("hostname", "Hostname follows an AP naming pattern."),
                evidence("ssdp", "Metadata advertising suggests wireless infrastructure."),
            ],
            connection_type_guess: "wired".into(),
            icon_key: "wifi-access-point".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-02-08T07:18:00Z".into(),
            current_download_mbps: 128.0,
            current_upload_mbps: 22.0,
            daily_usage_gb: 149.2,
            tags: vec!["Wi-Fi 6".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-router".into()),
            inferred: false,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-laptop-a".into(),
            display_name: "Admissions Laptop".into(),
            hostname: Some("ADMISSIONS-LT".into()),
            ip_address: "192.168.1.41".into(),
            mac_address: "3C-52-82-11-74-90".into(),
            vendor: "Dell Inc.".into(),
            device_class: DeviceClass::Laptop,
            confidence: 91,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("hostname", "Hostname suffix LT is typical for managed laptops."),
                evidence("mac-oui", "MAC vendor resolves to Dell Inc."),
            ],
            connection_type_guess: "wireless".into(),
            icon_key: "laptop".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-03-02T08:01:00Z".into(),
            current_download_mbps: 14.0,
            current_upload_mbps: 5.0,
            daily_usage_gb: 8.4,
            tags: vec!["Staff".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-ap".into()),
            inferred: true,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-phone-a".into(),
            display_name: "Office iPhone".into(),
            hostname: Some("office-iphone".into()),
            ip_address: "192.168.1.52".into(),
            mac_address: "70-3E-AC-2D-12-AD".into(),
            vendor: "Apple, Inc.".into(),
            device_class: DeviceClass::Phone,
            confidence: 90,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("mac-oui", "Apple vendor match from MAC OUI."),
                evidence("mdns", "mDNS services match a mobile device profile."),
            ],
            connection_type_guess: "wireless".into(),
            icon_key: "phone".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-03-18T10:32:00Z".into(),
            current_download_mbps: 32.0,
            current_upload_mbps: 7.0,
            daily_usage_gb: 11.1,
            tags: vec!["Staff".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-ap".into()),
            inferred: true,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-console".into(),
            display_name: "Lab Xbox".into(),
            hostname: Some("xbox-lab".into()),
            ip_address: "192.168.1.88".into(),
            mac_address: "28-18-78-E1-09-44".into(),
            vendor: "Microsoft".into(),
            device_class: DeviceClass::GameConsole,
            confidence: 84,
            confidence_label: ConfidenceLabel::Medium,
            confidence_reasons: vec![
                evidence("hostname", "Hostname contains xbox token."),
                evidence("traffic-pattern", "Sustained UDP sessions and CDN transfers fit console behavior."),
            ],
            connection_type_guess: "wired".into(),
            icon_key: "game-console".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-03-20T16:22:00Z".into(),
            current_download_mbps: 146.0,
            current_upload_mbps: 19.0,
            daily_usage_gb: 112.8,
            tags: vec!["Lab".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-router".into()),
            inferred: true,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-nas".into(),
            display_name: "Media NAS".into(),
            hostname: Some("synology-media".into()),
            ip_address: "192.168.1.130".into(),
            mac_address: "00-11-32-8F-4E-70".into(),
            vendor: "Synology".into(),
            device_class: DeviceClass::NasServer,
            confidence: 96,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("mdns", "File-sharing metadata suggests a NAS profile."),
                evidence("hostname", "Hostname indicates a storage appliance."),
            ],
            connection_type_guess: "wired".into(),
            icon_key: "nas-server".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-01-12T06:42:00Z".into(),
            current_download_mbps: 96.0,
            current_upload_mbps: 44.0,
            daily_usage_gb: 178.3,
            tags: vec!["Storage".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-router".into()),
            inferred: false,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-camera".into(),
            display_name: "Front Desk Camera".into(),
            hostname: Some("reolink-frontdesk".into()),
            ip_address: "192.168.1.120".into(),
            mac_address: "EC-71-DB-0A-4D-11".into(),
            vendor: "Reolink".into(),
            device_class: DeviceClass::Camera,
            confidence: 88,
            confidence_label: ConfidenceLabel::High,
            confidence_reasons: vec![
                evidence("hostname", "Hostname contains the camera vendor token."),
                evidence("traffic-pattern", "Continuous upstream media stream points to a camera."),
            ],
            connection_type_guess: "wired".into(),
            icon_key: "camera".into(),
            last_seen_iso: now.clone(),
            first_seen_iso: "2026-02-15T07:08:00Z".into(),
            current_download_mbps: 2.0,
            current_upload_mbps: 18.0,
            daily_usage_gb: 56.1,
            tags: vec!["Security".into()],
            notes: None,
            active: true,
            upstream_id: Some("dev-router".into()),
            inferred: true,
            discovery_sources: vec!["Demo".into()],
        },
        DeviceRecord {
            id: "dev-iot".into(),
            display_name: "Unknown Smart Plug".into(),
            hostname: Some("espressif-2f04".into()),
            ip_address: "192.168.1.171".into(),
            mac_address: "7C-DF-A1-22-04-52".into(),
            vendor: "Espressif Inc.".into(),
            device_class: DeviceClass::SmartHome,
            confidence: 66,
            confidence_label: ConfidenceLabel::Medium,
            confidence_reasons: vec![
                evidence("mac-oui", "Espressif hardware often appears in low-cost IoT devices."),
                evidence("traffic-pattern", "Short MQTT and DNS bursts are typical for telemetry devices."),
            ],
            connection_type_guess: "wireless".into(),
            icon_key: "smart-home".into(),
            last_seen_iso: now,
            first_seen_iso: "2026-03-29T18:44:00Z".into(),
            current_download_mbps: 0.2,
            current_upload_mbps: 0.5,
            daily_usage_gb: 0.1,
            tags: vec!["Unknown".into()],
            notes: Some("Seen on guest SSID; function is not yet confirmed.".into()),
            active: true,
            upstream_id: Some("dev-ap".into()),
            inferred: true,
            discovery_sources: vec!["Demo".into()],
        },
    ]
}

use std::collections::BTreeSet;
use std::net::IpAddr;

use dns_lookup::lookup_addr;

use crate::heuristics::evidence;
use crate::inventory::model::MergedInventoryRecord;
use crate::models::{ConfidenceLabel, DeviceClass, DeviceRecord, HeuristicEvidence, InterfaceInfo};

pub fn to_device_record(record: &MergedInventoryRecord, scanned_at_iso: &str, interfaces: &[InterfaceInfo]) -> DeviceRecord {
    let primary_ip = record
        .ip_addresses
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| "Unavailable".to_string());
    let primary_mac = record
        .mac_addresses
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| "Unavailable".to_string());
    let hostname = record
        .hostnames
        .iter()
        .next()
        .cloned()
        .or_else(|| reverse_lookup(&primary_ip));
    let vendor = record
        .vendor_hints
        .iter()
        .next()
        .cloned()
        .or_else(|| lookup_vendor(&primary_mac).map(ToString::to_string))
        .unwrap_or_else(|| "Unknown vendor".to_string());
    let (device_class, confidence, mut reasons) = classify(record, hostname.as_deref(), &vendor, interfaces, &primary_ip);
    let confidence_label = if confidence >= 85 {
        ConfidenceLabel::High
    } else if confidence >= 65 {
        ConfidenceLabel::Medium
    } else {
        ConfidenceLabel::Low
    };
    let display_name = hostname
        .clone()
        .map(|value| prettify_name(&value))
        .or_else(|| build_vendor_label(&vendor, &device_class, &primary_ip))
        .unwrap_or_else(|| primary_ip.clone());
    let connection_type_guess = record
        .connection_type_hint
        .clone()
        .unwrap_or_else(|| infer_connection_type(record, interfaces));

    if record.is_gateway {
        reasons.push(evidence(
            "manual",
            "Matches the configured default gateway for a monitored interface.",
        ));
    }

    DeviceRecord {
        id: stable_id(&primary_mac, &primary_ip, hostname.as_deref()),
        display_name: display_name.clone(),
        hostname,
        ip_address: primary_ip,
        mac_address: primary_mac,
        vendor,
        device_class: device_class.clone(),
        confidence,
        confidence_label,
        confidence_reasons: reasons,
        connection_type_guess,
        icon_key: device_class_to_icon_key(&device_class),
        last_seen_iso: scanned_at_iso.to_string(),
        first_seen_iso: scanned_at_iso.to_string(),
        current_download_mbps: 0.0,
        current_upload_mbps: 0.0,
        daily_usage_gb: 0.0,
        tags: build_tags(record),
        notes: (!record.service_names.is_empty()).then(|| {
            format!("Observed services: {}", record.service_names.iter().cloned().collect::<Vec<_>>().join(", "))
        }),
        active: true,
        upstream_id: record.is_gateway.then(|| String::new()).filter(|value| !value.is_empty()),
        inferred: !record.is_gateway,
        discovery_sources: record.sources.iter().cloned().collect(),
    }
}

fn classify(
    record: &MergedInventoryRecord,
    hostname: Option<&str>,
    vendor: &str,
    interfaces: &[InterfaceInfo],
    primary_ip: &str,
) -> (DeviceClass, u8, Vec<HeuristicEvidence>) {
    let mut score = 40_u8;
    let mut reasons = Vec::new();
    let hostname_lower = hostname.unwrap_or_default().to_ascii_lowercase();
    let vendor_lower = vendor.to_ascii_lowercase();
    let services = record
        .service_names
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();

    if record.is_gateway || interfaces.iter().any(|item| item.gateway.as_deref() == Some(primary_ip)) {
        score = score.saturating_add(45);
        reasons.push(evidence("manual", "Configured as a default gateway on a monitored interface."));
        return (DeviceClass::Router, score.min(100), reasons);
    }

    if hostname_lower.contains("printer") || hostname_lower.contains("hp-") || services.iter().any(|value| value.contains("_ipp") || value.contains("printer")) {
        score = score.saturating_add(42);
        reasons.push(evidence("hostname", "Hostname or service metadata indicates a printer."));
        return (DeviceClass::Printer, score.min(100), reasons);
    }

    if hostname_lower.contains("synology") || hostname_lower.contains("nas") || services.iter().any(|value| value.contains("_smb") || value.contains("_afpovertcp")) {
        score = score.saturating_add(44);
        reasons.push(evidence("mdns", "Service metadata indicates a file-serving or NAS device."));
        return (DeviceClass::NasServer, score.min(100), reasons);
    }

    if hostname_lower.contains("xbox") || vendor_lower.contains("microsoft") && hostname_lower.contains("xbox") {
        score = score.saturating_add(38);
        reasons.push(evidence("hostname", "Hostname includes a gaming console token."));
        return (DeviceClass::GameConsole, score.min(100), reasons);
    }

    if hostname_lower.contains("camera") || vendor_lower.contains("reolink") || vendor_lower.contains("axis") {
        score = score.saturating_add(36);
        reasons.push(evidence("hostname", "Hostname or vendor matches a camera profile."));
        return (DeviceClass::Camera, score.min(100), reasons);
    }

    if services.iter().any(|value| value.contains("googlecast") || value.contains("airplay")) {
        score = score.saturating_add(32);
        reasons.push(evidence("mdns", "Service metadata indicates a casting or streaming endpoint."));
        return (DeviceClass::StreamingDevice, score.min(100), reasons);
    }

    if vendor_lower.contains("ubiquiti") || vendor_lower.contains("aruba") || vendor_lower.contains("ruckus") {
        if hostname_lower.contains("ap") || services.iter().any(|value| value.contains("airplay") || value.contains("wlan")) {
            score = score.saturating_add(36);
            reasons.push(evidence("ssdp", "Infrastructure vendor and service metadata suggest an access point."));
            return (DeviceClass::WifiAccessPoint, score.min(100), reasons);
        }
    }

    if vendor_lower.contains("apple") {
        score = score.saturating_add(24);
        reasons.push(evidence("mac-oui", "MAC OUI or service metadata suggests an Apple device."));
        if hostname_lower.contains("iphone") {
            return (DeviceClass::Phone, score.saturating_add(18).min(100), reasons);
        }
        if hostname_lower.contains("ipad") {
            return (DeviceClass::Tablet, score.saturating_add(18).min(100), reasons);
        }
    }

    if vendor_lower.contains("dell") || vendor_lower.contains("lenovo") || vendor_lower.contains("hewlett") || vendor_lower.contains("hp") {
        score = score.saturating_add(20);
        reasons.push(evidence("mac-oui", "Vendor is associated with managed computers."));
        if hostname_lower.contains("lt") || hostname_lower.contains("laptop") {
            return (DeviceClass::Laptop, score.saturating_add(12).min(100), reasons);
        }
        return (DeviceClass::Pc, score.min(100), reasons);
    }

    if vendor_lower.contains("espressif") || vendor_lower.contains("tuya") || services.iter().any(|value| value.contains("_hap") || value.contains("matter")) {
        score = score.saturating_add(28);
        reasons.push(evidence("mac-oui", "Vendor or service metadata suggests a smart-home or IoT device."));
        return (DeviceClass::SmartHome, score.min(100), reasons);
    }

    reasons.push(evidence("manual", "Classification is inferred from limited local metadata."));
    (DeviceClass::Unknown, score.min(100), reasons)
}

fn reverse_lookup(ip: &str) -> Option<String> {
    ip.parse::<IpAddr>()
        .ok()
        .and_then(|value| lookup_addr(&value).ok())
        .map(|value| value.trim_end_matches('.').to_string())
}

fn infer_connection_type(record: &MergedInventoryRecord, interfaces: &[InterfaceInfo]) -> String {
    if let Some(interface_id) = &record.interface_id {
        if let Some(interface) = interfaces.iter().find(|item| &item.id == interface_id) {
            return if interface.is_wireless { "wireless" } else { "wired" }.to_string();
        }
    }

    "unknown".to_string()
}

fn prettify_name(value: &str) -> String {
    value
        .trim_end_matches(".local")
        .replace('-', " ")
        .replace('_', " ")
}

fn build_vendor_label(vendor: &str, device_class: &DeviceClass, ip: &str) -> Option<String> {
    let suffix = ip.rsplit('.').next().unwrap_or(ip);
    let class_label = match device_class {
        DeviceClass::Router => "Gateway",
        DeviceClass::WifiAccessPoint => "Access Point",
        DeviceClass::Printer => "Printer",
        DeviceClass::NasServer => "NAS",
        DeviceClass::GameConsole => "Console",
        DeviceClass::Camera => "Camera",
        DeviceClass::SmartHome => "IoT Device",
        DeviceClass::Laptop => "Laptop",
        DeviceClass::Pc => "PC",
        DeviceClass::Phone => "Phone",
        _ => "Device",
    };

    Some(format!("{} {}", vendor.split_whitespace().next().unwrap_or(class_label), suffix))
}

fn device_class_to_icon_key(device_class: &DeviceClass) -> String {
    match device_class {
        DeviceClass::Router => "router",
        DeviceClass::Switch => "switch",
        DeviceClass::WifiAccessPoint => "wifi-access-point",
        DeviceClass::Pc => "pc",
        DeviceClass::Laptop => "laptop",
        DeviceClass::Phone => "phone",
        DeviceClass::Tablet => "tablet",
        DeviceClass::Tv => "tv",
        DeviceClass::StreamingDevice => "streaming-device",
        DeviceClass::GameConsole => "game-console",
        DeviceClass::Printer => "printer",
        DeviceClass::Camera => "camera",
        DeviceClass::SmartHome => "smart-home",
        DeviceClass::NasServer => "nas-server",
        DeviceClass::Speaker => "speaker",
        DeviceClass::IotBulb => "iot-bulb",
        DeviceClass::Unknown => "unknown",
    }
    .to_string()
}

fn build_tags(record: &MergedInventoryRecord) -> Vec<String> {
    let mut tags = Vec::new();
    if record.is_gateway {
        tags.push("Gateway".to_string());
    }
    if record.sources.iter().any(|value| value == "mDNS") {
        tags.push("Service discovery".to_string());
    }
    if record.sources.iter().any(|value| value == "SSDP") {
        tags.push("UPnP".to_string());
    }
    tags
}

fn stable_id(mac: &str, ip: &str, hostname: Option<&str>) -> String {
    let raw = if mac != "Unavailable" {
        mac.to_ascii_lowercase()
    } else if let Some(hostname) = hostname {
        hostname.to_ascii_lowercase()
    } else {
        ip.to_string()
    };

    format!("dev-{}", raw.replace([' ', '.', ':', '-'], ""))
}

fn lookup_vendor(mac: &str) -> Option<&'static str> {
    let normalized = mac.replace('-', "").to_ascii_uppercase();
    let prefix = normalized.get(0..6)?;
    match prefix {
        "7483C2" | "00E04C" => Some("Ubiquiti Inc."),
        "3C5282" | "34E12D" => Some("Dell Inc."),
        "703EAC" | "9CFA01" => Some("Apple, Inc."),
        "281878" | "00155E" => Some("Microsoft"),
        "1062E5" | "683E26" => Some("HP/Hewlett Packard"),
        "EC71DB" => Some("Reolink"),
        "001132" => Some("Synology"),
        "7CDFA1" | "00C9A0" => Some("Espressif Inc."),
        "84C7E9" | "406410" => Some("Samsung Electronics"),
        "0026BB" => Some("Cisco"),
        "78DD08" => Some("Google"),
        _ => None,
    }
}

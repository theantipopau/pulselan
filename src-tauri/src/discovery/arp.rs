use std::process::Command;

use crate::inventory::model::DiscoveryObservation;
use crate::models::InterfaceInfo;

pub fn scan_arp_table(interfaces: &[InterfaceInfo]) -> Result<Vec<DiscoveryObservation>, String> {
    if !cfg!(target_os = "windows") {
        return Ok(Vec::new());
    }

    let output = Command::new("arp")
        .args(["-a"])
        .output()
        .map_err(|error| format!("Failed to execute arp -a: {error}"))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let mut observations = Vec::new();
    let mut current_interface_ip: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("Interface:") {
            let parts = line.split_whitespace().collect::<Vec<_>>();
            current_interface_ip = parts.get(1).map(|value| value.to_string());
            continue;
        }

        if line.starts_with("Internet Address") || line.starts_with("Address") {
            continue;
        }

        let parts = line.split_whitespace().collect::<Vec<_>>();
        if parts.len() < 2 {
            continue;
        }

        let ip_address = parts[0];
        let mac_candidate = parts[1].replace(':', "-").to_uppercase();
        let is_valid_ip = ip_address.parse::<std::net::IpAddr>().is_ok();
        let is_valid_mac = mac_candidate.chars().filter(|value| *value == '-').count() == 5;

        if !is_valid_ip || !is_valid_mac {
            continue;
        }

        let interface_id = current_interface_ip.as_ref().and_then(|interface_ip| {
            interfaces
                .iter()
                .find(|item| item.ipv4.iter().any(|value| value == interface_ip))
                .map(|item| item.id.clone())
        });

        let mut observation = DiscoveryObservation::new("ARP");
        observation.ip_address = Some(ip_address.to_string());
        observation.mac_address = Some(mac_candidate);
        observation.interface_id = interface_id;
        observation.evidence.push("Observed in the local ARP cache.".to_string());
        observations.push(observation);
    }

    Ok(observations)
}

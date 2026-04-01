use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};

use crate::inventory::model::DiscoveryObservation;

const SERVICE_TYPES: &[&str] = &[
    "_workstation._tcp.local.",
    "_http._tcp.local.",
    "_smb._tcp.local.",
    "_ipp._tcp.local.",
    "_googlecast._tcp.local.",
    "_airplay._tcp.local.",
    "_hap._tcp.local.",
];

pub fn scan_mdns() -> Result<Vec<DiscoveryObservation>, String> {
    let daemon = ServiceDaemon::new().map_err(|error| format!("Failed to start mDNS discovery: {error}"))?;
    let mut receivers = Vec::new();
    for service_type in SERVICE_TYPES {
        if let Ok(receiver) = daemon.browse(service_type) {
            receivers.push(receiver);
        }
    }

    let deadline = Instant::now() + Duration::from_millis(1400);
    let mut observations = Vec::new();

    while Instant::now() < deadline {
        for receiver in &receivers {
            if let Ok(event) = receiver.recv_timeout(Duration::from_millis(100)) {
                if let ServiceEvent::ServiceResolved(info) = event {
                    let mut observation = DiscoveryObservation::new("mDNS");
                    observation.hostname = Some(info.get_hostname().trim_end_matches('.').to_string());
                    observation.ip_address = info
                        .get_addresses()
                        .iter()
                        .next()
                        .map(|value| value.to_string());
                    observation.service_names.push(info.get_type().to_string());
                    observation.service_names.push(info.get_fullname().to_string());
                    observation.evidence.push("Resolved through multicast DNS service discovery.".to_string());
                    observations.push(observation);
                }
            }
        }
    }

    let _ = daemon.shutdown();
    Ok(observations)
}

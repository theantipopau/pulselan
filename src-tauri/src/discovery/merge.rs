use chrono::Utc;

use crate::heuristics::classifier::to_device_record;
use crate::inventory::model::{DiscoveryObservation, DiscoveryScan, MergedInventoryRecord};
use crate::models::{DeviceRecord, InterfaceInfo};

pub fn merge_inventory(
    observations: Vec<DiscoveryObservation>,
    interfaces: &[InterfaceInfo],
    _warnings: Vec<String>,
) -> DiscoveryScanResult {
    let scanned_at_iso = Utc::now().to_rfc3339();
    let mut merged: Vec<MergedInventoryRecord> = Vec::new();

    for observation in observations {
        if let Some(index) = merged.iter().position(|item| matches_record(item, &observation)) {
            merge_observation(&mut merged[index], observation);
        } else {
            let mut record = MergedInventoryRecord::default();
            merge_observation(&mut record, observation);
            merged.push(record);
        }
    }

    let mut devices = merged
        .iter()
        .map(|record| to_device_record(record, &scanned_at_iso, interfaces))
        .collect::<Vec<_>>();
    devices.sort_by(|left, right| left.display_name.cmp(&right.display_name));

    DiscoveryScanResult {
        scan: DiscoveryScan {
            scanned_at_iso,
        },
        devices,
    }
}

pub struct DiscoveryScanResult {
    pub scan: DiscoveryScan,
    pub devices: Vec<DeviceRecord>,
}

fn matches_record(record: &MergedInventoryRecord, observation: &DiscoveryObservation) -> bool {
    observation
        .mac_address
        .as_ref()
        .is_some_and(|value| record.mac_addresses.contains(value))
        || observation
            .ip_address
            .as_ref()
            .is_some_and(|value| record.ip_addresses.contains(value))
        || observation
            .hostname
            .as_ref()
            .is_some_and(|value| record.hostnames.contains(value))
        || (observation.mac_address.is_none()
            && observation.ip_address.is_none()
            && observation.hostname.is_none()
            && observation.service_names.iter().any(|value| record.service_names.contains(value)))
}

fn merge_observation(record: &mut MergedInventoryRecord, observation: DiscoveryObservation) {
    if let Some(ip_address) = observation.ip_address {
        record.ip_addresses.insert(ip_address);
    }
    if let Some(mac_address) = observation.mac_address {
        record.mac_addresses.insert(mac_address);
    }
    if let Some(hostname) = observation.hostname {
        record.hostnames.insert(hostname);
    }
    if let Some(vendor_hint) = observation.vendor_hint {
        record.vendor_hints.insert(vendor_hint);
    }
    for service_name in observation.service_names {
        record.service_names.insert(service_name);
    }
    for reason in observation.evidence {
        record.evidence.insert(reason);
    }
    record.sources.insert(observation.source);
    record.is_gateway |= observation.is_gateway;
    if record.connection_type_hint.is_none() {
        record.connection_type_hint = observation.connection_type_hint;
    }
    if record.interface_id.is_none() {
        record.interface_id = observation.interface_id;
    }
}

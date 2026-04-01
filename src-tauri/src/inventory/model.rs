use std::collections::BTreeSet;

#[allow(dead_code)]
pub struct DiscoveryObservation {
    pub source: String,
    pub ip_address: Option<String>,
    pub mac_address: Option<String>,
    pub hostname: Option<String>,
    pub vendor_hint: Option<String>,
    pub service_names: Vec<String>,
    pub evidence: Vec<String>,
    pub is_gateway: bool,
    pub connection_type_hint: Option<String>,
    pub interface_id: Option<String>,
}

impl DiscoveryObservation {
    pub fn new(source: &str) -> Self {
        Self {
            source: source.to_string(),
            ip_address: None,
            mac_address: None,
            hostname: None,
            vendor_hint: None,
            service_names: Vec::new(),
            evidence: Vec::new(),
            is_gateway: false,
            connection_type_hint: None,
            interface_id: None,
        }
    }
}

#[allow(dead_code)]
#[derive(Debug, Clone, Default)]
pub struct MergedInventoryRecord {
    pub ip_addresses: BTreeSet<String>,
    pub mac_addresses: BTreeSet<String>,
    pub hostnames: BTreeSet<String>,
    pub vendor_hints: BTreeSet<String>,
    pub service_names: BTreeSet<String>,
    pub evidence: BTreeSet<String>,
    pub sources: BTreeSet<String>,
    pub is_gateway: bool,
    pub connection_type_hint: Option<String>,
    pub interface_id: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DiscoveryScan {
    pub scanned_at_iso: String,
}

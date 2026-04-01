#[allow(dead_code)]
pub fn parser_capabilities() -> Vec<&'static str> {
    vec![
        "ethernet-header",
        "arp-metadata",
        "ip-header",
        "transport-protocol-counters",
        "dhcp-hostname-observation",
        "mdns-service-observation",
        "ssdp-service-observation",
    ]
}

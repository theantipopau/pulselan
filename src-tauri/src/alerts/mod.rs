use crate::models::AlertRecord;

pub fn demo_alerts() -> Vec<AlertRecord> {
    vec![
        AlertRecord {
            id: "alert-1".into(),
            severity: "warning".into(),
            title: "Unknown smart-home device joined guest Wi-Fi".into(),
            reason: "A new Espressif-based device appeared with no friendly hostname and bursty MQTT activity.".into(),
            recommended_action: "Verify the device owner and move it to an approved IoT segment if needed.".into(),
            timestamp_iso: "2026-03-31T09:28:00Z".into(),
            device_id: Some("dev-iot".into()),
            category: "discovery".into(),
        },
        AlertRecord {
            id: "alert-2".into(),
            severity: "critical".into(),
            title: "WAN throughput degraded versus rolling baseline".into(),
            reason: "Observed throughput reached 81% of measured uplink capacity for 18 minutes during backup traffic.".into(),
            recommended_action: "Review whether backup windows overlap with daytime usage and consider QoS shaping.".into(),
            timestamp_iso: "2026-03-31T09:12:00Z".into(),
            device_id: Some("dev-nas".into()),
            category: "speedtest".into(),
        },
        AlertRecord {
            id: "alert-3".into(),
            severity: "info".into(),
            title: "mDNS noise rising on access point segment".into(),
            reason: "Bonjour and SSDP metadata volume is 23% above the rolling baseline.".into(),
            recommended_action: "Review whether unused casting devices should remain on the primary SSID.".into(),
            timestamp_iso: "2026-03-31T08:46:00Z".into(),
            device_id: None,
            category: "behavior".into(),
        },
    ]
}

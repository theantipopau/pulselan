use crate::models::{InsightRecord, ProtocolUsage};

pub fn demo_protocol_share() -> Vec<ProtocolUsage> {
    vec![
        ProtocolUsage { protocol: "HTTPS".into(), value: 46, display_color: "#0ea5e9".into() },
        ProtocolUsage { protocol: "QUIC".into(), value: 19, display_color: "#22c55e".into() },
        ProtocolUsage { protocol: "DNS".into(), value: 7, display_color: "#f97316".into() },
        ProtocolUsage { protocol: "mDNS/SSDP".into(), value: 10, display_color: "#a855f7".into() },
        ProtocolUsage { protocol: "SMB".into(), value: 11, display_color: "#facc15".into() },
        ProtocolUsage { protocol: "Other".into(), value: 7, display_color: "#64748b".into() },
    ]
}

pub fn demo_insights() -> Vec<InsightRecord> {
    vec![
        InsightRecord {
            id: "insight-1".into(),
            title: "Potential bufferbloat window during backups".into(),
            description: "The NAS and gateway together consumed most of the uplink during the last peak, increasing latency beyond baseline.".into(),
            impact: "high".into(),
            confidence: 83,
        },
        InsightRecord {
            id: "insight-2".into(),
            title: "IoT chatter exceeds baseline on guest network".into(),
            description: "Small devices are sending many short DNS and MQTT bursts. Segmentation would reduce noise.".into(),
            impact: "medium".into(),
            confidence: 74,
        },
        InsightRecord {
            id: "insight-3".into(),
            title: "Passive visibility is partial without router flows".into(),
            description: "Switched segments can hide client-to-client traffic until router flow export is configured.".into(),
            impact: "medium".into(),
            confidence: 100,
        },
    ]
}

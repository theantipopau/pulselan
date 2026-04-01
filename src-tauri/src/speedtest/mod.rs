use crate::models::SpeedTestRecord;

pub fn demo_speed_tests() -> Vec<SpeedTestRecord> {
    vec![
        SpeedTestRecord {
            id: "speed-1".into(),
            provider: "Cloudflare".into(),
            timestamp_iso: "2026-03-31T08:15:00Z".into(),
            download_mbps: 912.0,
            upload_mbps: 118.0,
            latency_ms: 10.8,
            jitter_ms: 2.1,
            packet_loss_pct: 0.0,
        },
        SpeedTestRecord {
            id: "speed-2".into(),
            provider: "LibreSpeed".into(),
            timestamp_iso: "2026-03-30T08:10:00Z".into(),
            download_mbps: 934.0,
            upload_mbps: 122.0,
            latency_ms: 9.9,
            jitter_ms: 1.8,
            packet_loss_pct: 0.0,
        },
    ]
}

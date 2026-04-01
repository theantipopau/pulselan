pub mod ntopng;

use crate::models::TimelinePoint;

pub fn demo_traffic_history() -> Vec<TimelinePoint> {
    [
        ("06:00", 22.0, 104.0, 112.0, 14.0),
        ("08:00", 34.0, 168.0, 182.0, 20.0),
        ("10:00", 46.0, 220.0, 238.0, 28.0),
        ("12:00", 52.0, 242.0, 264.0, 30.0),
        ("14:00", 61.0, 276.0, 302.0, 35.0),
        ("16:00", 88.0, 364.0, 392.0, 60.0),
        ("18:00", 94.0, 402.0, 430.0, 66.0),
        ("20:00", 79.0, 322.0, 346.0, 55.0),
        ("22:00", 41.0, 186.0, 201.0, 26.0),
    ]
    .into_iter()
    .map(|(label, upload_mbps, download_mbps, internet_mbps, local_mbps)| TimelinePoint {
        label: label.to_string(),
        upload_mbps,
        download_mbps,
        internet_mbps,
        local_mbps,
    })
    .collect()
}

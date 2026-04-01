use std::fs;
use std::path::PathBuf;

use rusqlite::{Connection, params};

use crate::models::{ActiveScanReport, ScanHistoryEntry, ScanHistorySummary};

fn db_path() -> Result<PathBuf, String> {
    let data_dir = std::env::current_dir()
        .map_err(|e| e.to_string())?
        .join(".pulselan");
    fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
    Ok(data_dir.join("pulselan.db"))
}

pub fn initialize_storage() -> Result<PathBuf, String> {
    let database_path = db_path()?;
    let connection = Connection::open(&database_path).map_err(|error| error.to_string())?;

    connection
        .execute_batch(
            "
            CREATE TABLE IF NOT EXISTS device_hourly_rollups (
                id INTEGER PRIMARY KEY,
                device_id TEXT NOT NULL,
                hour_bucket TEXT NOT NULL,
                upload_mbps REAL NOT NULL,
                download_mbps REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS protocol_daily_rollups (
                id INTEGER PRIMARY KEY,
                protocol TEXT NOT NULL,
                day_bucket TEXT NOT NULL,
                total_megabytes REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS speed_tests (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                timestamp_iso TEXT NOT NULL,
                download_mbps REAL NOT NULL,
                upload_mbps REAL NOT NULL,
                latency_ms REAL NOT NULL,
                jitter_ms REAL NOT NULL,
                packet_loss_pct REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS alert_history (
                id TEXT PRIMARY KEY,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                reason TEXT NOT NULL,
                recommended_action TEXT NOT NULL,
                timestamp_iso TEXT NOT NULL,
                category TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_history (
                id TEXT PRIMARY KEY,
                scanned_at_iso TEXT NOT NULL,
                profile TEXT NOT NULL,
                requested_targets INTEGER NOT NULL,
                scanned_targets INTEGER NOT NULL,
                hosts_reachable INTEGER NOT NULL,
                advisory_count_critical INTEGER NOT NULL,
                advisory_count_high INTEGER NOT NULL,
                advisory_count_warning INTEGER NOT NULL,
                advisory_count_info INTEGER NOT NULL,
                top_affected_hosts_json TEXT NOT NULL,
                report_json TEXT NOT NULL
            );
            ",
        )
        .map_err(|error| error.to_string())?;

    Ok(database_path)
}

/// Derive a scan severity from a string label, mapping unknowns to info.
fn severity_rank(s: &str) -> u8 {
    match s.to_lowercase().as_str() {
        "critical" => 3,
        "high" => 2,
        "warning" | "medium" => 1,
        _ => 0,
    }
}

/// Build a `ScanHistorySummary` from an `ActiveScanReport`.
fn build_summary(report: &ActiveScanReport) -> ScanHistorySummary {
    let mut advisory_count_critical = 0usize;
    let mut advisory_count_high = 0usize;
    let mut advisory_count_warning = 0usize;
    let mut advisory_count_info = 0usize;
    let mut hosts_reachable = 0usize;

    // host advisory totals for ranking
    let mut host_advisory_totals: Vec<(String, usize)> = Vec::new();

    for device in &report.devices {
        if device.reachable {
            hosts_reachable += 1;
        }
        let mut host_count = 0usize;
        for port in &device.open_ports {
            for advisory in &port.advisories {
                host_count += 1;
                match severity_rank(&advisory.severity) {
                    3 => advisory_count_critical += 1,
                    2 => advisory_count_high += 1,
                    1 => advisory_count_warning += 1,
                    _ => advisory_count_info += 1,
                }
            }
        }
        if host_count > 0 {
            host_advisory_totals.push((device.display_name.clone(), host_count));
        }
    }

    host_advisory_totals.sort_by(|a, b| b.1.cmp(&a.1));
    let top_affected_hosts: Vec<String> = host_advisory_totals
        .into_iter()
        .take(5)
        .map(|(name, _)| name)
        .collect();

    let profile_str = match &report.profile {
        crate::models::ActiveScanProfile::Quick => "quick",
        crate::models::ActiveScanProfile::Balanced => "balanced",
        crate::models::ActiveScanProfile::Deep => "deep",
    }
    .to_string();

    // ID = scanned_at_iso with characters replaced for safety
    let id = report
        .scanned_at_iso
        .replace([':', '.', '+'], "-")
        .replace('/', "-");

    ScanHistorySummary {
        id,
        scanned_at_iso: report.scanned_at_iso.clone(),
        profile: profile_str,
        requested_targets: report.requested_targets,
        scanned_targets: report.scanned_targets,
        hosts_reachable,
        advisory_count_critical,
        advisory_count_high,
        advisory_count_warning,
        advisory_count_info,
        top_affected_hosts,
    }
}

pub fn save_scan_history_entry(report: &ActiveScanReport) -> Result<ScanHistorySummary, String> {
    let summary = build_summary(report);
    let report_json = serde_json::to_string(report).map_err(|e| e.to_string())?;
    let top_hosts_json =
        serde_json::to_string(&summary.top_affected_hosts).map_err(|e| e.to_string())?;

    let database_path = db_path()?;
    let connection = Connection::open(&database_path).map_err(|e| e.to_string())?;

    connection.execute(
        "INSERT OR REPLACE INTO scan_history (
            id, scanned_at_iso, profile,
            requested_targets, scanned_targets, hosts_reachable,
            advisory_count_critical, advisory_count_high,
            advisory_count_warning, advisory_count_info,
            top_affected_hosts_json, report_json
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
        params![
            summary.id,
            summary.scanned_at_iso,
            summary.profile,
            summary.requested_targets as i64,
            summary.scanned_targets as i64,
            summary.hosts_reachable as i64,
            summary.advisory_count_critical as i64,
            summary.advisory_count_high as i64,
            summary.advisory_count_warning as i64,
            summary.advisory_count_info as i64,
            top_hosts_json,
            report_json,
        ],
    ).map_err(|e| e.to_string())?;

    Ok(summary)
}

pub fn list_scan_history(limit: usize) -> Result<Vec<ScanHistorySummary>, String> {
    let database_path = db_path()?;
    let connection = Connection::open(&database_path).map_err(|e| e.to_string())?;

    let mut stmt = connection
        .prepare(
            "SELECT id, scanned_at_iso, profile,
                requested_targets, scanned_targets, hosts_reachable,
                advisory_count_critical, advisory_count_high,
                advisory_count_warning, advisory_count_info,
                top_affected_hosts_json
             FROM scan_history
             ORDER BY scanned_at_iso DESC
             LIMIT ?1",
        )
        .map_err(|e| e.to_string())?;

    let rows = stmt
        .query_map(params![limit as i64], |row| {
            let top_json: String = row.get(10)?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                top_json,
            ))
        })
        .map_err(|e| e.to_string())?;

    let mut results = Vec::new();
    for row in rows {
        let (id, scanned_at_iso, profile, req, scan, reachable, crit, high, warn, info, top_json) =
            row.map_err(|e| e.to_string())?;
        let top_affected_hosts: Vec<String> =
            serde_json::from_str(&top_json).unwrap_or_default();
        results.push(ScanHistorySummary {
            id,
            scanned_at_iso,
            profile,
            requested_targets: req as usize,
            scanned_targets: scan as usize,
            hosts_reachable: reachable as usize,
            advisory_count_critical: crit as usize,
            advisory_count_high: high as usize,
            advisory_count_warning: warn as usize,
            advisory_count_info: info as usize,
            top_affected_hosts,
        });
    }

    Ok(results)
}

pub fn get_scan_history_entry(id: &str) -> Result<Option<ScanHistoryEntry>, String> {
    let database_path = db_path()?;
    let connection = Connection::open(&database_path).map_err(|e| e.to_string())?;

    let mut stmt = connection
        .prepare(
            "SELECT id, scanned_at_iso, profile,
                requested_targets, scanned_targets, hosts_reachable,
                advisory_count_critical, advisory_count_high,
                advisory_count_warning, advisory_count_info,
                top_affected_hosts_json, report_json
             FROM scan_history
             WHERE id = ?1",
        )
        .map_err(|e| e.to_string())?;

    let mut rows = stmt
        .query_map(params![id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
            ))
        })
        .map_err(|e| e.to_string())?;

    if let Some(row) = rows.next() {
        let (id, scanned_at_iso, profile, req, scan, reachable, crit, high, warn, info, top_json, report_json) =
            row.map_err(|e| e.to_string())?;
        let top_affected_hosts: Vec<String> =
            serde_json::from_str(&top_json).unwrap_or_default();
        let report: ActiveScanReport =
            serde_json::from_str(&report_json).map_err(|e| e.to_string())?;

        Ok(Some(ScanHistoryEntry {
            summary: ScanHistorySummary {
                id,
                scanned_at_iso,
                profile,
                requested_targets: req as usize,
                scanned_targets: scan as usize,
                hosts_reachable: reachable as usize,
                advisory_count_critical: crit as usize,
                advisory_count_high: high as usize,
                advisory_count_warning: warn as usize,
                advisory_count_info: info as usize,
                top_affected_hosts,
            },
            report,
        }))
    } else {
        Ok(None)
    }
}

pub fn delete_scan_history_entry(id: &str) -> Result<(), String> {
    let database_path = db_path()?;
    let connection = Connection::open(&database_path).map_err(|e| e.to_string())?;
    connection
        .execute("DELETE FROM scan_history WHERE id = ?1", params![id])
        .map_err(|e| e.to_string())?;
    Ok(())
}

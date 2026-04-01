use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use serde::Deserialize;

use crate::models::{
    ActiveScanDeviceResult, ActiveScanOptions, ActiveScanProfile, ActiveScanReport, ActiveScanTarget,
    OpenPortFinding, RuleReloadResult, RuleValidationReport, SecurityAdvisory,
};

const QUICK_PORTS: [u16; 3] = [22, 80, 443];
const BALANCED_PORTS: [u16; 11] = [22, 23, 53, 80, 139, 443, 445, 631, 8080, 8443, 9100];
const DEEP_PORTS: [u16; 18] = [
    21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 631, 8080, 8443, 9100, 3389, 5900, 7547,
];

const RULES_FILE_RELATIVE_PATH: &str = "security/advisory-rules.json";

#[derive(Debug, Clone)]
struct RuleStore {
    rules: Vec<AdvisoryRule>,
    warning: Option<String>,
    source_path: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdvisoryRuleFile {
    rules: Vec<AdvisoryRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AdvisoryRule {
    id: String,
    title: String,
    severity: String,
    enabled: bool,
    summary: String,
    recommendation: String,
    references: Vec<String>,
    conditions: RuleConditions,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuleConditions {
    #[serde(default)]
    ports_any: Vec<u16>,
    #[serde(default)]
    version_contains_any: Vec<String>,
    #[serde(default)]
    product_contains_any: Vec<String>,
}

static RULE_STORE: OnceLock<RwLock<RuleStore>> = OnceLock::new();

pub fn initialize_advisory_rules() -> Result<(), String> {
    let store = load_rule_store();
    let warning = store.warning.clone();

    let holder = RULE_STORE.get_or_init(|| RwLock::new(store.clone()));
    if let Ok(mut guard) = holder.write() {
        *guard = store;
    }

    if let Some(warning) = warning {
        return Err(warning);
    }

    Ok(())
}

pub fn reload_advisory_rules_dev() -> Result<RuleReloadResult, String> {
    if !cfg!(debug_assertions) {
        return Err("Rule hot-reload is only enabled in development builds.".to_string());
    }

    let store = load_rule_store();
    let message = store
        .warning
        .clone()
        .unwrap_or_else(|| "Advisory rules reloaded successfully.".to_string());
    let source_path = store.source_path.clone();
    let active_rule_count = store.rules.len();
    let used_fallback = store.warning.is_some();

    let holder = RULE_STORE.get_or_init(|| RwLock::new(store.clone()));
    let mut guard = holder
        .write()
        .map_err(|_| "Advisory rule store lock is poisoned and cannot be reloaded.".to_string())?;
    *guard = store;

    Ok(RuleReloadResult {
        success: !used_fallback,
        used_fallback,
        message,
        active_rule_count,
        source_path,
    })
}

pub fn validate_advisory_rules_json(content: &str) -> RuleValidationReport {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut duplicate_ids = Vec::new();

    let parsed = match serde_json::from_str::<serde_json::Value>(content) {
        Ok(value) => value,
        Err(error) => {
            return RuleValidationReport {
                valid: false,
                total_rules: 0,
                enabled_rules: 0,
                disabled_rules: 0,
                duplicate_ids,
                errors: vec![format!("JSON parse error: {error}")],
                warnings,
            }
        }
    };

    let Some(root_object) = parsed.as_object() else {
        return RuleValidationReport {
            valid: false,
            total_rules: 0,
            enabled_rules: 0,
            disabled_rules: 0,
            duplicate_ids,
            errors: vec!["Top-level JSON value must be an object with a rules array.".to_string()],
            warnings,
        };
    };

    let Some(rules_value) = root_object.get("rules") else {
        return RuleValidationReport {
            valid: false,
            total_rules: 0,
            enabled_rules: 0,
            disabled_rules: 0,
            duplicate_ids,
            errors: vec!["Missing required top-level field: rules.".to_string()],
            warnings,
        };
    };

    let Some(rules_array) = rules_value.as_array() else {
        return RuleValidationReport {
            valid: false,
            total_rules: 0,
            enabled_rules: 0,
            disabled_rules: 0,
            duplicate_ids,
            errors: vec!["Field rules must be an array.".to_string()],
            warnings,
        };
    };

    let mut enabled_rules = 0_usize;
    let mut disabled_rules = 0_usize;
    let mut seen_ids = std::collections::BTreeSet::new();

    for (index, rule) in rules_array.iter().enumerate() {
        let Some(rule_obj) = rule.as_object() else {
            errors.push(format!("Rule {index} must be an object."));
            continue;
        };

        for required in ["id", "title", "severity", "enabled", "conditions", "recommendation", "summary"] {
            if !rule_obj.contains_key(required) {
                errors.push(format!("Rule {index} missing required field: {required}."));
            }
        }

        if !rule_obj
            .get("references")
            .is_some_and(|value| value.is_array())
        {
            warnings.push(format!("Rule {index} should include references as an array."));
        }

        if let Some(id) = rule_obj.get("id").and_then(|value| value.as_str()) {
            if !seen_ids.insert(id.to_string()) {
                duplicate_ids.push(id.to_string());
            }
        }

        let enabled = rule_obj
            .get("enabled")
            .and_then(|value| value.as_bool())
            .unwrap_or(false);

        if enabled {
            enabled_rules += 1;
        } else {
            disabled_rules += 1;
        }

        match rule_obj.get("conditions") {
            Some(conditions) if conditions.is_object() => {
                let cond_obj = conditions.as_object().expect("checked is_object");
                for key in ["portsAny", "versionContainsAny", "productContainsAny"] {
                    if let Some(value) = cond_obj.get(key) {
                        if !value.is_array() {
                            errors.push(format!("Rule {index} conditions.{key} must be an array when present."));
                        }
                    }
                }
            }
            Some(_) => errors.push(format!("Rule {index} conditions must be an object.")),
            None => {}
        }
    }

    if !duplicate_ids.is_empty() {
        duplicate_ids.sort();
        duplicate_ids.dedup();
        errors.push(format!("Duplicate rule IDs found: {}", duplicate_ids.join(", ")));
    }

    RuleValidationReport {
        valid: errors.is_empty(),
        total_rules: rules_array.len(),
        enabled_rules,
        disabled_rules,
        duplicate_ids,
        errors,
        warnings,
    }
}

pub fn run_active_port_scan(
    targets: Vec<ActiveScanTarget>,
    options: Option<ActiveScanOptions>,
) -> Result<ActiveScanReport, String> {
    let scanned_at_iso = Utc::now().to_rfc3339();
    let mut warnings = Vec::new();

    let options = options.unwrap_or(ActiveScanOptions {
        profile: ActiveScanProfile::Balanced,
        max_targets: 12,
    });
    let ports = ports_for_profile(&options.profile);
    let requested_targets = options.max_targets.clamp(1, 50);

    if targets.is_empty() {
        warnings.push("No scan targets were provided.".to_string());
        return Ok(ActiveScanReport {
            scanned_at_iso,
            profile: options.profile,
            requested_targets,
            scanned_targets: 0,
            warnings,
            devices: Vec::new(),
        });
    }

    if targets
        .iter()
        .all(|target| target.discovery_sources.iter().any(|source| source == "Demo"))
    {
        warnings.push(
            "The current inventory is demo-backed, so active scan results are not authoritative for your real network."
                .to_string(),
        );
    }

    let store = current_rule_store()?;
    if let Some(warning) = &store.warning {
        warnings.push(warning.clone());
    }

    let mut handles = Vec::new();
    for target in targets.into_iter().take(requested_targets) {
        let port_list = ports.to_vec();
        let rules = store.rules.clone();
        handles.push(thread::spawn(move || scan_target(target, &port_list, &rules)));
    }

    let mut devices = Vec::new();
    for handle in handles {
        match handle.join() {
            Ok(result) => devices.push(result),
            Err(_) => warnings.push("One active scan worker failed unexpectedly.".to_string()),
        }
    }

    devices.sort_by(|left, right| left.display_name.cmp(&right.display_name));

    Ok(ActiveScanReport {
        scanned_at_iso,
        profile: options.profile,
        requested_targets,
        scanned_targets: devices.len(),
        warnings,
        devices,
    })
}

fn current_rule_store() -> Result<RuleStore, String> {
    let holder = RULE_STORE.get_or_init(|| RwLock::new(load_rule_store()));
    let guard = holder
        .read()
        .map_err(|_| "Advisory rule store lock is poisoned and cannot be read.".to_string())?;
    Ok(guard.clone())
}

fn load_rule_store() -> RuleStore {
    let candidate_paths = candidate_rule_paths();

    for path in candidate_paths {
        if !path.exists() {
            continue;
        }

        match std::fs::read_to_string(&path) {
            Ok(raw) => match serde_json::from_str::<AdvisoryRuleFile>(&raw) {
                Ok(parsed) => {
                    let rules = parsed.rules.into_iter().filter(|rule| rule.enabled).collect::<Vec<_>>();
                    return RuleStore {
                        rules,
                        warning: None,
                        source_path: Some(path.display().to_string()),
                    };
                }
                Err(error) => {
                    return RuleStore {
                        rules: fallback_rules(),
                        warning: Some(format!(
                            "Advisory rule file was invalid at {} and fallback rules were loaded: {error}",
                            path.display()
                        )),
                        source_path: Some(path.display().to_string()),
                    };
                }
            },
            Err(error) => {
                return RuleStore {
                    rules: fallback_rules(),
                    warning: Some(format!(
                        "Advisory rule file could not be read at {} and fallback rules were loaded: {error}",
                        path.display()
                    )),
                    source_path: Some(path.display().to_string()),
                };
            }
        }
    }

    RuleStore {
        rules: fallback_rules(),
        warning: Some(format!(
            "Advisory rule file {} was not found; fallback rules are active.",
            RULES_FILE_RELATIVE_PATH
        )),
        source_path: None,
    }
}

fn candidate_rule_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    paths.push(PathBuf::from(RULES_FILE_RELATIVE_PATH));
    paths.push(PathBuf::from("src-tauri").join(RULES_FILE_RELATIVE_PATH));

    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(parent) = exe_path.parent() {
            paths.push(parent.join(RULES_FILE_RELATIVE_PATH));
            if let Some(grand) = parent.parent() {
                paths.push(grand.join(RULES_FILE_RELATIVE_PATH));
            }
        }
    }

    if let Ok(current_dir) = std::env::current_dir() {
        paths.push(current_dir.join(RULES_FILE_RELATIVE_PATH));
    }

    dedupe_paths(paths)
}

fn dedupe_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut unique = Vec::new();
    for path in paths {
        if !unique.iter().any(|existing: &PathBuf| same_path(existing, &path)) {
            unique.push(path);
        }
    }
    unique
}

fn same_path(left: &Path, right: &Path) -> bool {
    match (left.canonicalize(), right.canonicalize()) {
        (Ok(left_real), Ok(right_real)) => left_real == right_real,
        _ => left == right,
    }
}

fn fallback_rules() -> Vec<AdvisoryRule> {
    vec![
        AdvisoryRule {
            id: "TELNET-EXPOSURE".to_string(),
            title: "Telnet service exposed".to_string(),
            severity: "critical".to_string(),
            enabled: true,
            summary: "Telnet transmits credentials in cleartext and should not remain enabled on modern networks.".to_string(),
            recommendation: "Disable Telnet and replace it with SSH or a vendor-supported secure management interface.".to_string(),
            references: vec!["https://www.cisa.gov/news-events/cybersecurity-advisories".to_string()],
            conditions: RuleConditions {
                ports_any: vec![23],
                version_contains_any: Vec::new(),
                product_contains_any: Vec::new(),
            },
        },
        AdvisoryRule {
            id: "SMB-ATTACK-SURFACE".to_string(),
            title: "SMB management surface detected".to_string(),
            severity: "high".to_string(),
            enabled: true,
            summary: "SMB should be segmented and patched because it remains a common lateral-movement target.".to_string(),
            recommendation: "Limit SMB to trusted admin/workstation segments and verify current patch level.".to_string(),
            references: vec!["https://learn.microsoft.com/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3".to_string()],
            conditions: RuleConditions {
                ports_any: vec![445],
                version_contains_any: Vec::new(),
                product_contains_any: Vec::new(),
            },
        },
    ]
}

fn scan_target(target: ActiveScanTarget, ports: &[u16], rules: &[AdvisoryRule]) -> ActiveScanDeviceResult {
    let scanned_at_iso = Utc::now().to_rfc3339();
    let timeout = Duration::from_millis(160);

    let ip_address: IpAddr = match target.ip_address.parse() {
        Ok(ip_address) => ip_address,
        Err(_) => {
            return ActiveScanDeviceResult {
                device_id: target.device_id,
                display_name: target.display_name,
                ip_address: target.ip_address,
                open_ports: Vec::new(),
                reachable: false,
                warning: Some("Target IP address could not be parsed for scanning.".to_string()),
                scanned_at_iso,
            }
        }
    };

    let mut open_ports = Vec::new();
    let mut reachable = false;

    for port in ports {
        let address = SocketAddr::new(ip_address, *port);
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                reachable = true;
                let (product_hint, version_hint) = fingerprint_service(ip_address, *port, timeout);
                open_ports.push(OpenPortFinding {
                    port: *port,
                    service_hint: service_hint(*port).to_string(),
                    product_hint: product_hint.clone(),
                    version_hint: version_hint.clone(),
                    advisories: correlated_advisories(*port, product_hint.as_deref(), version_hint.as_deref(), rules),
                });
            }
            Err(error) => {
                use std::io::ErrorKind;
                if matches!(error.kind(), ErrorKind::ConnectionRefused | ErrorKind::ConnectionAborted) {
                    reachable = true;
                }
            }
        }
    }

    ActiveScanDeviceResult {
        device_id: target.device_id,
        display_name: target.display_name,
        ip_address: target.ip_address,
        open_ports,
        reachable,
        warning: if !reachable {
            Some("Host did not respond on the scanned TCP ports within the probe timeout.".to_string())
        } else {
            None
        },
        scanned_at_iso,
    }
}

fn ports_for_profile(profile: &ActiveScanProfile) -> &'static [u16] {
    match profile {
        ActiveScanProfile::Quick => &QUICK_PORTS,
        ActiveScanProfile::Balanced => &BALANCED_PORTS,
        ActiveScanProfile::Deep => &DEEP_PORTS,
    }
}

fn service_hint(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        139 => "netbios-session",
        143 => "imap",
        443 => "https",
        445 => "smb",
        631 => "ipp",
        7547 => "cwmp",
        8080 => "http-alt",
        8443 => "https-alt",
        9100 => "jetdirect",
        3389 => "rdp",
        5900 => "vnc",
        _ => "unknown",
    }
}

fn fingerprint_service(ip_address: IpAddr, port: u16, timeout: Duration) -> (Option<String>, Option<String>) {
    let address = SocketAddr::new(ip_address, port);
    let Ok(mut stream) = TcpStream::connect_timeout(&address, timeout) else {
        return (None, None);
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    match port {
        22 => parse_ssh_banner(&mut stream),
        80 | 631 | 8080 => probe_http_server(&mut stream),
        443 | 8443 => (Some("https".to_string()), None),
        445 => (Some("smb".to_string()), None),
        9100 => (Some("jetdirect".to_string()), None),
        23 => (Some("telnet".to_string()), None),
        _ => (Some(service_hint(port).to_string()), None),
    }
}

fn parse_ssh_banner(stream: &mut TcpStream) -> (Option<String>, Option<String>) {
    let mut buffer = [0_u8; 256];
    match stream.read(&mut buffer) {
        Ok(size) if size > 0 => {
            let banner = String::from_utf8_lossy(&buffer[..size]).trim().to_string();
            let version_hint = banner
                .split('-')
                .nth(2)
                .map(|value| value.split_whitespace().next().unwrap_or(value).to_string());
            (Some("ssh".to_string()), version_hint.or(Some(banner)))
        }
        _ => (Some("ssh".to_string()), None),
    }
}

fn probe_http_server(stream: &mut TcpStream) -> (Option<String>, Option<String>) {
    let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: pulselan.local\r\n\r\n");
    let mut buffer = [0_u8; 512];
    match stream.read(&mut buffer) {
        Ok(size) if size > 0 => {
            let response = String::from_utf8_lossy(&buffer[..size]);
            let server_header = response
                .lines()
                .find(|line| line.to_ascii_lowercase().starts_with("server:"))
                .and_then(|line| line.split_once(':').map(|(_, value)| value.trim().to_string()))
                .filter(|value| !value.is_empty());
            (Some("http".to_string()), server_header)
        }
        _ => (Some("http".to_string()), None),
    }
}

fn correlated_advisories(
    port: u16,
    product_hint: Option<&str>,
    version_hint: Option<&str>,
    rules: &[AdvisoryRule],
) -> Vec<SecurityAdvisory> {
    let version_lower = version_hint.unwrap_or_default().to_ascii_lowercase();
    let product_lower = product_hint.unwrap_or_default().to_ascii_lowercase();

    rules
        .iter()
        .filter(|rule| rule.enabled)
        .filter(|rule| rule.conditions.ports_any.is_empty() || rule.conditions.ports_any.contains(&port))
        .filter(|rule| {
            rule.conditions.version_contains_any.is_empty()
                || rule
                    .conditions
                    .version_contains_any
                    .iter()
                    .any(|needle| version_lower.contains(&needle.to_ascii_lowercase()))
        })
        .filter(|rule| {
            rule.conditions.product_contains_any.is_empty()
                || rule
                    .conditions
                    .product_contains_any
                    .iter()
                    .any(|needle| product_lower.contains(&needle.to_ascii_lowercase()))
        })
        .map(|rule| SecurityAdvisory {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity.clone(),
            summary: rule.summary.clone(),
            remediation: rule.recommendation.clone(),
            references: rule.references.clone(),
        })
        .collect()
}

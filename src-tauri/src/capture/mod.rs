use std::path::Path;

use crate::models::{CaptureStatus, InterfaceInfo};

pub fn detect_capture_status() -> CaptureStatus {
    let npcap_installed = is_npcap_installed();
    let can_capture = !cfg!(target_os = "windows") || npcap_installed;
    let message = if can_capture {
        "Passive metadata capture can start after the user selects one or more interfaces.".to_string()
    } else {
        "Npcap was not detected. PulseLAN is staying in demo mode until the driver is installed.".to_string()
    };

    CaptureStatus {
        npcap_installed,
        can_capture,
        demo_mode_reason: (!can_capture).then(|| {
            "Install Npcap on Windows to enable live metadata capture. Payload inspection remains disabled by default.".to_string()
        }),
        router_flow_configured: false,
        ntopng_connected: false,
        ntopng_state: "disconnected".to_string(),
        ntopng_message: "ntopng is not configured.".to_string(),
        message,
    }
}

pub fn enumerate_interfaces() -> Vec<InterfaceInfo> {
    let capture_status = detect_capture_status();

    #[cfg(target_os = "windows")]
    {
        return ipconfig::get_adapters()
            .map(|adapters| {
                adapters
                    .into_iter()
                    .map(|adapter| {
                        let friendly_name = adapter.friendly_name().to_string();
                        let name = friendly_name.clone();
                        let lower_name = friendly_name.to_ascii_lowercase();
                        let is_wireless = lower_name.contains("wi-fi")
                            || lower_name.contains("wifi")
                            || lower_name.contains("wlan")
                            || lower_name.contains("wireless");
                        let is_loopback = adapter.ip_addresses().iter().all(|item| item.is_loopback());
                        let supports_capture = !is_loopback && capture_status.can_capture;
                        let ipv4 = adapter
                            .ip_addresses()
                            .iter()
                            .filter(|item| item.is_ipv4())
                            .map(ToString::to_string)
                            .collect::<Vec<_>>();
                        let ipv6 = adapter
                            .ip_addresses()
                            .iter()
                            .filter(|item| item.is_ipv6())
                            .map(ToString::to_string)
                            .collect::<Vec<_>>();
                        let dns_servers = adapter
                            .dns_servers()
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>();
                        let gateway = adapter.gateways().first().map(ToString::to_string);
                        let subnet_mask = None;
                        let link_speed_mbps = adapter
                            .transmit_link_speed()
                            .try_into()
                            .ok()
                            .map(|value: u64| (value / 1_000_000) as u32)
                            .filter(|value| *value > 0);
                        let mac_address = adapter
                            .physical_address()
                            .filter(|value| !value.is_empty())
                            .map(|bytes| {
                                bytes
                                    .iter()
                                    .map(|value| format!("{value:02X}"))
                                    .collect::<Vec<_>>()
                                    .join("-")
                            })
                            .unwrap_or_else(|| "Unavailable".to_string());

                        InterfaceInfo {
                            id: format!("if-{}", adapter.adapter_name()),
                            name,
                            friendly_name,
                            description: adapter.description().to_string(),
                            mac_address,
                            ipv4,
                            ipv6,
                            dns_servers,
                            gateway,
                            subnet_mask,
                            link_speed_mbps,
                            wifi_ssid: None,
                            is_wireless,
                            is_loopback,
                            supports_capture,
                            capture_readiness: if is_loopback {
                                "unsupported".to_string()
                            } else if supports_capture {
                                "ready".to_string()
                            } else {
                                "driver-missing".to_string()
                            },
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
    }

    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

fn is_npcap_installed() -> bool {
    if !cfg!(target_os = "windows") {
        return true;
    }

    [
        r"C:\Program Files\Npcap\NPFInstall.exe",
        r"C:\Program Files\Npcap\NPFInstall.exe",
        r"C:\Windows\System32\Npcap\Packet.dll",
        r"C:\Windows\System32\wpcap.dll",
        r"C:\Program Files\Npcap\wpcap.dll",
    ]
    .iter()
    .any(|candidate| Path::new(candidate).exists())
}

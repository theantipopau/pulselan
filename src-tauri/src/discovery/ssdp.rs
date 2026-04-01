use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::inventory::model::DiscoveryObservation;

pub fn scan_ssdp() -> Result<Vec<DiscoveryObservation>, String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| format!("Failed to bind SSDP socket: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|error| format!("Failed to set SSDP timeout: {error}"))?;

    let payload = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n",
        "\r\n"
    );

    socket
        .send_to(payload.as_bytes(), "239.255.255.250:1900")
        .map_err(|error| format!("Failed to send SSDP discovery packet: {error}"))?;

    let deadline = Instant::now() + Duration::from_millis(1200);
    let mut buffer = [0_u8; 4096];
    let mut observations = Vec::new();

    while Instant::now() < deadline {
        match socket.recv_from(&mut buffer) {
            Ok((size, source)) => {
                let response = String::from_utf8_lossy(&buffer[..size]);
                if let Some(observation) = parse_ssdp_response(&response, source) {
                    observations.push(observation);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock || error.kind() == std::io::ErrorKind::TimedOut => {
                continue;
            }
            Err(error) => return Err(format!("Failed while reading SSDP responses: {error}")),
        }
    }

    Ok(observations)
}

fn parse_ssdp_response(response: &str, source: SocketAddr) -> Option<DiscoveryObservation> {
    let mut headers = BTreeMap::new();
    for line in response.lines().skip(1) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (name, value) = trimmed.split_once(':')?;
        headers.insert(name.trim().to_ascii_uppercase(), value.trim().to_string());
    }

    let mut observation = DiscoveryObservation::new("SSDP");
    observation.ip_address = Some(source.ip().to_string());
    observation.hostname = headers
        .get("LOCATION")
        .and_then(|value| value.split('/').nth(2))
        .and_then(|value| value.split(':').next())
        .map(|value| value.to_string());
    observation.service_names = [headers.get("ST"), headers.get("SERVER"), headers.get("USN")]
        .into_iter()
        .flatten()
        .map(|value| value.to_string())
        .collect();
    observation.evidence.push("Responded to an SSDP/UPnP M-SEARCH discovery query.".to_string());
    if observation.service_names.is_empty() && observation.hostname.is_none() {
        return None;
    }

    Some(observation)
}

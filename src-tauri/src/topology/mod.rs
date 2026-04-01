use crate::models::{DeviceClass, DeviceRecord, TopologyEdge, TopologyNode};

pub fn demo_topology() -> (Vec<TopologyNode>, Vec<TopologyEdge>) {
    let nodes = vec![
        TopologyNode { id: "wan".into(), label: "Internet".into(), node_type: "internet".into(), inferred: false, health: "healthy".into() },
        TopologyNode { id: "dev-router".into(), label: "Main Gateway".into(), node_type: "gateway".into(), inferred: false, health: "busy".into() },
        TopologyNode { id: "agg-switch".into(), label: "Inferred Core Switch".into(), node_type: "switch".into(), inferred: true, health: "healthy".into() },
        TopologyNode { id: "dev-ap".into(), label: "Hallway Access Point".into(), node_type: "ap".into(), inferred: false, health: "healthy".into() },
        TopologyNode { id: "dev-laptop-a".into(), label: "Admissions Laptop".into(), node_type: "device".into(), inferred: true, health: "healthy".into() },
        TopologyNode { id: "dev-phone-a".into(), label: "Office iPhone".into(), node_type: "device".into(), inferred: true, health: "healthy".into() },
        TopologyNode { id: "dev-console".into(), label: "Lab Xbox".into(), node_type: "device".into(), inferred: true, health: "busy".into() },
        TopologyNode { id: "dev-nas".into(), label: "Media NAS".into(), node_type: "device".into(), inferred: false, health: "busy".into() },
    ];

    let edges = vec![
        TopologyEdge { id: "edge-1".into(), source: "wan".into(), target: "dev-router".into(), relationship: "uplink".into(), inferred: false },
        TopologyEdge { id: "edge-2".into(), source: "dev-router".into(), target: "agg-switch".into(), relationship: "inferred".into(), inferred: true },
        TopologyEdge { id: "edge-3".into(), source: "agg-switch".into(), target: "dev-ap".into(), relationship: "wired".into(), inferred: true },
        TopologyEdge { id: "edge-4".into(), source: "dev-ap".into(), target: "dev-laptop-a".into(), relationship: "wireless".into(), inferred: true },
        TopologyEdge { id: "edge-5".into(), source: "dev-ap".into(), target: "dev-phone-a".into(), relationship: "wireless".into(), inferred: true },
        TopologyEdge { id: "edge-6".into(), source: "agg-switch".into(), target: "dev-console".into(), relationship: "wired".into(), inferred: true },
        TopologyEdge { id: "edge-7".into(), source: "agg-switch".into(), target: "dev-nas".into(), relationship: "wired".into(), inferred: true },
    ];

    (nodes, edges)
}

#[allow(dead_code)]
pub fn topology_from_devices(devices: &[DeviceRecord]) -> (Vec<TopologyNode>, Vec<TopologyEdge>) {
    let mut nodes = vec![TopologyNode {
        id: "wan".into(),
        label: "Internet".into(),
        node_type: "internet".into(),
        inferred: false,
        health: "healthy".into(),
    }];
    let mut edges = Vec::new();

    for device in devices {
        let node_type = match device.device_class {
            DeviceClass::Router => "gateway",
            DeviceClass::Switch => "switch",
            DeviceClass::WifiAccessPoint => "ap",
            _ => "device",
        };
        let health = if device.current_download_mbps + device.current_upload_mbps > 150.0 {
            "busy"
        } else {
            "healthy"
        };

        nodes.push(TopologyNode {
            id: device.id.clone(),
            label: device.display_name.clone(),
            node_type: node_type.to_string(),
            inferred: device.inferred,
            health: health.to_string(),
        });
    }

    let gateway_ids = devices
        .iter()
        .filter(|device| matches!(device.device_class, DeviceClass::Router))
        .map(|device| device.id.clone())
        .collect::<Vec<_>>();

    for gateway_id in &gateway_ids {
        edges.push(TopologyEdge {
            id: format!("edge-wan-{gateway_id}"),
            source: "wan".into(),
            target: gateway_id.clone(),
            relationship: "uplink".into(),
            inferred: false,
        });
    }

    for device in devices {
        if let Some(upstream_id) = &device.upstream_id {
            if !upstream_id.is_empty() {
                edges.push(TopologyEdge {
                    id: format!("edge-{}-{}", upstream_id, device.id),
                    source: upstream_id.clone(),
                    target: device.id.clone(),
                    relationship: if device.connection_type_guess == "wireless" {
                        "wireless".into()
                    } else {
                        "wired".into()
                    },
                    inferred: device.inferred,
                });
                continue;
            }
        }

        if let Some(gateway_id) = gateway_ids.first() {
            if gateway_id != &device.id {
                edges.push(TopologyEdge {
                    id: format!("edge-{}-{}", gateway_id, device.id),
                    source: gateway_id.clone(),
                    target: device.id.clone(),
                    relationship: if device.connection_type_guess == "wireless" {
                        "wireless".into()
                    } else {
                        "inferred".into()
                    },
                    inferred: true,
                });
            }
        }
    }

    (nodes, edges)
}

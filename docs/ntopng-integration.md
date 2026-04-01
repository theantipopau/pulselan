# ntopng Integration Plan

PulseLAN will treat ntopng as an optional traffic authority, while PulseLAN remains the discovery, enrichment, scanning, and operator workflow layer.

## Goals

- Use ntopng as an optional REST data source for hosts, traffic counters, and flows.
- Preserve current local discovery and active scan behavior.
- Merge ntopng traffic visibility into existing PulseLAN inventory models without replacing them.
- Degrade gracefully when ntopng is unavailable or partially configured.

## Proposed module shape

```text
src-tauri/
  src/
    flows/
      mod.rs
      ntopng.rs
```

`ntopng.rs` currently contains configuration, snapshot, merge-hint, and timeline-mapping stubs only. It introduces no runtime dependency.

## Source-of-truth model

- Discovery identity: PulseLAN
- Traffic and flows: ntopng when configured and reachable
- Enrichment, advisories, history, exports, comparison: PulseLAN

## Polling

- Default interval: 5 seconds
- Acceptable range: 5-10 seconds
- Use jittered polling later to avoid synchronized bursts
- Cache the last successful snapshot and surface stale-data warnings rather than clearing traffic panels immediately

## Authentication and storage

- Store ntopng endpoint metadata in app settings
- Store credentials or tokens via OS-backed secret storage when implemented
- Never write cleartext secrets into SQLite history or exported reports
- Support TLS verification by default, with an explicit development override only if the operator chooses it

## Matching order

1. IP address
2. MAC address
3. Hostname
4. Vendor fallback

Vendor-only matches should remain low-confidence and should not override a stronger existing identity.

## Merge strategy

- Keep PulseLAN discovery inventory as the canonical device list
- Attach ntopng host and flow metrics onto matched devices
- Create traffic-only orphan records only as a future optional view, not as default inventory rows
- Prefer ntopng counters for throughput and flow summaries when present
- Preserve PulseLAN-generated confidence labels, inferred relationships, and scan history independently of ntopng health

## Fallback behavior

- If ntopng is disabled: remain on current PulseLAN behavior
- If ntopng is unreachable: keep the last successful traffic snapshot and show a warning
- If auth fails: disable ntopng polling, surface a clear operator error, and keep local discovery live
- If host matching is ambiguous: keep the traffic data detached until a higher-confidence mapping exists

## Incremental implementation order

1. Add settings model and secure secret storage
2. Add ntopng REST client and polling task
3. Map ntopng hosts and flows into snapshot-level traffic models
4. Surface source badges showing when traffic comes from ntopng
5. Add health and latency indicators for the ntopng data source

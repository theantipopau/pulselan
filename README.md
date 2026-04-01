<p align="center">
	<img src="./assets/logo.png" alt="PulseLAN Logo" width="160"/>
</p>

# PulseLAN

PulseLAN is a Windows-first Tauri desktop application for defensive local-network observability. It combines live discovery, local-first active scanning, scan history, comparison workflows, and export tooling into a polished operator dashboard that stays honest about what is inferred, what is live, and what is unavailable.

## Features

- Live local-network discovery from ARP, mDNS, SSDP, and interface metadata with explicit demo fallback behavior.
- Active vulnerability scanning with quick, balanced, and deep profiles.
- Local-only JSON and CSV exports with severity and scope filtering.
- SQLite-backed scan history with review, delete, and comparison workflows.
- Comparison views for severity deltas, introduced findings, resolved findings, and hosts with changed exposure.
- Data-driven advisory rule system with development reload and validation tooling.

## Screenshots

- App overview mock: [public/pulselan-overview-mock.svg](public/pulselan-overview-mock.svg)
- Desktop capture placeholders: add Overview, Vulnerabilities, History, and Comparison screenshots here as the UI stabilizes.

## Getting Started

PulseLAN currently targets Windows first.

### Prerequisites

- Node.js 20+
- Rust stable with Cargo
- Microsoft Visual Studio C++ Build Tools
- WebView2 runtime
- Npcap in WinPcap-compatible mode for live capture features

### Install dependencies

```powershell
cmd /c npm install
```

### Run in development

```powershell
cmd /c npm run tauri dev
```

### Build production artifacts

```powershell
cmd /c npm run tauri build
```

Npcap is optional for early UI work, but PulseLAN will honestly fall back to demo behavior when live capture prerequisites are missing.

## Architecture Overview

- Frontend: React 19, TypeScript, Tailwind, Zustand, Recharts
- Desktop shell: Tauri v2
- Backend: Rust modules for discovery, scanning, advisory correlation, analytics, storage, alerts, and topology
- Storage: local SQLite for retained history and rollups
- Data philosophy: local-first by default, with optional future traffic authority integrations such as ntopng

High-level structure:

```text
src/
	app/ components/ hooks/ pages/ services/ store/ types/ utils/
src-tauri/
	src/
		api/ alerts/ analytics/ capture/ discovery/ flows/ heuristics/
		parsers/ speedtest/ storage/ topology/
docs/
assets/
```

The ntopng integration plan and non-breaking stub module live in [docs/ntopng-integration.md](docs/ntopng-integration.md) and [src-tauri/src/flows/ntopng.rs](src-tauri/src/flows/ntopng.rs).

## Safety / Intended Use

PulseLAN is intentionally scoped to defensive monitoring and administration on networks the operator owns or administers.

- It does not implement exploit delivery, credential theft, payload harvesting, packet injection, Wi-Fi cracking, MITM, or stealth capabilities.
- It keeps analysis local by default.
- It focuses on visibility, classification, advisories, and operator workflows rather than offensive tradecraft.
- It labels inferred identity and fallback states explicitly so the UI does not overclaim confidence.

## Roadmap

### Current stage

- Discovery, inventory heuristics, dashboard shell, active scanning, exports, advisory rule tooling, SQLite-backed scan history, and comparison workflow are in place.

### Next

- Desktop validation against more real advisory-producing targets
- Topology canvas and richer per-device drill-down
- Broader flow ingestion and retention controls
- Optional ntopng-based traffic authority integration
- Additional secure settings and operator-facing data-source health indicators

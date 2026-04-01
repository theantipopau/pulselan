import { invoke } from '@tauri-apps/api/core';
import { getDemoBootstrap } from './demo-data';
import type {
  ActiveScanOptions,
  ActiveScanReport,
  ActiveScanTarget,
  AppBootstrap,
  NtopngConfigInput,
  NtopngInterfaceSummary,
  NtopngStatus,
  RuleReloadResult,
  RuleValidationReport,
  ScanHistoryEntry,
  ScanHistorySummary,
} from '../types/domain';

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function loadBootstrap(): Promise<AppBootstrap> {
  return fetchBootstrap('get_app_bootstrap');
}

export async function refreshDiscoverySnapshot(): Promise<AppBootstrap> {
  return fetchBootstrap('refresh_discovery');
}

export async function runActiveScan(targets: ActiveScanTarget[], options?: ActiveScanOptions): Promise<ActiveScanReport> {
  if (!isTauriRuntime()) {
    const profile = options?.profile ?? 'balanced';
    const requestedTargets = options?.maxTargets ?? targets.length;
    return {
      scannedAtIso: new Date().toISOString(),
      profile,
      requestedTargets,
      scannedTargets: Math.min(targets.length, requestedTargets),
      warnings: ['Active scan is only available in the Tauri desktop runtime.', options ? `Requested profile: ${options.profile}` : ''].filter(Boolean),
      devices: targets.map((target) => ({
        deviceId: target.deviceId,
        displayName: target.displayName,
        ipAddress: target.ipAddress,
        openPorts: [],
        reachable: false,
        warning: 'Preview mode cannot perform active network scanning.',
        scannedAtIso: new Date().toISOString(),
      })),
    };
  }

  return invoke<ActiveScanReport>('run_active_scan', { targets, options });
}

export async function reloadAdvisoryRulesDev(): Promise<RuleReloadResult> {
  if (!isTauriRuntime()) {
    return {
      success: false,
      usedFallback: true,
      message: 'Rule reload is only available in the Tauri desktop runtime.',
      activeRuleCount: 0,
    };
  }

  return invoke<RuleReloadResult>('reload_advisory_rules');
}

export async function validateAdvisoryRules(content: string): Promise<RuleValidationReport> {
  if (!isTauriRuntime()) {
    return {
      valid: false,
      totalRules: 0,
      enabledRules: 0,
      disabledRules: 0,
      duplicateIds: [],
      errors: ['Validation command is only available in the Tauri desktop runtime.'],
      warnings: [],
    };
  }

  return invoke<RuleValidationReport>('validate_advisory_rules', { content });
}

// ── ntopng integration ───────────────────────────────────────────────────────

export async function testNtopngConnection(config: NtopngConfigInput): Promise<NtopngStatus> {
  if (!isTauriRuntime()) {
    return {
      configured: false,
      connected: false,
      state: 'disconnected',
      message: 'ntopng connection tests are only available in the Tauri desktop runtime.',
      pollingIntervalSeconds: config.pollingIntervalSeconds,
    };
  }

  return invoke<NtopngStatus>('test_ntopng_connection', { config });
}

export async function listNtopngInterfaces(): Promise<NtopngInterfaceSummary[]> {
  if (!isTauriRuntime()) {
    return [];
  }

  return invoke<NtopngInterfaceSummary[]>('list_ntopng_interfaces');
}

export async function saveNtopngConfig(config: NtopngConfigInput): Promise<NtopngStatus> {
  if (!isTauriRuntime()) {
    return {
      configured: config.enabled,
      connected: false,
      state: 'disconnected',
      message: 'ntopng config can only be applied in the Tauri desktop runtime.',
      selectedIfid: config.selectedIfid,
      pollingIntervalSeconds: config.pollingIntervalSeconds,
    };
  }

  return invoke<NtopngStatus>('save_ntopng_config', { config });
}

export async function getNtopngStatus(): Promise<NtopngStatus> {
  if (!isTauriRuntime()) {
    return {
      configured: false,
      connected: false,
      state: 'disconnected',
      message: 'ntopng status is only available in the Tauri desktop runtime.',
      pollingIntervalSeconds: 5,
    };
  }

  return invoke<NtopngStatus>('get_ntopng_status');
}

// ── Scan history ──────────────────────────────────────────────────────────────

const HISTORY_DEMO_KEY = 'pulselan_scan_history_demo';
const HISTORY_DEMO_ENTRIES_KEY = 'pulselan_scan_history_demo_entries';

function demoHistoryStore(): ScanHistorySummary[] {
  try {
    const raw = localStorage.getItem(HISTORY_DEMO_KEY);
    return raw ? (JSON.parse(raw) as ScanHistorySummary[]) : [];
  } catch {
    return [];
  }
}

function demoHistorySave(summaries: ScanHistorySummary[]): void {
  try {
    localStorage.setItem(HISTORY_DEMO_KEY, JSON.stringify(summaries.slice(0, 50)));
  } catch {
    // best-effort
  }
}

function demoHistoryEntryStore(): Record<string, ScanHistoryEntry> {
  try {
    const raw = localStorage.getItem(HISTORY_DEMO_ENTRIES_KEY);
    return raw ? (JSON.parse(raw) as Record<string, ScanHistoryEntry>) : {};
  } catch {
    return {};
  }
}

function demoHistoryEntrySave(entries: Record<string, ScanHistoryEntry>): void {
  try {
    localStorage.setItem(HISTORY_DEMO_ENTRIES_KEY, JSON.stringify(entries));
  } catch {
    // best-effort
  }
}

export async function saveScanHistory(report: ActiveScanReport): Promise<ScanHistorySummary> {
  if (!isTauriRuntime()) {
    // Build and persist the entry locally for preview-mode verification.
    const id = report.scannedAtIso.replace(/[:.+/]/g, '-');
    const summary: ScanHistorySummary = {
      id,
      scannedAtIso: report.scannedAtIso,
      profile: report.profile,
      requestedTargets: report.requestedTargets,
      scannedTargets: report.scannedTargets,
      hostsReachable: report.devices.filter((d) => d.reachable).length,
      advisoryCountCritical: 0,
      advisoryCountHigh: 0,
      advisoryCountWarning: 0,
      advisoryCountInfo: 0,
      topAffectedHosts: [],
    };
    // Count severities
    for (const device of report.devices) {
      for (const port of device.openPorts) {
        for (const advisory of port.advisories) {
          const sev = advisory.severity.toLowerCase();
          if (sev === 'critical') summary.advisoryCountCritical++;
          else if (sev === 'high') summary.advisoryCountHigh++;
          else if (sev === 'warning' || sev === 'medium') summary.advisoryCountWarning++;
          else summary.advisoryCountInfo++;
        }
      }
    }
    // Top affected hosts
    const hostCounts = new Map<string, number>();
    for (const device of report.devices) {
      const count = device.openPorts.reduce((n, p) => n + p.advisories.length, 0);
      if (count > 0) hostCounts.set(device.displayName, count);
    }
    summary.topAffectedHosts = [...hostCounts.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5)
      .map(([name]) => name);

    const existing = demoHistoryStore().filter((s) => s.id !== id);
    demoHistorySave([summary, ...existing]);
    const entries = demoHistoryEntryStore();
    entries[id] = { summary, report };
    demoHistoryEntrySave(entries);
    return summary;
  }

  return invoke<ScanHistorySummary>('save_scan_history', { report });
}

export async function listScanHistory(limit = 50): Promise<ScanHistorySummary[]> {
  if (!isTauriRuntime()) {
    return demoHistoryStore().slice(0, limit);
  }
  return invoke<ScanHistorySummary[]>('list_scan_history_entries', { limit });
}

export async function getScanHistoryEntry(id: string): Promise<ScanHistoryEntry | null> {
  if (!isTauriRuntime()) {
    return demoHistoryEntryStore()[id] ?? null;
  }
  return invoke<ScanHistoryEntry | null>('get_scan_history_entry_by_id', { id });
}

export async function deleteScanHistoryEntry(id: string): Promise<void> {
  if (!isTauriRuntime()) {
    demoHistorySave(demoHistoryStore().filter((s) => s.id !== id));
    const entries = demoHistoryEntryStore();
    delete entries[id];
    demoHistoryEntrySave(entries);
    return;
  }
  return invoke<void>('delete_scan_history_entry_by_id', { id });
}

async function fetchBootstrap(command: 'get_app_bootstrap' | 'refresh_discovery'): Promise<AppBootstrap> {
  if (!isTauriRuntime()) {
    return getDemoBootstrap();
  }

  try {
    return await invoke<AppBootstrap>(command);
  } catch {
    return getDemoBootstrap();
  }
}

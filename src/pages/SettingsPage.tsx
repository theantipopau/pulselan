import { useEffect, useMemo, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { useAppStore } from '../store/app-store';
import {
  getNtopngStatus,
  listNtopngInterfaces,
  saveNtopngConfig,
  testNtopngConnection,
} from '../services/tauri';
import type { AppBootstrap, NtopngConfigInput, NtopngInterfaceSummary, NtopngStatus } from '../types/domain';

interface SettingsPageProps {
  bootstrap: AppBootstrap;
}

function defaultConfig(bootstrap: AppBootstrap): NtopngConfigInput {
  return {
    enabled: bootstrap.captureStatus.ntopngConnected,
    baseUrl: '',
    username: '',
    password: '',
    selectedIfid: undefined,
    pollingIntervalSeconds: 5,
    verifyTls: true,
  };
}

function statusClass(state: string): string {
  const normalized = state.toLowerCase();
  if (normalized === 'connected') return 'border-emerald-400/30 bg-emerald-400/10 text-emerald-100';
  if (normalized === 'error') return 'border-rose-400/30 bg-rose-400/10 text-rose-100';
  if (normalized === 'connecting') return 'border-amber-400/30 bg-amber-400/10 text-amber-100';
  return 'border-line bg-white/5 text-muted';
}

export function SettingsPage({ bootstrap }: SettingsPageProps) {
  const refreshDiscovery = useAppStore((state) => state.refreshDiscovery);
  const [config, setConfig] = useState<NtopngConfigInput>(() => defaultConfig(bootstrap));
  const [interfaces, setInterfaces] = useState<NtopngInterfaceSummary[]>([]);
  const [status, setStatus] = useState<NtopngStatus>({
    configured: bootstrap.captureStatus.ntopngConnected,
    connected: bootstrap.captureStatus.ntopngConnected,
    state: bootstrap.captureStatus.ntopngState,
    message: bootstrap.captureStatus.ntopngMessage,
    pollingIntervalSeconds: 5,
  });
  const [isSaving, setIsSaving] = useState(false);
  const [isTesting, setIsTesting] = useState(false);
  const [isLoadingInterfaces, setIsLoadingInterfaces] = useState(false);

  useEffect(() => {
    void getNtopngStatus().then(setStatus).catch(() => undefined);

    const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
    if (!isTauri) {
      return;
    }

    let unlisten: (() => void) | undefined;
    void listen<NtopngStatus>('ntopng://status', (event) => {
      setStatus(event.payload);
    }).then((cleanup) => {
      unlisten = cleanup;
    }).catch(() => undefined);

    return () => {
      if (unlisten) {
        unlisten();
      }
    };
  }, []);

  const canSubmit = useMemo(() => {
    if (!config.enabled) return true;
    return config.baseUrl.trim().length > 0 && config.username.trim().length > 0;
  }, [config.baseUrl, config.enabled, config.username]);

  async function handleTestConnection() {
    setIsTesting(true);
    try {
      const result = await testNtopngConnection(config);
      setStatus(result);
      const list = await listNtopngInterfaces();
      setInterfaces(list);
      if (!config.selectedIfid && list.length > 0) {
        setConfig((previous) => ({ ...previous, selectedIfid: list[0].ifid }));
      }
    } catch (error) {
      setStatus((previous) => ({
        ...previous,
        connected: false,
        state: 'error',
        message: error instanceof Error ? error.message : 'Failed to connect to ntopng.',
      }));
    } finally {
      setIsTesting(false);
    }
  }

  async function handleLoadInterfaces() {
    setIsLoadingInterfaces(true);
    try {
      const list = await listNtopngInterfaces();
      setInterfaces(list);
      if (!config.selectedIfid && list.length > 0) {
        setConfig((previous) => ({ ...previous, selectedIfid: list[0].ifid }));
      }
    } finally {
      setIsLoadingInterfaces(false);
    }
  }

  async function handleSaveConfig() {
    if (!canSubmit) return;
    setIsSaving(true);
    try {
      const result = await saveNtopngConfig(config);
      setStatus(result);
      await refreshDiscovery();
    } catch (error) {
      setStatus((previous) => ({
        ...previous,
        connected: false,
        state: 'error',
        message: error instanceof Error ? error.message : 'Failed saving ntopng configuration.',
      }));
    } finally {
      setIsSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <section className="glass-panel p-6">
        <div className="metric-label">Data source settings</div>
        <h3 className="mt-2 font-display text-2xl font-semibold">ntopng integration</h3>
        <p className="mt-2 max-w-3xl text-sm text-muted">
          Optional traffic authority source. PulseLAN keeps discovery and enrichment while ntopng can drive live traffic and flow telemetry.
        </p>

        <div className="mt-4 rounded-2xl border p-4 text-sm leading-6 text-text">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold">Connection state</span>
            <span className={`rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.16em] ${statusClass(status.state)}`}>
              {status.state}
            </span>
          </div>
          <p className="mt-2 text-muted">{status.message}</p>
        </div>
      </section>

      <section className="glass-panel grid gap-4 p-6 lg:grid-cols-2">
        <label className="space-y-2 text-sm">
          <span className="text-muted">Base URL</span>
          <input
            value={config.baseUrl}
            onChange={(event) => setConfig((previous) => ({ ...previous, baseUrl: event.target.value }))}
            placeholder="https://192.168.1.1:3000"
            className="w-full rounded-2xl border border-line bg-white/5 px-4 py-3 text-text outline-none"
          />
        </label>

        <label className="space-y-2 text-sm">
          <span className="text-muted">Username</span>
          <input
            value={config.username}
            onChange={(event) => setConfig((previous) => ({ ...previous, username: event.target.value }))}
            className="w-full rounded-2xl border border-line bg-white/5 px-4 py-3 text-text outline-none"
          />
        </label>

        <label className="space-y-2 text-sm">
          <span className="text-muted">Password</span>
          <input
            type="password"
            value={config.password}
            onChange={(event) => setConfig((previous) => ({ ...previous, password: event.target.value }))}
            className="w-full rounded-2xl border border-line bg-white/5 px-4 py-3 text-text outline-none"
          />
        </label>

        <label className="space-y-2 text-sm">
          <span className="text-muted">Polling interval (seconds)</span>
          <input
            type="number"
            min={5}
            max={10}
            value={config.pollingIntervalSeconds}
            onChange={(event) => setConfig((previous) => ({
              ...previous,
              pollingIntervalSeconds: Number(event.target.value) || 5,
            }))}
            className="w-full rounded-2xl border border-line bg-white/5 px-4 py-3 text-text outline-none"
          />
        </label>

        <label className="flex items-center gap-3 text-sm text-text">
          <input
            type="checkbox"
            checked={config.enabled}
            onChange={(event) => setConfig((previous) => ({ ...previous, enabled: event.target.checked }))}
          />
          Enable ntopng integration
        </label>

        <label className="flex items-center gap-3 text-sm text-text">
          <input
            type="checkbox"
            checked={config.verifyTls}
            onChange={(event) => setConfig((previous) => ({ ...previous, verifyTls: event.target.checked }))}
          />
          Verify TLS certificate
        </label>
      </section>

      <section className="glass-panel p-6">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void handleTestConnection()}
            disabled={isTesting || !canSubmit}
            className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.16em] text-text transition hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isTesting ? 'Testing...' : 'Test connection'}
          </button>

          <button
            type="button"
            onClick={() => void handleLoadInterfaces()}
            disabled={isLoadingInterfaces}
            className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.16em] text-text transition hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isLoadingInterfaces ? 'Loading...' : 'List interfaces'}
          </button>

          <button
            type="button"
            onClick={() => void handleSaveConfig()}
            disabled={isSaving || !canSubmit}
            className="rounded-full border border-cyan-300/40 bg-cyan-400/10 px-4 py-2 text-xs font-semibold uppercase tracking-[0.16em] text-cyan-100 transition hover:bg-cyan-400/20 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {isSaving ? 'Saving...' : 'Save config'}
          </button>
        </div>

        <div className="mt-4">
          <label className="space-y-2 text-sm">
            <span className="text-muted">Interface</span>
            <select
              value={config.selectedIfid ?? ''}
              onChange={(event) => setConfig((previous) => ({ ...previous, selectedIfid: event.target.value || undefined }))}
              className="w-full max-w-md rounded-2xl border border-line bg-white/5 px-4 py-3 text-text outline-none"
            >
              <option value="">Auto-select first interface</option>
              {interfaces.map((item) => (
                <option key={item.ifid} value={item.ifid}>
                  {item.name} ({item.ifid})
                </option>
              ))}
            </select>
          </label>
        </div>
      </section>
    </div>
  );
}

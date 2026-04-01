import type { AppBootstrap } from '../types/domain';
import { DeviceTable } from '../components/devices/DeviceTable';
import { useAppStore } from '../store/app-store';
import { formatTimestamp } from '../utils/format';

interface DevicesPageProps {
  bootstrap: AppBootstrap;
}

export function DevicesPage({ bootstrap }: DevicesPageProps) {
  const refreshDiscovery = useAppStore((state) => state.refreshDiscovery);
  const isRefreshing = useAppStore((state) => state.isRefreshing);

  return (
    <div className="space-y-6">
      <section className="grid gap-6 xl:grid-cols-[1.4fr_1fr]">
        <div className="glass-panel p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="metric-label">Discovery coverage</div>
            <div className="flex flex-wrap items-center gap-2">
              <span className={`rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.2em] ${bootstrap.captureStatus.ntopngConnected ? 'border-cyan-300/40 bg-cyan-400/15 text-cyan-100' : 'border-line bg-white/5 text-muted'}`}>
                {bootstrap.captureStatus.ntopngConnected ? 'Live (ntopng)' : 'Traffic: PulseLAN only'}
              </span>
              <span className={`rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.2em] ${bootstrap.snapshot.inventoryMode === 'live' ? 'border-emerald-400/40 bg-emerald-400/10 text-emerald-200' : 'border-amber-400/40 bg-amber-400/10 text-amber-100'}`}>
                {bootstrap.snapshot.inventoryMode === 'live' ? 'Live inventory' : 'Demo inventory'}
              </span>
              <button
                type="button"
                onClick={() => void refreshDiscovery()}
                disabled={isRefreshing}
                className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-wait disabled:opacity-60"
              >
                {isRefreshing ? 'Refreshing...' : 'Refresh discovery'}
              </button>
            </div>
          </div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Explainable device fingerprinting</h3>
          <p className="mt-3 max-w-3xl text-sm leading-6 text-muted">
            PulseLAN combines MAC OUI, hostname patterns, mDNS, SSDP, traffic metadata, and gateway role clues. Device type guesses stay marked as inferred unless directly confirmed.
          </p>
          <div className="mt-4 rounded-3xl border border-line bg-white/5 px-4 py-3 text-sm text-muted">
            Last scan {formatTimestamp(bootstrap.snapshot.discoveryLastScanIso)}
          </div>
          <div className="mt-5 grid gap-4 md:grid-cols-3">
            <div className="rounded-3xl border border-line bg-white/5 p-4">
              <div className="text-3xl font-display font-semibold text-text">{bootstrap.snapshot.devices.length}</div>
              <div className="mt-2 text-sm text-muted">Inventory records merged into one view</div>
            </div>
            <div className="rounded-3xl border border-line bg-white/5 p-4">
              <div className="text-3xl font-display font-semibold text-text">{bootstrap.snapshot.devices.filter((device) => device.confidence >= 85).length}</div>
              <div className="mt-2 text-sm text-muted">High-confidence classifications</div>
            </div>
            <div className="rounded-3xl border border-line bg-white/5 p-4">
              <div className="text-3xl font-display font-semibold text-text">{bootstrap.snapshot.devices.filter((device) => device.inferred).length}</div>
              <div className="mt-2 text-sm text-muted">Relationship hints clearly marked as inferred</div>
            </div>
          </div>
          {bootstrap.snapshot.discoveryWarnings.length > 0 ? (
            <div className="mt-5 rounded-3xl border border-amber-400/25 bg-amber-400/10 p-4 text-sm leading-6 text-amber-50">
              {bootstrap.snapshot.discoveryWarnings.map((warning) => (
                <p key={warning}>{warning}</p>
              ))}
            </div>
          ) : null}
        </div>

        <div className="glass-panel p-6">
          <div className="metric-label">Interface selection</div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Monitor only chosen adapters</h3>
          <div className="mt-4 space-y-3">
            {bootstrap.snapshot.interfaces.map((item) => (
              <div key={item.id} className="rounded-3xl border border-line bg-white/5 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-sm font-semibold text-text">{item.name}</div>
                    <div className="mt-1 text-sm text-muted">{item.friendlyName}</div>
                  </div>
                  <div className="text-xs uppercase tracking-[0.2em] text-muted">{item.captureReadiness}</div>
                </div>
                <div className="mt-3 text-sm leading-6 text-muted">
                  {item.ipv4.join(', ')} · Gateway {item.gateway ?? 'Unavailable'} · DNS {item.dnsServers.join(', ')}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <DeviceTable
        devices={bootstrap.snapshot.devices}
        inventoryMode={bootstrap.snapshot.inventoryMode}
        discoveryLastScanIso={bootstrap.snapshot.discoveryLastScanIso}
        discoveryWarnings={bootstrap.snapshot.discoveryWarnings}
      />
    </div>
  );
}

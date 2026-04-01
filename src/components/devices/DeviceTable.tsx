import clsx from 'clsx';
import { DeviceTypeIcon } from './DeviceTypeIcon';
import { useAppStore } from '../../store/app-store';
import type { DeviceRecord, MonitorMode } from '../../types/domain';
import { formatConfidence, formatGb, formatMbps, formatRelativeDate, formatTimestamp } from '../../utils/format';

interface DeviceTableProps {
  devices: DeviceRecord[];
  inventoryMode: MonitorMode;
  discoveryLastScanIso: string;
  discoveryWarnings: string[];
}

const sourceBadgeClass: Record<string, string> = {
  ARP: 'border-sky-400/30 bg-sky-400/10 text-sky-100',
  mDNS: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-100',
  SSDP: 'border-fuchsia-400/30 bg-fuchsia-400/10 text-fuchsia-100',
  Gateway: 'border-cyan-400/30 bg-cyan-400/10 text-cyan-100',
  Demo: 'border-amber-400/30 bg-amber-400/10 text-amber-100',
};

export function DeviceTable({ devices, inventoryMode, discoveryLastScanIso, discoveryWarnings }: DeviceTableProps) {
  const searchQuery = useAppStore((state) => state.searchQuery.toLowerCase());
  const selectedDeviceType = useAppStore((state) => state.selectedDeviceType);
  const setSelectedDeviceType = useAppStore((state) => state.setSelectedDeviceType);
  const showOnlyActive = useAppStore((state) => state.showOnlyActive);
  const setShowOnlyActive = useAppStore((state) => state.setShowOnlyActive);

  const filteredDevices = devices.filter((device) => {
    const matchesQuery = [
      device.displayName,
      device.hostname,
      device.vendor,
      device.ipAddress,
      device.macAddress,
      device.tags.join(' '),
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(searchQuery);

    const matchesType = selectedDeviceType === 'all' || device.deviceClass === selectedDeviceType;
    const matchesActive = !showOnlyActive || device.active;

    return matchesQuery && matchesType && matchesActive;
  });

  return (
    <section className="glass-panel overflow-hidden p-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
        <div>
          <div className="metric-label">Unified inventory</div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Discovered devices</h3>
          <p className="mt-2 text-sm text-muted">
            {inventoryMode === 'live'
              ? `Live discovery last updated ${formatTimestamp(discoveryLastScanIso)}.`
              : 'Demo inventory is shown until live discovery yields local devices.'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <select
            value={selectedDeviceType}
            onChange={(event) => setSelectedDeviceType(event.target.value as typeof selectedDeviceType)}
            className="rounded-2xl border border-line bg-white/5 px-4 py-3 text-sm text-text outline-none"
          >
            <option value="all">All device types</option>
            <option value="router">Router</option>
            <option value="wifi-access-point">Access point</option>
            <option value="laptop">Laptop</option>
            <option value="phone">Phone</option>
            <option value="tv">TV</option>
            <option value="game-console">Game console</option>
            <option value="printer">Printer</option>
            <option value="camera">Camera</option>
            <option value="smart-home">Smart home / IoT</option>
            <option value="nas-server">NAS / server</option>
            <option value="unknown">Unknown</option>
          </select>

          <button
            type="button"
            onClick={() => setShowOnlyActive(!showOnlyActive)}
            className={clsx(
              'rounded-2xl border px-4 py-3 text-sm font-medium transition',
              showOnlyActive ? 'border-transparent bg-accent text-slate-950' : 'border-line bg-white/5 text-text',
            )}
          >
            Active now only
          </button>
        </div>
      </div>

      {filteredDevices.length === 0 ? (
        <div className="mt-6 rounded-3xl border border-dashed border-line bg-white/5 px-6 py-10 text-center">
          <div className="font-display text-2xl font-semibold text-text">
            {devices.length === 0 ? 'No devices discovered yet' : 'No devices match the current filters'}
          </div>
          <p className="mt-3 text-sm leading-6 text-muted">
            {devices.length === 0
              ? inventoryMode === 'live'
                ? 'PulseLAN has not received any ARP, mDNS, or SSDP observations yet. Keep the app open and refresh after local traffic resumes.'
                : 'Live discovery returned no local observations, so the demo fallback is waiting to be refreshed.'
              : 'Adjust the search query or device-type filters to broaden the inventory view.'}
          </p>
        </div>
      ) : null}

      {filteredDevices.length > 0 && discoveryWarnings.length > 0 ? (
        <div className="mt-6 rounded-3xl border border-line bg-white/5 px-4 py-3 text-sm text-muted">
          Partial data notice: discovery is live, but one or more sources were unavailable during the last scan.
        </div>
      ) : null}

      <div className="mt-6 overflow-x-auto">
        <table className="min-w-full border-separate border-spacing-y-2 text-xs sm:text-sm">
          <thead>
            <tr className="text-left uppercase tracking-[0.2em] text-muted text-[10px] sm:text-xs">
              <th className="px-2 sm:px-4 py-2">Device</th>
              <th className="hidden sm:table-cell px-4 py-2">Type</th>
              <th className="hidden md:table-cell px-4 py-2">IP</th>
              <th className="hidden lg:table-cell px-4 py-2">MAC</th>
              <th className="hidden lg:table-cell px-4 py-2">Vendor</th>
              <th className="hidden sm:table-cell px-4 py-2">Last seen</th>
              <th className="hidden md:table-cell px-4 py-2">Throughput</th>
              <th className="px-4 py-2">Confidence</th>
            </tr>
          </thead>
          <tbody>
            {filteredDevices.map((device) => (
              <tr key={device.id} className="rounded-3xl bg-white/5 text-text">
                <td className="rounded-l-3xl border-y border-l border-line px-2 sm:px-4 py-3 sm:py-4">
                  <div className="flex items-center gap-2 sm:gap-3">
                    <div className="hidden sm:flex rounded-2xl border border-line bg-white/5 p-2 sm:p-3 text-accent flex-shrink-0">
                      <DeviceTypeIcon type={device.deviceClass} />
                    </div>
                    <div className="min-w-0">
                      <div className="font-semibold text-xs sm:text-sm truncate">{device.displayName}</div>
                      <div className="text-xs text-muted truncate">
                        {device.hostname ?? 'No hostname'}
                      </div>
                      <div className="mt-1 sm:mt-2 flex flex-wrap gap-1">
                        {device.discoverySources.slice(0, 2).map((source) => (
                          <span
                            key={`${device.id}-${source}`}
                            className={clsx('rounded-full border px-1.5 sm:px-2.5 py-0.5 sm:py-1 text-[9px] sm:text-[11px] font-semibold uppercase tracking-[0.18em]', sourceBadgeClass[source] ?? 'border-line bg-white/5 text-text')}
                          >
                            {source}
                          </span>
                        ))}
                      </div>
                    </div>
                  </div>
                </td>
                <td className="hidden sm:table-cell border-y border-line px-4 py-4 capitalize text-xs sm:text-sm">{device.deviceClass.replaceAll('-', ' ')}</td>
                <td className="hidden md:table-cell border-y border-line px-4 py-4 text-xs sm:text-sm">{device.ipAddress}</td>
                <td className="hidden lg:table-cell border-y border-line px-4 py-4 text-xs sm:text-sm text-muted font-mono">{device.macAddress}</td>
                <td className="hidden lg:table-cell border-y border-line px-4 py-4 text-xs sm:text-sm">{device.vendor}</td>
                <td className="hidden sm:table-cell border-y border-line px-4 py-4 text-xs sm:text-sm">{formatRelativeDate(device.lastSeenIso)}</td>
                <td className="hidden md:table-cell border-y border-line px-4 py-4 text-xs sm:text-sm">
                  <div>{formatMbps(device.currentDownloadMbps + device.currentUploadMbps)}</div>
                  <div className="text-xs text-muted">{formatGb(device.dailyUsageGb)} today</div>
                </td>
                <td className="rounded-r-3xl border-y border-r border-line px-2 sm:px-4 py-3 sm:py-4">
                  <div className="font-semibold text-xs sm:text-sm">{formatConfidence(device.confidence)}</div>
                  <div className="text-xs text-muted hidden sm:block">{device.confidenceReasons[0]?.detail}</div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

import { Activity, Bell, Gauge, RadioTower, ShieldCheck, Wifi } from 'lucide-react';
import { InsightList } from '../components/overview/InsightList';
import { MetricCard } from '../components/overview/MetricCard';
import { TrafficAreaChart } from '../components/charts/TrafficAreaChart';
import { ProtocolDonutChart } from '../components/charts/ProtocolDonutChart';
import type { AppBootstrap } from '../types/domain';
import { formatMbps, formatTimestamp } from '../utils/format';

interface OverviewPageProps {
  bootstrap: AppBootstrap;
}

export function OverviewPage({ bootstrap }: OverviewPageProps) {
  const { snapshot, captureStatus } = bootstrap;
  const topTalker = snapshot.devices.find((device) => device.id === snapshot.topTalkerId);
  const latestSpeed = snapshot.speedTests[0];
  const ntopngActive = captureStatus.ntopngConnected;

  return (
    <div className="space-y-6">
      <section className="grid gap-4 xl:grid-cols-6">
        <MetricCard label="Active devices" value={String(snapshot.activeDevices)} detail="Currently observed or recently active endpoints across the selected interfaces." icon={<Wifi className="h-5 w-5" />} />
        <MetricCard label="Internet usage now" value={formatMbps(snapshot.internetUsageNowMbps)} detail="Current estimated WAN pressure from passive metadata aggregation." icon={<Activity className="h-5 w-5" />} />
        <MetricCard label="Top talker" value={topTalker?.displayName ?? 'Unknown'} detail={`${topTalker ? formatMbps(topTalker.currentDownloadMbps + topTalker.currentUploadMbps) : '0 Mbps'} current throughput`} icon={<RadioTower className="h-5 w-5" />} />
        <MetricCard label="Busiest protocol" value={snapshot.busiestProtocol} detail="Protocol mix is based on headers, counters, and service metadata only." icon={<ShieldCheck className="h-5 w-5" />} />
        <MetricCard label="Latest speed test" value={`${latestSpeed.downloadMbps}/${latestSpeed.uploadMbps}`} detail={`${latestSpeed.latencyMs} ms latency · ${latestSpeed.provider}`} icon={<Gauge className="h-5 w-5" />} />
        <MetricCard label="Alerts today" value={String(snapshot.alertsToday)} detail="New-device, throughput, Wi-Fi, and baseline-deviation signals awaiting review." icon={<Bell className="h-5 w-5" />} />
      </section>

      <section className="grid gap-6 xl:grid-cols-[1.6fr_1fr]">
        <TrafficAreaChart data={snapshot.trafficHistory} />
        <div className="space-y-6">
          <ProtocolDonutChart data={snapshot.protocolShare} />
          <section className="glass-panel p-6">
            <div className="metric-label">Inventory state</div>
            <h3 className="mt-2 font-display text-2xl font-semibold">Truthful discovery status</h3>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <span className={`rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.16em] ${ntopngActive ? 'border-cyan-300/40 bg-cyan-400/15 text-cyan-100' : 'border-line bg-white/5 text-muted'}`}>
                {ntopngActive ? 'Live (ntopng)' : 'Traffic source: PulseLAN only'}
              </span>
            </div>
            <div className="mt-4 rounded-3xl border border-line bg-white/5 p-4">
              <div className="text-sm font-semibold text-text">{snapshot.inventoryMode === 'live' ? 'Live inventory available' : 'Demo inventory fallback'}</div>
              <div className="mt-1 text-sm text-muted">Last scan {formatTimestamp(snapshot.discoveryLastScanIso)}</div>
              <div className="mt-1 text-sm text-muted">{captureStatus.ntopngMessage}</div>
            </div>
            {snapshot.discoveryWarnings.length > 0 ? (
              <div className="mt-4 rounded-3xl border border-amber-400/25 bg-amber-400/10 p-4 text-sm leading-6 text-amber-50">
                {snapshot.discoveryWarnings[0]}
              </div>
            ) : null}
          </section>
          <section className="glass-panel p-6">
            <div className="metric-label">Capture readiness</div>
            <h3 className="mt-2 font-display text-2xl font-semibold">Permission-aware onboarding</h3>
            <div className="mt-4 space-y-4">
              <div className="rounded-3xl border border-line bg-white/5 p-4">
                <div className="text-sm font-semibold text-text">Npcap</div>
                <div className="mt-1 text-sm text-muted">{captureStatus.npcapInstalled ? 'Installed' : 'Missing'}</div>
              </div>
              <div className="rounded-3xl border border-line bg-white/5 p-4">
                <div className="text-sm font-semibold text-text">Router flows</div>
                <div className="mt-1 text-sm text-muted">{captureStatus.routerFlowConfigured ? 'Configured' : 'Not configured'}</div>
              </div>
              <p className="text-sm leading-6 text-muted">{captureStatus.demoModeReason ?? captureStatus.message}</p>
            </div>
          </section>
        </div>
      </section>

      <section className="grid gap-6 xl:grid-cols-[1.1fr_0.9fr]">
        <InsightList insights={snapshot.insights} />
        <section className="glass-panel p-6">
          <div className="metric-label">Alert centre</div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Latest signals</h3>
          <div className="mt-5 space-y-4">
            {snapshot.alerts.map((alert) => (
              <article key={alert.id} className="rounded-3xl border border-line bg-white/5 p-4">
                <div className="flex items-center justify-between gap-3">
                  <div className="text-sm font-semibold text-text">{alert.title}</div>
                  <span className="rounded-full border border-line px-3 py-1 text-[11px] uppercase tracking-[0.2em] text-muted">
                    {alert.severity}
                  </span>
                </div>
                <p className="mt-2 text-sm leading-6 text-muted">{alert.reason}</p>
                <p className="mt-3 text-sm text-accent">{alert.recommendedAction}</p>
              </article>
            ))}
          </div>
        </section>
      </section>
    </div>
  );
}

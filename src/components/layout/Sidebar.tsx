import { Activity, Bell, Clock3, Gauge, LayoutDashboard, Network, Settings2, ShieldAlert, Workflow } from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../../store/app-store';
import type { PageId } from '../../types/domain';

const items: Array<{ id: PageId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'devices', label: 'Devices', icon: Network },
  { id: 'traffic', label: 'Traffic', icon: Activity },
  { id: 'topology', label: 'Topology', icon: Workflow },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
  { id: 'speed-tests', label: 'Speed Tests', icon: Gauge },
  { id: 'alerts', label: 'Alerts', icon: Bell },
  { id: 'history', label: 'History', icon: Clock3 },
  { id: 'settings', label: 'Settings', icon: Settings2 },
];

export function Sidebar() {
  const page = useAppStore((state) => state.page);
  const setPage = useAppStore((state) => state.setPage);
  const bootstrap = useAppStore((state) => state.bootstrap);

  return (
    <aside className="glass-panel-strong relative flex min-h-auto flex-col overflow-hidden p-3 sm:p-5 lg:min-h-[calc(100vh-48px)]">
      <div className="pointer-events-none absolute inset-0 bg-grid bg-[size:18px_18px] opacity-30" />
      <div className="relative z-10 mb-6 sm:mb-8 flex flex-col gap-4 sm:gap-0 sm:items-start sm:justify-between">
        <div className="flex-1">
          <img src="/logo-big.PNG" alt="PulseLAN" className="mb-3 h-16 sm:h-24" />
          <p className="mt-2 max-w-sm text-xs sm:text-sm text-muted">
            Local-first observability for admin-owned networks. Capture only runs on interfaces you select.
          </p>
        </div>
        <div className="rounded-2xl border border-line bg-white/5 px-3 py-2 text-right text-xs sm:text-sm">
          <div className="uppercase tracking-[0.2em] text-muted">Inventory</div>
          <div className="mt-1 font-semibold text-accent">{bootstrap?.snapshot.inventoryMode ?? 'demo'}</div>
          <div className="mt-2 uppercase tracking-[0.18em] text-muted">Capture {bootstrap?.snapshot.monitorMode ?? 'demo'}</div>
        </div>
      </div>

      <nav className="relative z-10 flex flex-1 flex-col gap-2">
        {items.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setPage(item.id)}
              className={clsx(
                'flex items-center justify-between rounded-2xl border px-4 py-3 text-left transition duration-200',
                page === item.id
                  ? 'border-transparent bg-[linear-gradient(120deg,rgba(88,180,255,0.2),rgba(138,248,201,0.12))] text-text shadow-[0_18px_50px_rgba(14,165,233,0.16)]'
                  : 'border-transparent text-muted hover:border-line hover:bg-white/5 hover:text-text',
              )}
            >
              <span className="flex items-center gap-3">
                <Icon className="h-4 w-4" />
                <span className="font-medium">{item.label}</span>
              </span>
              {page === item.id ? <span className="h-2 w-2 rounded-full bg-accent" /> : null}
            </button>
          );
        })}
      </nav>

      <div className="relative z-10 mt-6 rounded-3xl border border-line bg-white/5 p-4">
        <div className="metric-label">Visibility note</div>
        <p className="mt-3 text-sm leading-6 text-muted">
          On switched networks, passive capture from one host will not expose every device-to-device flow. Router exports remain optional but improve completeness.
        </p>
      </div>
    </aside>
  );
}

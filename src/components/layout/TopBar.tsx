import { MoonStar, Search, SunMedium } from 'lucide-react';
import clsx from 'clsx';
import { useAppStore } from '../../store/app-store';

export function TopBar() {
  const bootstrap = useAppStore((state) => state.bootstrap);
  const searchQuery = useAppStore((state) => state.searchQuery);
  const setSearchQuery = useAppStore((state) => state.setSearchQuery);
  const theme = useAppStore((state) => state.theme);
  const setTheme = useAppStore((state) => state.setTheme);

  return (
    <div className="flex flex-col gap-3 sm:gap-4 lg:flex-row lg:items-center lg:justify-between">
      <div className="hidden sm:block">
        <div className="metric-label text-xs sm:text-sm">Command view</div>
        <h2 className="mt-2 section-title text-lg sm:text-2xl">Own the network you administer</h2>
        <p className="mt-2 max-w-3xl text-xs sm:text-sm leading-6 text-muted">
          PulseLAN shows interface state, device inventory, inferred relationships, and bandwidth pressure without collecting packet payloads by default.
        </p>
      </div>

      <div className="flex flex-col gap-2 sm:gap-3 sm:flex-row sm:items-center">
        <label className="glass-panel flex w-full sm:min-w-[240px] items-center gap-3 px-3 py-2 sm:px-4 sm:py-3">
          <Search className="h-4 w-4 flex-shrink-0 text-muted" />
          <input
            value={searchQuery}
            onChange={(event) => setSearchQuery(event.target.value)}
            placeholder="Search devices, vendors, tags, IPs"
            className="w-full bg-transparent text-xs sm:text-sm text-text outline-none placeholder:text-muted"
          />
        </label>

        <button
          type="button"
          onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          className="glass-panel flex items-center justify-center sm:justify-start gap-2 sm:gap-3 px-3 py-2 sm:px-4 sm:py-3 text-xs sm:text-sm font-medium"
          title={theme === 'dark' ? 'Light mode' : 'Dark mode'}
        >
          {theme === 'dark' ? <SunMedium className="h-4 w-4" /> : <MoonStar className="h-4 w-4" />}
          <span className="hidden sm:inline">{theme === 'dark' ? 'Light mode' : 'Dark mode'}</span>
        </button>

        <div className="hidden sm:flex glass-panel items-center gap-3 px-3 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm">
          <span
            className={clsx(
              'h-2.5 w-2.5 flex-shrink-0 rounded-full',
              bootstrap?.captureStatus.canCapture ? 'bg-success' : 'bg-warning',
            )}
          />
          <div className="min-w-0">
            <div className="font-semibold text-text">
              {bootstrap?.captureStatus.canCapture ? 'Live capture available' : 'Demo snapshot loaded'}
            </div>
            <div className="text-xs text-muted truncate">{bootstrap?.captureStatus.message}</div>
          </div>
        </div>

        <div className="hidden md:flex glass-panel items-center gap-3 px-3 sm:px-4 py-2 sm:py-3 text-xs sm:text-sm">
          <span
            className={clsx(
              'h-2.5 w-2.5 flex-shrink-0 rounded-full',
              bootstrap?.snapshot.inventoryMode === 'live' ? 'bg-emerald-300' : 'bg-amber-300',
            )}
          />
          <div className="min-w-0">
            <div className="font-semibold text-text">
              {bootstrap?.snapshot.inventoryMode === 'live' ? 'Live discovery' : 'Demo fallback'}
            </div>
            <div className="text-xs text-muted truncate">
              {bootstrap?.snapshot.inventoryMode === 'live'
                ? `Last scan ${new Date(bootstrap.snapshot.discoveryLastScanIso).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`
                : 'Refreshing will retry discovery.'}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

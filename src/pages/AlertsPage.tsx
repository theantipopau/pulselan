import type { AppBootstrap } from '../types/domain';
import { formatTimestamp } from '../utils/format';

interface AlertsPageProps {
  bootstrap: AppBootstrap;
}

export function AlertsPage({ bootstrap }: AlertsPageProps) {
  const sorted = [...bootstrap.snapshot.alerts].sort((a, b) =>
    b.timestampIso.localeCompare(a.timestampIso),
  );

  return (
    <div className="space-y-6">
      <section className="glass-panel p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="metric-label">Alert centre</div>
            <h3 className="mt-2 font-display text-2xl font-semibold">Advisory and traffic alerts</h3>
            <p className="mt-2 text-sm text-muted">
              PulseLAN merges local advisories and ntopng traffic warnings when configured.
            </p>
          </div>
          <span className="rounded-full border border-line bg-white/5 px-3 py-1 text-[11px] uppercase tracking-[0.16em] text-muted">
            {sorted.length} alert(s)
          </span>
        </div>
      </section>

      <section className="space-y-4">
        {sorted.length === 0 ? (
          <div className="glass-panel p-6 text-sm text-muted">No alerts are available yet.</div>
        ) : (
          sorted.map((alert) => {
            const severityClass =
              alert.severity === 'critical'
                ? 'border-rose-400/30 bg-rose-400/10 text-rose-100'
                : alert.severity === 'warning'
                  ? 'border-amber-400/30 bg-amber-400/10 text-amber-100'
                  : 'border-line bg-white/5 text-muted';

            const sourceLabel = alert.id.startsWith('ntopng-') ? 'ntopng' : 'pulselan';

            return (
              <article key={alert.id} className="glass-panel p-5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <h4 className="text-base font-semibold text-text">{alert.title}</h4>
                    <p className="mt-1 text-xs text-muted">
                      {formatTimestamp(alert.timestampIso)} · {sourceLabel} · {alert.category}
                    </p>
                  </div>
                  <span className={`rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.16em] ${severityClass}`}>
                    {alert.severity}
                  </span>
                </div>
                <p className="mt-3 text-sm leading-6 text-muted">{alert.reason}</p>
                <p className="mt-3 text-sm text-accent">{alert.recommendedAction}</p>
              </article>
            );
          })
        )}
      </section>
    </div>
  );
}

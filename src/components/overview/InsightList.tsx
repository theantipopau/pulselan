import { ShieldAlert } from 'lucide-react';
import type { InsightRecord } from '../../types/domain';

interface InsightListProps {
  insights: InsightRecord[];
}

export function InsightList({ insights }: InsightListProps) {
  return (
    <section className="glass-panel p-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="metric-label">Optimisation recommendations</div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Admin recommendations</h3>
        </div>
        <div className="rounded-2xl border border-line bg-white/5 p-3 text-warning">
          <ShieldAlert className="h-5 w-5" />
        </div>
      </div>

      <div className="mt-5 space-y-4">
        {insights.map((insight) => (
          <article key={insight.id} className="rounded-3xl border border-line bg-white/5 p-4">
            <div className="flex items-center justify-between gap-3">
              <h4 className="text-base font-semibold text-text">{insight.title}</h4>
              <div className="text-xs uppercase tracking-[0.2em] text-muted">{insight.confidence}% confidence</div>
            </div>
            <p className="mt-2 text-sm leading-6 text-muted">{insight.description}</p>
          </article>
        ))}
      </div>
    </section>
  );
}

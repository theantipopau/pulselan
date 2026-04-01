import type { ReactNode } from 'react';

interface MetricCardProps {
  label: string;
  value: string;
  detail: string;
  icon: ReactNode;
}

export function MetricCard({ label, value, detail, icon }: MetricCardProps) {
  return (
    <article className="glass-panel relative overflow-hidden p-5">
      <div className="absolute right-0 top-0 h-24 w-24 rounded-full bg-[radial-gradient(circle,rgba(88,180,255,0.22),transparent_65%)]" />
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="metric-label">{label}</div>
          <div className="mt-3 font-display text-3xl font-semibold tracking-tight">{value}</div>
        </div>
        <div className="rounded-2xl border border-line bg-white/5 p-3 text-accent">{icon}</div>
      </div>
      <p className="mt-4 text-sm leading-6 text-muted">{detail}</p>
    </article>
  );
}

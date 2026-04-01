import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import type { ProtocolUsage } from '../../types/domain';

interface ProtocolDonutChartProps {
  data: ProtocolUsage[];
}

export function ProtocolDonutChart({ data }: ProtocolDonutChartProps) {
  return (
    <section className="glass-panel p-6">
      <div className="metric-label">Protocol mix</div>
      <h3 className="mt-2 font-display text-2xl font-semibold">Metadata-only protocol share</h3>
      <div className="mt-6 grid gap-4 lg:grid-cols-[220px_minmax(0,1fr)] lg:items-center">
        <div className="h-[220px]">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={data} dataKey="value" innerRadius={60} outerRadius={90} paddingAngle={4}>
                {data.map((entry) => (
                  <Cell key={entry.protocol} fill={entry.displayColor} />
                ))}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <div className="space-y-3">
          {data.map((entry) => (
            <div key={entry.protocol} className="flex items-center justify-between rounded-2xl border border-line bg-white/5 px-4 py-3">
              <span className="flex items-center gap-3 text-sm font-medium text-text">
                <span className="h-3 w-3 rounded-full" style={{ backgroundColor: entry.displayColor }} />
                {entry.protocol}
              </span>
              <span className="text-sm text-muted">{entry.value}%</span>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

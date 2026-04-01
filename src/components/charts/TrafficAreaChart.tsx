import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import type { TimelinePoint } from '../../types/domain';

interface TrafficAreaChartProps {
  data: TimelinePoint[];
}

export function TrafficAreaChart({ data }: TrafficAreaChartProps) {
  return (
    <section className="glass-panel p-6">
      <div className="flex items-end justify-between gap-3">
        <div>
          <div className="metric-label">Throughput timeline</div>
          <h3 className="mt-2 font-display text-2xl font-semibold">Traffic intensity</h3>
        </div>
        <div className="text-right text-sm text-muted">
          <div>Upload + download</div>
          <div>Local vs internet split</div>
        </div>
      </div>

      <div className="mt-6 h-[300px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data}>
            <defs>
              <linearGradient id="internetGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#58b4ff" stopOpacity={0.45} />
                <stop offset="95%" stopColor="#58b4ff" stopOpacity={0} />
              </linearGradient>
              <linearGradient id="localGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#8af8c9" stopOpacity={0.35} />
                <stop offset="95%" stopColor="#8af8c9" stopOpacity={0} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="label" tickLine={false} axisLine={false} stroke="var(--muted)" />
            <YAxis tickLine={false} axisLine={false} stroke="var(--muted)" width={42} />
            <Tooltip />
            <Area type="monotone" dataKey="internetMbps" stroke="#58b4ff" strokeWidth={2.5} fill="url(#internetGradient)" />
            <Area type="monotone" dataKey="localMbps" stroke="#8af8c9" strokeWidth={2.2} fill="url(#localGradient)" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

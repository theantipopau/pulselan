import { useMemo, useState } from 'react';
import clsx from 'clsx';
import type { AppBootstrap, DeviceRecord, TopologyNode } from '../types/domain';

interface TopologyPageProps {
  bootstrap: AppBootstrap;
}

interface PositionedNode {
  node: TopologyNode;
  x: number;
  y: number;
}

const layerY: Record<TopologyNode['nodeType'], number> = {
  internet: 72,
  gateway: 170,
  switch: 280,
  ap: 390,
  device: 520,
};

const nodePalette: Record<TopologyNode['nodeType'], string> = {
  internet: 'fill-sky-400/95',
  gateway: 'fill-cyan-300/95',
  switch: 'fill-indigo-300/95',
  ap: 'fill-emerald-300/95',
  device: 'fill-slate-100/95',
};

const nodeRing: Record<TopologyNode['health'], string> = {
  healthy: 'stroke-emerald-300/70',
  busy: 'stroke-amber-300/70',
  warning: 'stroke-rose-300/70',
};

function exposureReasons(device: DeviceRecord): string[] {
  const reasons: string[] = [];

  if (device.deviceClass === 'camera' || device.deviceClass === 'smart-home' || device.deviceClass === 'iot-bulb') {
    reasons.push('IoT-class endpoint may expose web admin or legacy service ports.');
  }

  if (device.deviceClass === 'printer' || device.deviceClass === 'nas-server') {
    reasons.push('Shared infrastructure often keeps long-lived management protocols enabled.');
  }

  if (device.discoverySources.includes('SSDP') || device.discoverySources.includes('mDNS')) {
    reasons.push('Service advertisements indicate potentially reachable local service surfaces.');
  }

  if (device.confidence < 70 || device.deviceClass === 'unknown') {
    reasons.push('Classification confidence is low, so the endpoint identity needs verification.');
  }

  return reasons;
}

export function TopologyPage({ bootstrap }: TopologyPageProps) {
  const { snapshot } = bootstrap;
  const [selectedNodeId, setSelectedNodeId] = useState(snapshot.topologyNodes[0]?.id ?? '');

  const positionedNodes = useMemo(() => {
    const grouped = {
      internet: snapshot.topologyNodes.filter((node) => node.nodeType === 'internet'),
      gateway: snapshot.topologyNodes.filter((node) => node.nodeType === 'gateway'),
      switch: snapshot.topologyNodes.filter((node) => node.nodeType === 'switch'),
      ap: snapshot.topologyNodes.filter((node) => node.nodeType === 'ap'),
      device: snapshot.topologyNodes.filter((node) => node.nodeType === 'device'),
    };

    const all: PositionedNode[] = [];

    (Object.keys(grouped) as Array<keyof typeof grouped>).forEach((key) => {
      const list = grouped[key];
      list.forEach((node, index) => {
        const x = ((index + 1) * 1000) / (list.length + 1);
        all.push({
          node,
          x,
          y: layerY[key],
        });
      });
    });

    return all;
  }, [snapshot.topologyNodes]);

  const positionedNodeById = useMemo(() => {
    return new Map(positionedNodes.map((entry) => [entry.node.id, entry]));
  }, [positionedNodes]);

  const selectedNode = snapshot.topologyNodes.find((node) => node.id === selectedNodeId);

  const exposureCandidates = useMemo(() => {
    return snapshot.devices
      .map((device) => ({
        device,
        reasons: exposureReasons(device),
      }))
      .filter((item) => item.reasons.length > 0)
      .slice(0, 6);
  }, [snapshot.devices]);

  return (
    <div className="space-y-6">
      <section className="grid gap-6 xl:grid-cols-[1.65fr_1fr]">
        <section className="glass-panel p-4 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="metric-label">Stage 3 topology</div>
              <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Network relationship map</h3>
              <p className="mt-2 text-xs sm:text-sm text-muted">
                Device links are inferred from gateway hints, connection type signals, and discovery source evidence.
              </p>
            </div>
            <div className="rounded-2xl border border-line bg-white/5 px-3 py-2 text-right">
              <div className="text-[11px] uppercase tracking-[0.2em] text-muted">Nodes</div>
              <div className="mt-1 text-xl font-semibold text-text">{snapshot.topologyNodes.length}</div>
            </div>
          </div>

          <div className="mt-5 overflow-x-auto">
            <svg viewBox="0 0 1000 600" className="min-w-[760px] w-full rounded-3xl border border-line bg-[radial-gradient(circle_at_top,rgba(56,189,248,0.12),rgba(2,6,23,0.82))]">
              {snapshot.topologyEdges.map((edge) => {
                const source = positionedNodeById.get(edge.source);
                const target = positionedNodeById.get(edge.target);

                if (!source || !target) {
                  return null;
                }

                return (
                  <g key={edge.id}>
                    <line
                      x1={source.x}
                      y1={source.y}
                      x2={target.x}
                      y2={target.y}
                      className={clsx('stroke-[2.2]', edge.inferred ? 'stroke-slate-300/45' : 'stroke-cyan-200/70')}
                      strokeDasharray={edge.inferred ? '6 6' : '0'}
                    />
                    <text x={(source.x + target.x) / 2} y={(source.y + target.y) / 2 - 6} textAnchor="middle" className="fill-slate-300 text-[10px] uppercase tracking-[0.16em]">
                      {edge.relationship}
                    </text>
                  </g>
                );
              })}

              {positionedNodes.map(({ node, x, y }) => {
                const selected = selectedNodeId === node.id;

                return (
                  <g key={node.id} onClick={() => setSelectedNodeId(node.id)} className="cursor-pointer">
                    <circle cx={x} cy={y} r={selected ? 31 : 26} className={clsx(nodePalette[node.nodeType], 'transition-all duration-200')} />
                    <circle cx={x} cy={y} r={selected ? 37 : 32} className={clsx(nodeRing[node.health], 'fill-none stroke-[2.5] transition-all duration-200')} />
                    <text x={x} y={y + 4} textAnchor="middle" className="fill-slate-950 text-[10px] font-semibold uppercase tracking-[0.14em]">
                      {node.nodeType}
                    </text>
                    <text x={x} y={y + 56} textAnchor="middle" className="fill-slate-100 text-xs font-medium">
                      {node.label}
                    </text>
                    {node.inferred ? (
                      <text x={x} y={y + 70} textAnchor="middle" className="fill-amber-200 text-[10px] uppercase tracking-[0.16em]">
                        inferred
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </svg>
          </div>
        </section>

        <section className="space-y-6">
          <section className="glass-panel p-5 sm:p-6">
            <div className="metric-label">Selected node</div>
            <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Path details</h3>
            {selectedNode ? (
              <div className="mt-4 rounded-3xl border border-line bg-white/5 p-4">
                <div className="text-sm font-semibold text-text">{selectedNode.label}</div>
                <div className="mt-1 text-xs uppercase tracking-[0.2em] text-muted">{selectedNode.nodeType}</div>
                <div className="mt-4 grid gap-2 text-sm text-muted">
                  <div>Health: {selectedNode.health}</div>
                  <div>Confidence state: {selectedNode.inferred ? 'Inferred relationship' : 'Directly observed relationship'}</div>
                </div>
              </div>
            ) : (
              <p className="mt-4 text-sm text-muted">Select a node in the topology map to inspect it.</p>
            )}
          </section>

          <section className="glass-panel p-5 sm:p-6">
            <div className="metric-label">Security preview</div>
            <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Exposure candidates</h3>
            <p className="mt-3 text-xs sm:text-sm text-muted">
              These are passive hints from device type and service advertisements. Active vulnerability scanning is not running yet.
            </p>

            <div className="mt-4 space-y-3">
              {exposureCandidates.length === 0 ? (
                <div className="rounded-3xl border border-line bg-white/5 p-4 text-sm text-muted">
                  No obvious passive exposure candidates found in this snapshot.
                </div>
              ) : (
                exposureCandidates.map(({ device, reasons }) => (
                  <article key={device.id} className="rounded-3xl border border-line bg-white/5 p-4">
                    <div className="flex items-center justify-between gap-3">
                      <div className="text-sm font-semibold text-text">{device.displayName}</div>
                      <span className={clsx('rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.18em]', device.confidence >= 80 ? 'border-emerald-400/40 text-emerald-200' : 'border-amber-400/40 text-amber-100')}>
                        {device.confidence}% confidence
                      </span>
                    </div>
                    <ul className="mt-3 space-y-2 text-sm text-muted">
                      {reasons.slice(0, 2).map((reason) => (
                        <li key={`${device.id}-${reason}`}>{reason}</li>
                      ))}
                    </ul>
                  </article>
                ))
              )}
            </div>
          </section>
        </section>
      </section>
    </div>
  );
}
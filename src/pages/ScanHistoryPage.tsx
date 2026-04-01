import clsx from 'clsx';
import { useEffect, useMemo, useState } from 'react';
import {
  deleteScanHistoryEntry,
  getScanHistoryEntry,
  listScanHistory,
} from '../services/tauri';
import type {
  ActiveScanDeviceResult,
  ActiveScanReport,
  ExportSeverity,
  ScanHistoryEntry,
  ScanHistorySummary,
} from '../types/domain';

// ── helpers ───────────────────────────────────────────────────────────────────

const severityRank: Record<ExportSeverity, number> = {
  info: 0,
  warning: 1,
  high: 2,
  critical: 3,
};

function advisorySeverityToRank(value: string): number {
  const normalized = value.toLowerCase();
  if (normalized === 'critical') return severityRank.critical;
  if (normalized === 'high') return severityRank.high;
  if (normalized === 'warning' || normalized === 'medium') return severityRank.warning;
  return severityRank.info;
}

function friendlyDate(iso: string): string {
  try {
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

function triggerDownload(fileName: string, mimeType: string, content: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = fileName;
  anchor.click();
  URL.revokeObjectURL(url);
}

function csvEscape(value: string): string {
  if (value.includes(',') || value.includes('"') || value.includes('\n')) {
    return `"${value.replaceAll('"', '""')}"`;
  }
  return value;
}

function exportReportJson(report: ActiveScanReport): void {
  triggerDownload(
    `pulselan-history-${report.scannedAtIso.replace(/[:.+/]/g, '-')}.json`,
    'application/json;charset=utf-8',
    JSON.stringify({ exportedAtIso: new Date().toISOString(), localOnly: true, ...report }, null, 2),
  );
}

function exportReportCsv(report: ActiveScanReport): void {
  const headers = [
    'scanTimestampIso', 'profile', 'targetDeviceId', 'targetHost', 'targetIp',
    'servicePort', 'serviceName', 'advisoryId', 'advisoryTitle', 'severity', 'recommendation',
  ];
  const rows: string[] = [headers.join(',')];

  for (const device of report.devices) {
    if (device.openPorts.length === 0) {
      rows.push([report.scannedAtIso, report.profile, device.deviceId, device.displayName, device.ipAddress, '', '', '', '', '', ''].map(csvEscape).join(','));
      continue;
    }
    for (const port of device.openPorts) {
      if (port.advisories.length === 0) {
        rows.push([report.scannedAtIso, report.profile, device.deviceId, device.displayName, device.ipAddress, String(port.port), port.serviceHint, '', '', '', ''].map(csvEscape).join(','));
        continue;
      }
      for (const advisory of port.advisories) {
        rows.push([report.scannedAtIso, report.profile, device.deviceId, device.displayName, device.ipAddress, String(port.port), port.serviceHint, advisory.id, advisory.title, advisory.severity, advisory.remediation].map(csvEscape).join(','));
      }
    }
  }

  triggerDownload(
    `pulselan-history-${report.scannedAtIso.replace(/[:.+/]/g, '-')}.csv`,
    'text/csv;charset=utf-8',
    `${rows.join('\n')}\n`,
  );
}

// ── sub-components ────────────────────────────────────────────────────────────

interface ExpandedReportProps {
  report: ActiveScanReport;
}

function ExpandedReport({ report }: ExpandedReportProps) {
  const reachable = report.devices.filter((d) => d.reachable);

  return (
    <div className="mt-4 space-y-3">
      {report.warnings.length > 0 ? (
        <div className="rounded-2xl border border-amber-400/25 bg-amber-400/10 p-3 text-sm text-amber-50">
          {report.warnings.map((w) => <p key={w}>{w}</p>)}
        </div>
      ) : null}

      {reachable.length === 0 ? (
        <p className="text-sm text-muted">No reachable hosts were found in this scan result.</p>
      ) : null}

      {report.devices.map((device) => (
        <DeviceRow key={device.deviceId} device={device} />
      ))}
    </div>
  );
}

function DeviceRow({ device }: { device: ActiveScanDeviceResult }) {
  const advisories = device.openPorts.flatMap((p) => p.advisories.map((a) => ({ advisory: a, port: p.port })));
  if (!device.reachable && device.openPorts.length === 0) return null;

  return (
    <div className="rounded-2xl border border-line bg-white/5 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <span className="text-sm font-semibold text-text">{device.displayName}</span>
          <span className="ml-2 text-xs text-muted">{device.ipAddress}</span>
        </div>
        <span className={clsx('rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.16em]', device.reachable ? 'border-emerald-400/30 text-emerald-100' : 'border-line text-muted')}>
          {device.reachable ? 'reachable' : 'unreachable'}
        </span>
      </div>

      {device.openPorts.length > 0 ? (
        <div className="mt-2 text-xs text-muted">
          Open ports: {device.openPorts.map((p) => `${p.port} (${p.serviceHint})`).join(', ')}
        </div>
      ) : null}

      {advisories.length > 0 ? (
        <div className="mt-2 space-y-2">
          {advisories.map(({ advisory, port }) => (
            <div key={`${device.deviceId}-${port}-${advisory.id}`} className="rounded-xl border border-rose-400/15 bg-rose-400/5 p-2">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="text-xs font-semibold text-text">{advisory.id}</span>
                <span className="rounded-full border border-rose-400/20 px-2 py-0.5 text-[10px] uppercase tracking-[0.14em] text-rose-100">{advisory.severity}</span>
              </div>
              <p className="mt-1 text-xs text-text">{advisory.title}</p>
              <p className="mt-1 text-xs text-muted">Port {port}: {advisory.summary}</p>
              <p className="mt-1 text-xs text-accent">{advisory.remediation}</p>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}

interface ScanHistoryCardProps {
  summary: ScanHistorySummary;
  onDelete: (id: string) => void;
  onChooseBaseline: (id: string) => void;
  onChooseCandidate: (id: string) => void;
  isBaseline: boolean;
  isCandidate: boolean;
}

function ScanHistoryCard({
  summary,
  onDelete,
  onChooseBaseline,
  onChooseCandidate,
  isBaseline,
  isCandidate,
}: ScanHistoryCardProps) {
  const [expanded, setExpanded] = useState(false);
  const [entry, setEntry] = useState<ScanHistoryEntry | null>(null);
  const [loadingEntry, setLoadingEntry] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const totalAdvisories =
    summary.advisoryCountCritical +
    summary.advisoryCountHigh +
    summary.advisoryCountWarning +
    summary.advisoryCountInfo;

  async function handleExpand() {
    if (expanded) {
      setExpanded(false);
      return;
    }
    setExpanded(true);
    if (entry) return;
    setLoadingEntry(true);
    setLoadError(null);
    try {
      const result = await getScanHistoryEntry(summary.id);
      setEntry(result);
      if (!result) {
        setLoadError('Full report not available in preview mode.');
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to load entry.');
    } finally {
      setLoadingEntry(false);
    }
  }

  function handleExportJson() {
    if (entry) exportReportJson(entry.report);
  }

  function handleExportCsv() {
    if (entry) exportReportCsv(entry.report);
  }

  const profileBadgeClass: Record<string, string> = {
    quick: 'border-emerald-400/30 text-emerald-100',
    balanced: 'border-amber-400/30 text-amber-100',
    deep: 'border-orange-400/30 text-orange-100',
  };

  return (
    <article className="rounded-3xl border border-line bg-white/5 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className={clsx('rounded-full border px-2 py-0.5 text-[10px] uppercase tracking-[0.16em]', profileBadgeClass[summary.profile] ?? 'border-line text-muted')}>
              {summary.profile}
            </span>
            <span className="text-sm font-semibold text-text">{friendlyDate(summary.scannedAtIso)}</span>
          </div>

          <div className="mt-2 flex flex-wrap gap-4 text-xs text-muted">
            <span>{summary.scannedTargets}/{summary.requestedTargets} targets</span>
            <span>{summary.hostsReachable} reachable</span>
            <span>{totalAdvisories} advisory matches</span>
          </div>

          {totalAdvisories > 0 ? (
            <div className="mt-2 flex flex-wrap gap-2">
              {summary.advisoryCountCritical > 0 ? (
                <span className="rounded-full border border-rose-400/30 bg-rose-400/10 px-2 py-0.5 text-[10px] text-rose-100">
                  {summary.advisoryCountCritical} critical
                </span>
              ) : null}
              {summary.advisoryCountHigh > 0 ? (
                <span className="rounded-full border border-orange-400/30 bg-orange-400/10 px-2 py-0.5 text-[10px] text-orange-100">
                  {summary.advisoryCountHigh} high
                </span>
              ) : null}
              {summary.advisoryCountWarning > 0 ? (
                <span className="rounded-full border border-amber-400/30 bg-amber-400/10 px-2 py-0.5 text-[10px] text-amber-100">
                  {summary.advisoryCountWarning} warning
                </span>
              ) : null}
              {summary.advisoryCountInfo > 0 ? (
                <span className="rounded-full border border-line bg-white/5 px-2 py-0.5 text-[10px] text-muted">
                  {summary.advisoryCountInfo} info
                </span>
              ) : null}
            </div>
          ) : null}

          {summary.topAffectedHosts.length > 0 ? (
            <div className="mt-2 text-xs text-muted">
              Top affected: {summary.topAffectedHosts.join(', ')}
            </div>
          ) : null}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => onChooseBaseline(summary.id)}
            className={clsx(
              'rounded-full border px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] transition',
              isBaseline
                ? 'border-cyan-300/40 bg-cyan-400/15 text-cyan-100'
                : 'border-line bg-white/5 text-text hover:bg-white/10',
            )}
          >
            {isBaseline ? 'Baseline selected' : 'Set baseline'}
          </button>
          <button
            type="button"
            onClick={() => onChooseCandidate(summary.id)}
            className={clsx(
              'rounded-full border px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] transition',
              isCandidate
                ? 'border-amber-300/40 bg-amber-400/15 text-amber-100'
                : 'border-line bg-white/5 text-text hover:bg-white/10',
            )}
          >
            {isCandidate ? 'Candidate selected' : 'Set candidate'}
          </button>
          <button
            type="button"
            onClick={() => void handleExpand()}
            className="rounded-full border border-line bg-white/5 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-text transition hover:bg-white/10"
          >
            {expanded ? 'Collapse' : 'Review'}
          </button>
          {expanded && entry ? (
            <>
              <button
                type="button"
                onClick={handleExportJson}
                className="rounded-full border border-line bg-white/5 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-text transition hover:bg-white/10"
              >
                JSON
              </button>
              <button
                type="button"
                onClick={handleExportCsv}
                className="rounded-full border border-line bg-white/5 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-text transition hover:bg-white/10"
              >
                CSV
              </button>
            </>
          ) : null}
          {confirmDelete ? (
            <>
              <button
                type="button"
                onClick={() => onDelete(summary.id)}
                className="rounded-full border border-rose-400/30 bg-rose-400/10 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.16em] text-rose-100 transition hover:bg-rose-400/20"
              >
                Confirm delete
              </button>
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="rounded-full border border-line bg-white/5 px-3 py-1.5 text-[11px] text-muted transition hover:bg-white/10"
              >
                Cancel
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              className="rounded-full border border-line bg-white/5 px-3 py-1.5 text-[11px] text-muted transition hover:border-rose-400/30 hover:text-rose-100"
            >
              Delete
            </button>
          )}
        </div>
      </div>

      {expanded ? (
        <div className="mt-4 border-t border-line pt-4">
          {loadingEntry ? (
            <p className="text-sm text-muted">Loading scan details…</p>
          ) : loadError ? (
            <p className="text-sm text-amber-100">{loadError}</p>
          ) : entry ? (
            <ExpandedReport report={entry.report} />
          ) : null}
        </div>
      ) : null}
    </article>
  );
}

// ── page ──────────────────────────────────────────────────────────────────────

interface AdvisoryFinding {
  key: string;
  host: string;
  ip: string;
  port: number;
  advisoryId: string;
  title: string;
  severity: string;
}

function collectFindings(report: ActiveScanReport): AdvisoryFinding[] {
  const findings: AdvisoryFinding[] = [];
  for (const device of report.devices) {
    for (const port of device.openPorts) {
      for (const advisory of port.advisories) {
        findings.push({
          key: `${device.deviceId}|${port.port}|${advisory.id}`,
          host: device.displayName,
          ip: device.ipAddress,
          port: port.port,
          advisoryId: advisory.id,
          title: advisory.title,
          severity: advisory.severity,
        });
      }
    }
  }
  return findings;
}

function severityCounts(report: ActiveScanReport) {
  const counts = {
    critical: 0,
    high: 0,
    warning: 0,
    info: 0,
  };
  for (const finding of collectFindings(report)) {
    const rank = advisorySeverityToRank(finding.severity);
    if (rank === severityRank.critical) counts.critical++;
    else if (rank === severityRank.high) counts.high++;
    else if (rank === severityRank.warning) counts.warning++;
    else counts.info++;
  }
  return counts;
}

function totalAdvisoryCount(report: ActiveScanReport): number {
  return report.devices.reduce((count, device) => count + device.openPorts.reduce((inner, port) => inner + port.advisories.length, 0), 0);
}

function hostFindingCounts(report: ActiveScanReport): Map<string, number> {
  const counts = new Map<string, number>();
  for (const device of report.devices) {
    const total = device.openPorts.reduce((count, port) => count + port.advisories.length, 0);
    if (total > 0) counts.set(device.displayName, total);
  }
  return counts;
}

function deltaTone(value: number): string {
  if (value > 0) return 'text-rose-100';
  if (value < 0) return 'text-emerald-100';
  return 'text-muted';
}

function deltaText(value: number): string {
  if (value > 0) return `+${value}`;
  return `${value}`;
}

export function ScanHistoryPage() {
  const [summaries, setSummaries] = useState<ScanHistorySummary[]>([]);
  const [isLoading, setIsLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [profileFilter, setProfileFilter] = useState<'all' | 'quick' | 'balanced' | 'deep'>('all');
  const [baselineId, setBaselineId] = useState<string | null>(null);
  const [candidateId, setCandidateId] = useState<string | null>(null);
  const [baselineEntry, setBaselineEntry] = useState<ScanHistoryEntry | null>(null);
  const [candidateEntry, setCandidateEntry] = useState<ScanHistoryEntry | null>(null);
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

  useEffect(() => {
    setIsLoading(true);
    listScanHistory(50)
      .then((list) => {
        setSummaries(list);
        setIsLoading(false);
      })
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : 'Failed to load scan history.');
        setIsLoading(false);
      });
  }, []);

  function handleDelete(id: string) {
    deleteScanHistoryEntry(id).catch(() => undefined);
    setSummaries((prev) => prev.filter((s) => s.id !== id));
    setBaselineId((current) => (current === id ? null : current));
    setCandidateId((current) => (current === id ? null : current));
  }

  useEffect(() => {
    if (!baselineId || !candidateId) {
      setBaselineEntry(null);
      setCandidateEntry(null);
      setCompareError(null);
      return;
    }

    if (baselineId === candidateId) {
      setCompareError('Choose two different scan entries to compare.');
      setBaselineEntry(null);
      setCandidateEntry(null);
      return;
    }

    setCompareLoading(true);
    setCompareError(null);

    Promise.all([getScanHistoryEntry(baselineId), getScanHistoryEntry(candidateId)])
      .then(([baseline, candidate]) => {
        if (!baseline || !candidate) {
          setCompareError('Comparison requires full scan payloads, which are unavailable in preview mode.');
          setBaselineEntry(null);
          setCandidateEntry(null);
          return;
        }
        setBaselineEntry(baseline);
        setCandidateEntry(candidate);
      })
      .catch((error) => {
        setCompareError(error instanceof Error ? error.message : 'Failed to load comparison data.');
        setBaselineEntry(null);
        setCandidateEntry(null);
      })
      .finally(() => setCompareLoading(false));
  }, [baselineId, candidateId]);

  const filtered = useMemo(() => {
    if (profileFilter === 'all') return summaries;
    return summaries.filter((s) => s.profile === profileFilter);
  }, [profileFilter, summaries]);

  const totalAdvisories = useMemo(
    () => summaries.reduce((n, s) => n + s.advisoryCountCritical + s.advisoryCountHigh + s.advisoryCountWarning + s.advisoryCountInfo, 0),
    [summaries],
  );
  const criticalScans = summaries.filter((s) => s.advisoryCountCritical > 0).length;

  const comparison = useMemo(() => {
    if (!baselineEntry || !candidateEntry) return null;

    const baselineCounts = severityCounts(baselineEntry.report);
    const candidateCounts = severityCounts(candidateEntry.report);
    const baselineFindings = collectFindings(baselineEntry.report);
    const candidateFindings = collectFindings(candidateEntry.report);
    const baselineMap = new Map(baselineFindings.map((f) => [f.key, f]));
    const candidateMap = new Map(candidateFindings.map((f) => [f.key, f]));

    const introduced = candidateFindings.filter((finding) => !baselineMap.has(finding.key));
    const resolved = baselineFindings.filter((finding) => !candidateMap.has(finding.key));

    const baselineHosts = hostFindingCounts(baselineEntry.report);
    const candidateHosts = hostFindingCounts(candidateEntry.report);
    const allHosts = new Set([...baselineHosts.keys(), ...candidateHosts.keys()]);
    const hostChanges = [...allHosts]
      .map((host) => {
        const previous = baselineHosts.get(host) ?? 0;
        const current = candidateHosts.get(host) ?? 0;
        return {
          host,
          previous,
          current,
          delta: current - previous,
        };
      })
      .filter((item) => item.delta !== 0)
      .sort((a, b) => Math.abs(b.delta) - Math.abs(a.delta));

    return {
      baselineCounts,
      candidateCounts,
      introduced,
      resolved,
      hostChanges,
      baselineTotal: totalAdvisoryCount(baselineEntry.report),
      candidateTotal: totalAdvisoryCount(candidateEntry.report),
    };
  }, [baselineEntry, candidateEntry]);

  return (
    <div className="space-y-6">
      <section className="grid gap-4 md:grid-cols-4">
        <article className="glass-panel p-5">
          <div className="metric-label">Saved scans</div>
          <div className="mt-2 text-3xl font-display font-semibold text-text">{summaries.length}</div>
          <p className="mt-2 text-sm text-muted">Total scan runs recorded locally.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">With critical findings</div>
          <div className="mt-2 text-3xl font-display font-semibold text-rose-200">{criticalScans}</div>
          <p className="mt-2 text-sm text-muted">Scans that returned at least one critical advisory.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">Total advisory matches</div>
          <div className="mt-2 text-3xl font-display font-semibold text-amber-100">{totalAdvisories}</div>
          <p className="mt-2 text-sm text-muted">Advisory correlations across all recorded scans.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">Storage</div>
          <div className="mt-2 text-3xl font-display font-semibold text-cyan-100">Local</div>
          <p className="mt-2 text-sm text-muted">All scan history is stored on-device only.</p>
        </article>
      </section>

      <section className="glass-panel p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="metric-label">Scan comparison</div>
            <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Baseline vs candidate</h3>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <select
              value={baselineId ?? ''}
              onChange={(event) => setBaselineId(event.target.value || null)}
              className="rounded-full border border-line bg-white/5 px-3 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-text outline-none"
            >
              <option value="">Select baseline</option>
              {summaries.map((summary) => (
                <option key={`baseline-${summary.id}`} value={summary.id}>
                  {friendlyDate(summary.scannedAtIso)} ({summary.profile})
                </option>
              ))}
            </select>
            <select
              value={candidateId ?? ''}
              onChange={(event) => setCandidateId(event.target.value || null)}
              className="rounded-full border border-line bg-white/5 px-3 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-text outline-none"
            >
              <option value="">Select candidate</option>
              {summaries.map((summary) => (
                <option key={`candidate-${summary.id}`} value={summary.id}>
                  {friendlyDate(summary.scannedAtIso)} ({summary.profile})
                </option>
              ))}
            </select>
          </div>
        </div>

        <p className="mt-2 text-sm text-muted">
          Compare severity totals, newly introduced advisories, resolved advisories, and hosts with changed findings between two saved scans.
        </p>

        {compareLoading ? <p className="mt-4 text-sm text-muted">Loading comparison…</p> : null}
        {compareError ? (
          <div className="mt-4 rounded-2xl border border-amber-400/30 bg-amber-400/10 p-3 text-sm text-amber-50">
            {compareError}
          </div>
        ) : null}

        {!compareLoading && !compareError && comparison ? (
          <div className="mt-5 space-y-5">
            <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <div className="metric-label">Advisory total delta</div>
                <p className={clsx('mt-2 text-2xl font-display font-semibold', deltaTone(comparison.candidateTotal - comparison.baselineTotal))}>
                  {deltaText(comparison.candidateTotal - comparison.baselineTotal)}
                </p>
                <p className="mt-1 text-xs text-muted">
                  {comparison.baselineTotal} baseline {'->'} {comparison.candidateTotal} candidate
                </p>
              </article>
              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <div className="metric-label">Newly introduced</div>
                <p className="mt-2 text-2xl font-display font-semibold text-rose-100">{comparison.introduced.length}</p>
                <p className="mt-1 text-xs text-muted">Findings present only in candidate.</p>
              </article>
              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <div className="metric-label">Resolved findings</div>
                <p className="mt-2 text-2xl font-display font-semibold text-emerald-100">{comparison.resolved.length}</p>
                <p className="mt-1 text-xs text-muted">Findings present only in baseline.</p>
              </article>
              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <div className="metric-label">Hosts with change</div>
                <p className="mt-2 text-2xl font-display font-semibold text-cyan-100">{comparison.hostChanges.length}</p>
                <p className="mt-1 text-xs text-muted">Hosts where advisory totals changed.</p>
              </article>
            </div>

            <div className="rounded-2xl border border-line bg-white/5 p-4">
              <h4 className="text-sm font-semibold uppercase tracking-[0.16em] text-muted">Severity comparison</h4>
              <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
                {[
                  ['Critical', comparison.baselineCounts.critical, comparison.candidateCounts.critical],
                  ['High', comparison.baselineCounts.high, comparison.candidateCounts.high],
                  ['Warning', comparison.baselineCounts.warning, comparison.candidateCounts.warning],
                  ['Info', comparison.baselineCounts.info, comparison.candidateCounts.info],
                ].map(([label, baseline, candidate]) => {
                  const delta = Number(candidate) - Number(baseline);
                  return (
                    <div key={String(label)} className="rounded-xl border border-line bg-black/10 p-3 text-xs">
                      <div className="text-muted">{label}</div>
                      <div className="mt-1 text-sm text-text">{baseline} {'->'} {candidate}</div>
                      <div className={clsx('mt-1 text-[11px] font-semibold', deltaTone(delta))}>{deltaText(delta)}</div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="grid gap-4 xl:grid-cols-2">
              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <h4 className="text-sm font-semibold uppercase tracking-[0.16em] text-rose-100">Newly introduced advisories</h4>
                {comparison.introduced.length === 0 ? (
                  <p className="mt-2 text-sm text-muted">No newly introduced advisories.</p>
                ) : (
                  <div className="mt-3 space-y-2">
                    {comparison.introduced.map((finding) => (
                      <div key={`introduced-${finding.key}`} className="rounded-xl border border-rose-400/20 bg-rose-400/10 p-3">
                        <p className="text-xs font-semibold text-text">{finding.advisoryId} - {finding.title}</p>
                        <p className="mt-1 text-xs text-muted">{finding.host} ({finding.ip}) on port {finding.port}</p>
                        <p className="mt-1 text-[11px] uppercase tracking-[0.14em] text-rose-100">{finding.severity}</p>
                      </div>
                    ))}
                  </div>
                )}
              </article>

              <article className="rounded-2xl border border-line bg-white/5 p-4">
                <h4 className="text-sm font-semibold uppercase tracking-[0.16em] text-emerald-100">Resolved advisories</h4>
                {comparison.resolved.length === 0 ? (
                  <p className="mt-2 text-sm text-muted">No resolved advisories.</p>
                ) : (
                  <div className="mt-3 space-y-2">
                    {comparison.resolved.map((finding) => (
                      <div key={`resolved-${finding.key}`} className="rounded-xl border border-emerald-400/20 bg-emerald-400/10 p-3">
                        <p className="text-xs font-semibold text-text">{finding.advisoryId} - {finding.title}</p>
                        <p className="mt-1 text-xs text-muted">{finding.host} ({finding.ip}) on port {finding.port}</p>
                        <p className="mt-1 text-[11px] uppercase tracking-[0.14em] text-emerald-100">{finding.severity}</p>
                      </div>
                    ))}
                  </div>
                )}
              </article>
            </div>

            <article className="rounded-2xl border border-line bg-white/5 p-4">
              <h4 className="text-sm font-semibold uppercase tracking-[0.16em] text-cyan-100">Hosts with changed findings</h4>
              {comparison.hostChanges.length === 0 ? (
                <p className="mt-2 text-sm text-muted">No host-level advisory count changes.</p>
              ) : (
                <div className="mt-3 space-y-2">
                  {comparison.hostChanges.map((hostChange) => (
                    <div key={hostChange.host} className="rounded-xl border border-line bg-black/10 p-3 text-xs">
                      <p className="font-semibold text-text">{hostChange.host}</p>
                      <p className="mt-1 text-muted">{hostChange.previous} {'->'} {hostChange.current}</p>
                      <p className={clsx('mt-1 text-[11px] font-semibold uppercase tracking-[0.14em]', deltaTone(hostChange.delta))}>
                        {deltaText(hostChange.delta)}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </article>
          </div>
        ) : null}
      </section>

      <section className="glass-panel p-5 sm:p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="metric-label">Scan history</div>
            <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Prior scan results</h3>
          </div>
          <select
            value={profileFilter}
            onChange={(e) => setProfileFilter(e.target.value as typeof profileFilter)}
            className="rounded-full border border-line bg-white/5 px-3 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-text outline-none"
          >
            <option value="all">All profiles</option>
            <option value="quick">Quick</option>
            <option value="balanced">Balanced</option>
            <option value="deep">Deep</option>
          </select>
        </div>
        <p className="mt-2 text-sm text-muted">
          Each entry shows the scan timestamp, profile, discovery summary, and advisory counts. Click Review to expand the
          full result set and export a previous scan.
        </p>

        <div className="mt-5">
          {isLoading ? (
            <p className="text-sm text-muted">Loading scan history…</p>
          ) : loadError ? (
            <div className="rounded-3xl border border-rose-400/25 bg-rose-400/10 p-4 text-sm text-rose-100">{loadError}</div>
          ) : filtered.length === 0 ? (
            <div className="rounded-3xl border border-line bg-white/5 p-6 text-center text-sm text-muted">
              {summaries.length === 0
                ? 'No scan history yet. Run an active scan in the Vulnerabilities view to start building history.'
                : 'No scans match the selected profile filter.'}
            </div>
          ) : (
            <div className="space-y-4">
              {filtered.map((summary) => (
                <ScanHistoryCard
                  key={summary.id}
                  summary={summary}
                  onDelete={handleDelete}
                  onChooseBaseline={setBaselineId}
                  onChooseCandidate={setCandidateId}
                  isBaseline={baselineId === summary.id}
                  isCandidate={candidateId === summary.id}
                />
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

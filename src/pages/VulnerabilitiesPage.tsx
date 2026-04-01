import clsx from 'clsx';
import { useMemo, useState } from 'react';
import {
  reloadAdvisoryRulesDev,
  runActiveScan,
  saveScanHistory,
  validateAdvisoryRules,
} from '../services/tauri';
import type {
  ActiveScanDeviceResult,
  ActiveScanProfile,
  ActiveScanReport,
  AppBootstrap,
  DeviceRecord,
  ExportSeverity,
  RuleReloadResult,
  RuleValidationReport,
} from '../types/domain';

interface VulnerabilitiesPageProps {
  bootstrap: AppBootstrap;
}

interface RiskAssessment {
  device: DeviceRecord;
  score: number;
  band: 'low' | 'medium' | 'high' | 'critical';
  findings: string[];
  actions: string[];
  likelyOpenPorts: number[];
}

interface ExportFilters {
  minSeverity: ExportSeverity;
  onlyHostsWithAdvisories: boolean;
  onlyHostsWithOpenPorts: boolean;
  selectedProfileOnly: boolean;
  includeReferences: boolean;
  summaryOnly: boolean;
}

const bandClass: Record<RiskAssessment['band'], string> = {
  low: 'border-emerald-400/30 bg-emerald-400/10 text-emerald-100',
  medium: 'border-amber-400/30 bg-amber-400/10 text-amber-100',
  high: 'border-orange-400/30 bg-orange-400/10 text-orange-100',
  critical: 'border-rose-400/30 bg-rose-400/10 text-rose-100',
};

const profileMeta: Record<
  ActiveScanProfile,
  {
    label: string;
    description: string;
    durationPerTargetMs: [number, number];
    impact: 'Low' | 'Moderate' | 'Higher';
  }
> = {
  quick: {
    label: 'Quick',
    description: 'Checks a minimal management/web port set for rapid triage.',
    durationPerTargetMs: [300, 900],
    impact: 'Low',
  },
  balanced: {
    label: 'Balanced',
    description: 'Covers common administrative and shared-service ports for most audits.',
    durationPerTargetMs: [900, 2200],
    impact: 'Moderate',
  },
  deep: {
    label: 'Deep',
    description: 'Expands to legacy and remote-management surfaces for deeper exposure checks.',
    durationPerTargetMs: [2200, 5200],
    impact: 'Higher',
  },
};

const severityRank: Record<ExportSeverity, number> = {
  info: 0,
  warning: 1,
  high: 2,
  critical: 3,
};

function advisorySeverityToRank(value: string): number {
  const normalized = value.toLowerCase();
  if (normalized === 'critical') {
    return severityRank.critical;
  }
  if (normalized === 'high') {
    return severityRank.high;
  }
  if (normalized === 'warning' || normalized === 'medium') {
    return severityRank.warning;
  }
  return severityRank.info;
}

function msToReadableSeconds(milliseconds: number): string {
  return `${Math.max(1, Math.round(milliseconds / 1000))}s`;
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

function classifyBand(score: number): RiskAssessment['band'] {
  if (score >= 85) {
    return 'critical';
  }
  if (score >= 65) {
    return 'high';
  }
  if (score >= 40) {
    return 'medium';
  }
  return 'low';
}

function evaluateDevice(device: DeviceRecord): RiskAssessment {
  let score = 8;
  const findings: string[] = [];
  const actions: string[] = [];
  const likelyOpenPorts = new Set<number>();

  if (device.deviceClass === 'camera' || device.deviceClass === 'smart-home' || device.deviceClass === 'iot-bulb') {
    score += 28;
    findings.push('IoT-class endpoint with higher historical exposure rates and weaker default hardening.');
    actions.push('Place this device in an isolated VLAN/SSID with egress-only internet policy.');
    likelyOpenPorts.add(80);
    likelyOpenPorts.add(443);
  }

  if (device.deviceClass === 'printer') {
    score += 24;
    findings.push('Printer-class endpoint may expose management protocols (web UI, SNMP, IPP/9100).');
    actions.push('Disable unused print services and restrict printer management to admin hosts only.');
    likelyOpenPorts.add(80);
    likelyOpenPorts.add(443);
    likelyOpenPorts.add(631);
    likelyOpenPorts.add(9100);
  }

  if (device.deviceClass === 'nas-server') {
    score += 24;
    findings.push('NAS/server profile likely exposes SMB or admin services that need patching discipline.');
    actions.push('Enforce MFA/admin restrictions, patch firmware, and disable internet-facing remote admin.');
    likelyOpenPorts.add(445);
    likelyOpenPorts.add(5000);
    likelyOpenPorts.add(5001);
  }

  if (device.discoverySources.includes('SSDP')) {
    score += 14;
    findings.push('SSDP advertisement observed, indicating discoverable local service surface.');
    actions.push('Disable UPnP/SSDP where not needed, especially on IoT and media endpoints.');
    likelyOpenPorts.add(1900);
  }

  if (device.discoverySources.includes('mDNS')) {
    score += 10;
    findings.push('mDNS service announcement seen, which broadens local service discoverability.');
    actions.push('Review mDNS-enabled services and limit cross-segment multicast propagation.');
    likelyOpenPorts.add(5353);
  }

  if (device.deviceClass === 'unknown' || device.confidence < 70) {
    score += 15;
    findings.push('Uncertain fingerprinting lowers trust in identity and attack-surface assumptions.');
    actions.push('Confirm device owner, purpose, and firmware status before granting broad access.');
  }

  if (!device.active) {
    score += 6;
    findings.push('Inactive now, which can indicate intermittent unmanaged/guest behavior.');
  }

  if (device.connectionTypeGuess === 'wireless') {
    score += 8;
    findings.push('Wireless endpoint risk depends on SSID policy and WPA posture.');
    actions.push('Ensure WPA2/WPA3, disable legacy auth, and enforce non-shared credentials.');
  }

  score = Math.min(99, score);
  const band = classifyBand(score);

  if (actions.length === 0) {
    actions.push('Maintain regular firmware patching and keep management interfaces access-controlled.');
  }

  return {
    device,
    score,
    band,
    findings,
    actions,
    likelyOpenPorts: Array.from(likelyOpenPorts).sort((a, b) => a - b),
  };
}

function filterReportDevices(scanReport: ActiveScanReport, filters: ExportFilters, selectedProfile: ActiveScanProfile): ActiveScanDeviceResult[] {
  if (filters.selectedProfileOnly && scanReport.profile !== selectedProfile) {
    return [];
  }

  return scanReport.devices
    .map((device) => ({
      ...device,
      openPorts: device.openPorts
        .map((port) => ({
          ...port,
          advisories: port.advisories.filter(
            (advisory) => advisorySeverityToRank(advisory.severity) >= severityRank[filters.minSeverity],
          ),
        }))
        .filter((port) => !filters.onlyHostsWithAdvisories || port.advisories.length > 0),
    }))
    .filter((device) => !filters.onlyHostsWithOpenPorts || device.openPorts.length > 0)
    .filter((device) => !filters.onlyHostsWithAdvisories || device.openPorts.some((port) => port.advisories.length > 0));
}

export function VulnerabilitiesPage({ bootstrap }: VulnerabilitiesPageProps) {
  const [scanReport, setScanReport] = useState<ActiveScanReport | null>(null);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanProfile, setScanProfile] = useState<ActiveScanProfile>('balanced');
  const [scanTargetLimit, setScanTargetLimit] = useState(12);
  const [filters, setFilters] = useState<ExportFilters>({
    minSeverity: 'warning',
    onlyHostsWithAdvisories: false,
    onlyHostsWithOpenPorts: false,
    selectedProfileOnly: true,
    includeReferences: true,
    summaryOnly: false,
  });
  const [reloadResult, setReloadResult] = useState<RuleReloadResult | null>(null);
  const [reloadError, setReloadError] = useState<string | null>(null);
  const [isReloadingRules, setIsReloadingRules] = useState(false);
  const [ruleJsonInput, setRuleJsonInput] = useState('');
  const [validationReport, setValidationReport] = useState<RuleValidationReport | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [isValidatingRules, setIsValidatingRules] = useState(false);

  const assessments = useMemo(() => bootstrap.snapshot.devices.map(evaluateDevice).sort((a, b) => b.score - a.score), [bootstrap.snapshot.devices]);
  const criticalCount = assessments.filter((item) => item.band === 'critical').length;
  const highCount = assessments.filter((item) => item.band === 'high').length;
  const scanResultsByDeviceId = useMemo(() => new Map(scanReport?.devices.map((item) => [item.deviceId, item]) ?? []), [scanReport]);
  const advisoryCount = useMemo(
    () => scanReport?.devices.reduce((count, device) => count + device.openPorts.reduce((inner, port) => inner + port.advisories.length, 0), 0) ?? 0,
    [scanReport],
  );
  const selectedProfileMeta = profileMeta[scanProfile];
  const estimatedTotalMsRange: [number, number] = [
    selectedProfileMeta.durationPerTargetMs[0] * scanTargetLimit,
    selectedProfileMeta.durationPerTargetMs[1] * scanTargetLimit,
  ];

  const filteredExportDevices = useMemo(() => {
    if (!scanReport) {
      return [];
    }
    return filterReportDevices(scanReport, filters, scanProfile);
  }, [filters, scanProfile, scanReport]);

  function exportJson(): void {
    if (!scanReport) {
      return;
    }

    const filteredReport = {
      scanTimestampIso: scanReport.scannedAtIso,
      profile: scanReport.profile,
      requestedTargets: scanReport.requestedTargets,
      scannedTargets: scanReport.scannedTargets,
      selectedProfile: scanProfile,
      exportFilters: filters,
      warnings: scanReport.warnings,
      results: filters.summaryOnly
        ? filteredExportDevices.map((device) => ({
            targetHost: {
              id: device.deviceId,
              name: device.displayName,
              ipAddress: device.ipAddress,
            },
            reachable: device.reachable,
            openPortCount: device.openPorts.length,
            advisoryCount: device.openPorts.reduce((count, port) => count + port.advisories.length, 0),
            maxSeverity: device.openPorts
              .flatMap((port) => port.advisories)
              .map((advisory) => advisory.severity)
              .sort((a, b) => advisorySeverityToRank(b) - advisorySeverityToRank(a))[0] ?? 'none',
          }))
        : filteredExportDevices.map((device) => ({
            targetHost: {
              id: device.deviceId,
              name: device.displayName,
              ipAddress: device.ipAddress,
            },
            reachable: device.reachable,
            warning: device.warning,
            services: device.openPorts.map((port) => ({
              port: port.port,
              service: port.serviceHint,
              productHint: port.productHint,
              versionHint: port.versionHint,
              advisories: port.advisories.map((advisory) => ({
                id: advisory.id,
                title: advisory.title,
                severity: advisory.severity,
                recommendation: advisory.remediation,
                references: filters.includeReferences ? advisory.references : [],
              })),
            })),
          })),
    };

    triggerDownload(
      `pulselan-active-scan-${new Date().toISOString().replaceAll(':', '-')}.json`,
      'application/json;charset=utf-8',
      JSON.stringify(
        {
          exportedAtIso: new Date().toISOString(),
          localOnly: true,
          ...filteredReport,
        },
        null,
        2,
      ),
    );
  }

  function exportCsv(): void {
    if (!scanReport) {
      return;
    }

    const headers = filters.summaryOnly
      ? [
          'scanTimestampIso',
          'profile',
          'requestedTargets',
          'scannedTargets',
          'targetDeviceId',
          'targetHost',
          'targetIp',
          'reachable',
          'openPortCount',
          'advisoryCount',
          'maxSeverity',
        ]
      : [
          'scanTimestampIso',
          'profile',
          'requestedTargets',
          'scannedTargets',
          'targetDeviceId',
          'targetHost',
          'targetIp',
          'servicePort',
          'serviceName',
          'productHint',
          'versionHint',
          'advisoryId',
          'advisoryTitle',
          'severity',
          'recommendation',
          'references',
        ];

    const rows: string[] = [headers.join(',')];

    if (filters.summaryOnly) {
      filteredExportDevices.forEach((device) => {
        const advisories = device.openPorts.flatMap((port) => port.advisories);
        const maxSeverity = advisories
          .map((advisory) => advisory.severity)
          .sort((a, b) => advisorySeverityToRank(b) - advisorySeverityToRank(a))[0] ?? 'none';

        rows.push(
          [
            scanReport.scannedAtIso,
            scanReport.profile,
            String(scanReport.requestedTargets),
            String(scanReport.scannedTargets),
            device.deviceId,
            device.displayName,
            device.ipAddress,
            String(device.reachable),
            String(device.openPorts.length),
            String(advisories.length),
            maxSeverity,
          ]
            .map(csvEscape)
            .join(','),
        );
      });
    } else {
      filteredExportDevices.forEach((device) => {
        if (device.openPorts.length === 0) {
          rows.push(
            [
              scanReport.scannedAtIso,
              scanReport.profile,
              String(scanReport.requestedTargets),
              String(scanReport.scannedTargets),
              device.deviceId,
              device.displayName,
              device.ipAddress,
              '',
              '',
              '',
              '',
              '',
              '',
              '',
              '',
              '',
            ]
              .map(csvEscape)
              .join(','),
          );
          return;
        }

        device.openPorts.forEach((port) => {
          if (port.advisories.length === 0) {
            rows.push(
              [
                scanReport.scannedAtIso,
                scanReport.profile,
                String(scanReport.requestedTargets),
                String(scanReport.scannedTargets),
                device.deviceId,
                device.displayName,
                device.ipAddress,
                String(port.port),
                port.serviceHint,
                port.productHint ?? '',
                port.versionHint ?? '',
                '',
                '',
                '',
                '',
                '',
              ]
                .map(csvEscape)
                .join(','),
            );
            return;
          }

          port.advisories.forEach((advisory) => {
            rows.push(
              [
                scanReport.scannedAtIso,
                scanReport.profile,
                String(scanReport.requestedTargets),
                String(scanReport.scannedTargets),
                device.deviceId,
                device.displayName,
                device.ipAddress,
                String(port.port),
                port.serviceHint,
                port.productHint ?? '',
                port.versionHint ?? '',
                advisory.id,
                advisory.title,
                advisory.severity,
                advisory.remediation,
                filters.includeReferences ? advisory.references.join(' | ') : '',
              ]
                .map(csvEscape)
                .join(','),
            );
          });
        });
      });
    }

    triggerDownload(
      `pulselan-active-scan-${new Date().toISOString().replaceAll(':', '-')}.csv`,
      'text/csv;charset=utf-8',
      `${rows.join('\n')}\n`,
    );
  }

  async function handleActiveScan() {
    setIsScanning(true);
    setScanError(null);

    try {
      const report = await runActiveScan(
        bootstrap.snapshot.devices.slice(0, scanTargetLimit).map((device) => ({
          deviceId: device.id,
          displayName: device.displayName,
          ipAddress: device.ipAddress,
          discoverySources: device.discoverySources,
        })),
        {
          profile: scanProfile,
          maxTargets: scanTargetLimit,
        },
      );
      setScanReport(report);
      // Best-effort save to history – do not block UI on failure.
      saveScanHistory(report).catch(() => undefined);
    } catch (error) {
      setScanError(error instanceof Error ? error.message : 'Active scan failed.');
    } finally {
      setIsScanning(false);
    }
  }

  async function handleReloadRules() {
    setIsReloadingRules(true);
    setReloadError(null);

    try {
      const result = await reloadAdvisoryRulesDev();
      setReloadResult(result);
      if (!result.success) {
        setReloadError(result.message);
      }
    } catch (error) {
      setReloadError(error instanceof Error ? error.message : 'Rule reload failed.');
    } finally {
      setIsReloadingRules(false);
    }
  }

  async function handleValidateRules() {
    setIsValidatingRules(true);
    setValidationError(null);

    try {
      const result = await validateAdvisoryRules(ruleJsonInput);
      setValidationReport(result);
      if (!result.valid && result.errors.length > 0) {
        setValidationError(result.errors[0]);
      }
    } catch (error) {
      setValidationError(error instanceof Error ? error.message : 'Rule validation failed.');
    } finally {
      setIsValidatingRules(false);
    }
  }

  async function handleRuleFilePicked(file: File | null) {
    if (!file) {
      return;
    }
    const content = await file.text();
    setRuleJsonInput(content);
  }

  return (
    <div className="space-y-6">
      <section className="grid gap-4 md:grid-cols-4">
        <article className="glass-panel p-5">
          <div className="metric-label">Risk summary</div>
          <div className="mt-2 text-3xl font-display font-semibold text-text">{criticalCount + highCount}</div>
          <p className="mt-2 text-sm text-muted">Endpoints currently ranked high or critical by passive heuristic scoring.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">Critical</div>
          <div className="mt-2 text-3xl font-display font-semibold text-rose-200">{criticalCount}</div>
          <p className="mt-2 text-sm text-muted">Needs immediate segmentation/patch review.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">High</div>
          <div className="mt-2 text-3xl font-display font-semibold text-amber-100">{highCount}</div>
          <p className="mt-2 text-sm text-muted">Prioritize hardening and service minimization.</p>
        </article>
        <article className="glass-panel p-5">
          <div className="metric-label">Advisory matches</div>
          <div className="mt-2 text-3xl font-display font-semibold text-cyan-100">{advisoryCount}</div>
          <p className="mt-2 text-sm text-muted">Offline advisory correlations from confirmed services and version hints.</p>
        </article>
      </section>

      <section className="glass-panel p-5 sm:p-6">
        <div className="mb-5 grid gap-3 md:grid-cols-3">
          {(Object.keys(profileMeta) as ActiveScanProfile[]).map((profileKey) => {
            const meta = profileMeta[profileKey];
            const selected = scanProfile === profileKey;
            return (
              <article
                key={profileKey}
                className={clsx(
                  'rounded-3xl border p-4 transition',
                  selected
                    ? 'border-accent bg-[linear-gradient(120deg,rgba(56,189,248,0.14),rgba(16,185,129,0.08))]'
                    : 'border-line bg-white/5',
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="text-sm font-semibold text-text">{meta.label}</div>
                  <span className={clsx('rounded-full border px-2 py-1 text-[10px] uppercase tracking-[0.14em]', meta.impact === 'Low' ? 'border-emerald-400/30 text-emerald-200' : meta.impact === 'Moderate' ? 'border-amber-400/30 text-amber-100' : 'border-orange-400/30 text-orange-100')}>
                    {meta.impact}
                  </span>
                </div>
                <p className="mt-2 text-xs text-muted">{meta.description}</p>
                <div className="mt-3 text-[11px] uppercase tracking-[0.14em] text-muted">
                  {msToReadableSeconds(meta.durationPerTargetMs[0])} to {msToReadableSeconds(meta.durationPerTargetMs[1])} per target
                </div>
              </article>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="metric-label">Vulnerability intelligence</div>
            <h3 className="mt-2 font-display text-xl sm:text-2xl font-semibold">Potential exposure by endpoint</h3>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={scanProfile}
              onChange={(event) => setScanProfile(event.target.value as ActiveScanProfile)}
              className="rounded-full border border-line bg-white/5 px-3 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-text outline-none"
            >
              <option value="quick">Quick</option>
              <option value="balanced">Balanced</option>
              <option value="deep">Deep</option>
            </select>
            <select
              value={scanTargetLimit}
              onChange={(event) => setScanTargetLimit(Number(event.target.value))}
              className="rounded-full border border-line bg-white/5 px-3 py-2 text-xs font-semibold uppercase tracking-[0.12em] text-text outline-none"
            >
              <option value={6}>6 targets</option>
              <option value={12}>12 targets</option>
              <option value={20}>20 targets</option>
              <option value={30}>30 targets</option>
            </select>
            <button
              type="button"
              onClick={() => void handleActiveScan()}
              disabled={isScanning}
              className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-wait disabled:opacity-60"
            >
              {isScanning ? 'Scanning...' : 'Run active scan'}
            </button>
          </div>
        </div>
        <p className="mt-3 text-sm text-muted">
          Passive scoring stays on by default. Active scan is opt-in with profile and target controls to keep runtime predictable.
        </p>
        <div className="mt-3 rounded-3xl border border-line bg-white/5 p-4 text-sm text-muted">
          <div>
            Planned run: <span className="font-semibold text-text">{selectedProfileMeta.label}</span> profile on{' '}
            <span className="font-semibold text-text">{scanTargetLimit}</span> targets, estimated total time{' '}
            <span className="font-semibold text-text">
              {msToReadableSeconds(estimatedTotalMsRange[0])} to {msToReadableSeconds(estimatedTotalMsRange[1])}
            </span>
            .
          </div>
          <div className="mt-2 text-xs text-amber-100">
            Authorized-use only: run active scans exclusively on networks and endpoints you own or are explicitly permitted to assess.
          </div>
        </div>

        <div className="mt-4 rounded-3xl border border-line bg-black/10 p-4">
          <div className="text-xs uppercase tracking-[0.2em] text-muted">Export Filters</div>
          <div className="mt-3 grid gap-3 lg:grid-cols-3">
            <label className="text-sm text-muted">
              Minimum severity
              <select
                value={filters.minSeverity}
                onChange={(event) => setFilters((prev) => ({ ...prev, minSeverity: event.target.value as ExportSeverity }))}
                className="mt-2 w-full rounded-2xl border border-line bg-white/5 px-3 py-2 text-sm text-text outline-none"
              >
                <option value="info">Info</option>
                <option value="warning">Warning</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </label>
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={filters.onlyHostsWithAdvisories}
                onChange={(event) => setFilters((prev) => ({ ...prev, onlyHostsWithAdvisories: event.target.checked }))}
              />
              Only hosts with advisories
            </label>
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={filters.onlyHostsWithOpenPorts}
                onChange={(event) => setFilters((prev) => ({ ...prev, onlyHostsWithOpenPorts: event.target.checked }))}
              />
              Only hosts with open ports
            </label>
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={filters.selectedProfileOnly}
                onChange={(event) => setFilters((prev) => ({ ...prev, selectedProfileOnly: event.target.checked }))}
              />
              Selected profile only
            </label>
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={filters.includeReferences}
                onChange={(event) => setFilters((prev) => ({ ...prev, includeReferences: event.target.checked }))}
              />
              Include references
            </label>
            <label className="flex items-center gap-2 text-sm text-muted">
              <input
                type="checkbox"
                checked={filters.summaryOnly}
                onChange={(event) => setFilters((prev) => ({ ...prev, summaryOnly: event.target.checked }))}
              />
              Summary-only export
            </label>
          </div>
          <div className="mt-3 text-xs text-muted">
            Export preview: {filteredExportDevices.length} hosts match filters.
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={exportJson}
            disabled={!scanReport}
            className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Export JSON
          </button>
          <button
            type="button"
            onClick={exportCsv}
            disabled={!scanReport}
            className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
          >
            Export CSV
          </button>
          <span className="text-xs text-muted">Local export only. Nothing is uploaded.</span>
        </div>

        <div className="mt-5 grid gap-4 xl:grid-cols-[1.1fr_1fr]">
          <section className="rounded-3xl border border-line bg-black/10 p-4">
            <div className="metric-label">Dev Rule Reload</div>
            <p className="mt-2 text-sm text-muted">Reload advisory-rules.json in development mode without restarting the app.</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleReloadRules()}
                disabled={isReloadingRules}
                className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-wait disabled:opacity-60"
              >
                {isReloadingRules ? 'Reloading...' : 'Reload Rules (Dev)'}
              </button>
            </div>
            {reloadResult ? (
              <div className="mt-3 rounded-2xl border border-line bg-white/5 p-3 text-sm text-muted">
                <div className={reloadResult.success ? 'text-emerald-200' : 'text-amber-100'}>{reloadResult.message}</div>
                <div className="mt-1">Active rules: {reloadResult.activeRuleCount}</div>
                <div className="mt-1">Fallback active: {reloadResult.usedFallback ? 'Yes' : 'No'}</div>
                {reloadResult.sourcePath ? <div className="mt-1">Source: {reloadResult.sourcePath}</div> : null}
              </div>
            ) : null}
            {reloadError ? <div className="mt-3 text-sm text-rose-200">{reloadError}</div> : null}
          </section>

          <section className="rounded-3xl border border-line bg-black/10 p-4">
            <div className="metric-label">Rule Validation Lab</div>
            <p className="mt-2 text-sm text-muted">Paste advisory JSON or load a file to run dry-run schema and structure validation.</p>
            <div className="mt-3 flex flex-wrap items-center gap-2">
              <input
                type="file"
                accept=".json,application/json"
                onChange={(event) => void handleRuleFilePicked(event.target.files?.[0] ?? null)}
                className="text-xs text-muted"
              />
              <button
                type="button"
                onClick={() => void handleValidateRules()}
                disabled={isValidatingRules || !ruleJsonInput.trim()}
                className="rounded-full border border-line bg-white/5 px-4 py-2 text-xs font-semibold uppercase tracking-[0.18em] text-text transition hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {isValidatingRules ? 'Validating...' : 'Validate JSON'}
              </button>
            </div>
            <textarea
              value={ruleJsonInput}
              onChange={(event) => setRuleJsonInput(event.target.value)}
              rows={7}
              placeholder="Paste advisory rule JSON here for dry-run validation..."
              className="mt-3 w-full rounded-2xl border border-line bg-white/5 p-3 text-xs text-text outline-none"
            />
            {validationReport ? (
              <div className="mt-3 rounded-2xl border border-line bg-white/5 p-3 text-sm text-muted">
                <div className={validationReport.valid ? 'text-emerald-200' : 'text-amber-100'}>
                  {validationReport.valid ? 'Valid advisory rule document.' : 'Invalid advisory rule document.'}
                </div>
                <div className="mt-1">Total rules: {validationReport.totalRules}</div>
                <div className="mt-1">Enabled: {validationReport.enabledRules} | Disabled: {validationReport.disabledRules}</div>
                {validationReport.duplicateIds.length > 0 ? (
                  <div className="mt-1">Duplicate IDs: {validationReport.duplicateIds.join(', ')}</div>
                ) : null}
                {validationReport.errors.length > 0 ? (
                  <div className="mt-2 text-rose-200">
                    {validationReport.errors.map((error) => (
                      <p key={error}>{error}</p>
                    ))}
                  </div>
                ) : null}
                {validationReport.warnings.length > 0 ? (
                  <div className="mt-2 text-amber-100">
                    {validationReport.warnings.map((warning) => (
                      <p key={warning}>{warning}</p>
                    ))}
                  </div>
                ) : null}
              </div>
            ) : null}
            {validationError ? <div className="mt-3 text-sm text-rose-200">{validationError}</div> : null}
          </section>
        </div>

        {scanError ? (
          <div className="mt-4 rounded-3xl border border-rose-400/25 bg-rose-400/10 p-4 text-sm text-rose-100">{scanError}</div>
        ) : null}

        {scanReport?.warnings.length ? (
          <div className="mt-4 rounded-3xl border border-amber-400/25 bg-amber-400/10 p-4 text-sm text-amber-50">
            {scanReport.warnings.map((warning) => (
              <p key={warning}>{warning}</p>
            ))}
          </div>
        ) : null}

        <div className="mt-5 space-y-4">
          {assessments.map((item) => (
            <article key={item.device.id} className="rounded-3xl border border-line bg-white/5 p-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-semibold text-text">{item.device.displayName}</div>
                  <div className="mt-1 text-xs text-muted">
                    {item.device.ipAddress} | {item.device.vendor} | {item.device.deviceClass.replaceAll('-', ' ')}
                  </div>
                </div>
                <span className={clsx('rounded-full border px-3 py-1 text-[11px] uppercase tracking-[0.18em]', bandClass[item.band])}>
                  {item.band} | {item.score}
                </span>
              </div>

              {item.likelyOpenPorts.length > 0 ? (
                <div className="mt-3 text-xs text-muted">
                  Likely exposed ports: {item.likelyOpenPorts.join(', ')}
                </div>
              ) : null}

              {scanResultsByDeviceId.get(item.device.id)?.openPorts.length ? (
                <div className="mt-3 rounded-2xl border border-emerald-400/20 bg-emerald-400/5 p-3">
                  <div className="text-xs uppercase tracking-[0.2em] text-emerald-100">Confirmed services</div>
                  <div className="mt-2 space-y-2 text-xs text-emerald-50">
                    {scanResultsByDeviceId.get(item.device.id)?.openPorts.map((port) => (
                      <div key={`${item.device.id}-${port.port}`}>
                        <span className="font-semibold">{port.port} ({port.serviceHint})</span>
                        {port.productHint ? ` | ${port.productHint}` : ''}
                        {port.versionHint ? ` | ${port.versionHint}` : ''}
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              {scanResultsByDeviceId.get(item.device.id)?.warning ? (
                <div className="mt-2 text-xs text-amber-100">{scanResultsByDeviceId.get(item.device.id)?.warning}</div>
              ) : null}

              <div className="mt-3 grid gap-3 lg:grid-cols-2">
                <div className="rounded-2xl border border-line bg-black/10 p-3">
                  <div className="text-xs uppercase tracking-[0.2em] text-muted">Findings</div>
                  <ul className="mt-2 space-y-1 text-sm text-muted">
                    {item.findings.slice(0, 3).map((finding) => (
                      <li key={`${item.device.id}-${finding}`}>{finding}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-2xl border border-line bg-black/10 p-3">
                  <div className="text-xs uppercase tracking-[0.2em] text-muted">Recommended actions</div>
                  <ul className="mt-2 space-y-1 text-sm text-muted">
                    {item.actions.slice(0, 3).map((action) => (
                      <li key={`${item.device.id}-${action}`}>{action}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {scanResultsByDeviceId.get(item.device.id)?.openPorts.some((port) => port.advisories.length > 0) ? (
                <div className="mt-3 rounded-2xl border border-rose-400/15 bg-rose-400/5 p-3">
                  <div className="text-xs uppercase tracking-[0.2em] text-rose-100">Advisory correlations</div>
                  <div className="mt-2 space-y-2">
                    {scanResultsByDeviceId
                      .get(item.device.id)
                      ?.openPorts.flatMap((port) => port.advisories.map((advisory) => ({ advisory, port: port.port })))
                      .map(({ advisory, port }) => (
                        <div key={`${item.device.id}-${port}-${advisory.id}`} className="rounded-2xl border border-rose-400/15 bg-black/10 p-3">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="text-sm font-semibold text-text">{advisory.id}</div>
                            <span className="rounded-full border border-rose-400/20 px-2 py-1 text-[10px] uppercase tracking-[0.16em] text-rose-100">
                              {advisory.severity}
                            </span>
                          </div>
                          <div className="mt-2 text-sm text-text">{advisory.title}</div>
                          <p className="mt-2 text-sm text-muted">Port {port}: {advisory.summary}</p>
                          <p className="mt-2 text-sm text-accent">{advisory.remediation}</p>
                          {advisory.references.length > 0 ? (
                            <p className="mt-2 text-xs text-muted">Refs: {advisory.references.join(', ')}</p>
                          ) : null}
                        </div>
                      ))}
                  </div>
                </div>
              ) : null}
            </article>
          ))}
        </div>
      </section>
    </div>
  );
}

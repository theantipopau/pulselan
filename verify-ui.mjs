/**
 * Interactive runtime verification for PulseLAN Stage 4 workflow features.
 * Runs against the Vite dev server at localhost:1420.
 * NOTE: Tauri-runtime-only features (actual scan invoke, rule reload invoke,
 * validate invoke) are NOT testable from a browser context; their fallback
 * paths are verified here instead.
 */
import { chromium } from 'playwright';
import fs from 'node:fs';
import path from 'node:path';

const APP_URL = 'http://localhost:1420';
const PASS = '\x1b[32m PASS\x1b[0m';
const FAIL = '\x1b[31m FAIL\x1b[0m';
const HISTORY_DEMO_KEY = 'pulselan_scan_history_demo';
const HISTORY_DEMO_ENTRIES_KEY = 'pulselan_scan_history_demo_entries';

const seedPath = path.join(process.cwd(), 'verify-history-seed.json');
const seededHistory = fs.existsSync(seedPath)
  ? JSON.parse(fs.readFileSync(seedPath, 'utf8'))
  : null;

let passed = 0;
let failed = 0;

function assert(label, condition) {
  if (condition) {
    console.log(`${PASS} ${label}`);
    passed++;
  } else {
    console.log(`${FAIL} ${label}`);
    failed++;
  }
}

async function run() {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ acceptDownloads: true });
  const page = await context.newPage();

  if (seededHistory?.entries?.length) {
    await page.addInitScript((seed) => {
      const summaries = seed.entries.map((entry) => entry.summary);
      const entries = Object.fromEntries(seed.entries.map((entry) => [entry.summary.id, entry]));
      localStorage.setItem('pulselan_scan_history_demo', JSON.stringify(summaries));
      localStorage.setItem('pulselan_scan_history_demo_entries', JSON.stringify(entries));
    }, seededHistory);
  }

  // Collect console errors
  const consoleErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  const uncaughtErrors = [];
  page.on('pageerror', (err) => uncaughtErrors.push(err.message));

  await page.goto(APP_URL, { waitUntil: 'networkidle', timeout: 30000 });

  // ── 1. App shell loads ──────────────────────────────────────────────────────
  await page.waitForSelector('nav', { timeout: 10000 });
  assert('App shell renders navigation sidebar', await page.locator('nav').count() > 0);

  // ── 2. Navigate to Vulnerabilities ─────────────────────────────────────────
  const vulnBtn = page.locator('button', { hasText: 'Vulnerabilities' });
  await vulnBtn.waitFor({ timeout: 10000 });
  await vulnBtn.click();
  await page.waitForTimeout(600);

  // ── 3. Profile selector cards are present ──────────────────────────────────
  assert('Quick profile card present', await page.locator('text=Quick').count() > 0);
  assert('Balanced profile card present', await page.locator('text=Balanced').count() > 0);
  assert('Deep profile card present', await page.locator('text=Deep').count() > 0);

  // ── 4. Scan control buttons and selects present ────────────────────────────
  const scanBtn = page.locator('button', { hasText: 'Run active scan' });
  assert('Run active scan button present', await scanBtn.count() > 0);

  const profileSelect = page.locator('select').first();
  assert('Profile select present', await profileSelect.count() > 0);

  // ── 5. Export filter panel present ─────────────────────────────────────────
  assert('Export Filters section heading present', await page.locator('text=Export Filters').count() > 0);

  const minSeveritySelect = page.locator('select', { hasText: 'Warning' });
  assert('Minimum severity select present', await minSeveritySelect.count() > 0);

  const checkboxes = page.locator('input[type="checkbox"]');
  const checkboxCount = await checkboxes.count();
  assert('At least 5 filter checkboxes present', checkboxCount >= 5);

  // ── 6. Export filter counter shows 0 before scan ───────────────────────────
  assert(
    'Export preview shows 0 hosts before scan',
    await page.locator('text=Export preview: 0 hosts match filters').count() > 0,
  );

  // ── 7. Export buttons present and disabled before scan ─────────────────────
  const exportJsonBtn = page.locator('button', { hasText: 'Export JSON' });
  const exportCsvBtn = page.locator('button', { hasText: 'Export CSV' });
  assert('Export JSON button present', await exportJsonBtn.count() > 0);
  assert('Export CSV button present', await exportCsvBtn.count() > 0);
  assert('Export JSON disabled before scan', await exportJsonBtn.isDisabled());
  assert('Export CSV disabled before scan', await exportCsvBtn.isDisabled());

  // ── 8. Toggle filter checkboxes and verify counter stays 0 ─────────────────
  const onlyWithAdvisories = checkboxes.nth(0);
  await onlyWithAdvisories.check();
  await page.waitForTimeout(200);
  assert(
    'Export preview still 0 with filter toggled on (no scan data)',
    await page.locator('text=Export preview: 0 hosts match filters').count() > 0,
  );
  await onlyWithAdvisories.uncheck();

  // ── 9. Min severity select can be changed ──────────────────────────────────
  const firstSelect = page.locator('select').first();
  await firstSelect.selectOption('balanced');
  const currentVal = await firstSelect.inputValue();
  assert('Profile select updates to balanced', currentVal === 'balanced');

  // ── 10. Dev Rule Reload section present ────────────────────────────────────
  assert('Dev Rule Reload heading present', await page.locator('text=Dev Rule Reload').count() > 0);
  const reloadBtn = page.locator('button', { hasText: 'Reload Rules (Dev)' });
  assert('Reload Rules button present', await reloadBtn.count() > 0);

  // ── 11. Rule reload returns non-Tauri message in browser context ────────────
  await reloadBtn.click();
  await page.waitForTimeout(600);
  const reloadFeedback = page.locator('text=Rule reload is only available in the Tauri desktop runtime.');
  assert('Rule reload shows expected browser-context message', await reloadFeedback.count() > 0);

  // ── 12. Validation Lab section present ─────────────────────────────────────
  assert('Rule Validation Lab heading present', await page.locator('text=Rule Validation Lab').count() > 0);
  const validationTextarea = page.locator('textarea');
  assert('Validation textarea present', await validationTextarea.count() > 0);
  const validateBtn = page.locator('button', { hasText: 'Validate JSON' });
  assert('Validate JSON button present', await validateBtn.count() > 0);

  // ── 13. Validate button disabled when textarea is empty ────────────────────
  assert('Validate JSON button disabled when input empty', await validateBtn.isDisabled());

  // ── 14. Validate button enables after typing ────────────────────────────────
  await validationTextarea.fill('{}');
  await page.waitForTimeout(200);
  assert('Validate JSON button enabled when input has text', !(await validateBtn.isDisabled()));

  // ── 15. Validate returns non-Tauri message in browser context ───────────────
  await validateBtn.click();
  await page.waitForTimeout(600);
  const validationBrowserMsg = page.locator('text=Validation command is only available in the Tauri desktop runtime.');
  assert('Validation shows expected browser-context message', await validationBrowserMsg.count() > 0);

  // ── 16. Risk summary cards present ─────────────────────────────────────────
  assert('Risk summary card present', await page.locator('text=Risk summary').count() > 0);
  assert('Critical card present', await page.locator('text=Critical').count() > 0);
  assert('Advisory matches card present', await page.locator('text=Advisory matches').count() > 0);

  // ── 17. History page renders ────────────────────────────────────────────────
  const historyBtn = page.locator('button', { hasText: 'History' });
  await historyBtn.click();
  await page.waitForTimeout(600);
  assert('History page heading present', await page.locator('text=Scan history').count() > 0);
  assert('Saved scans metric card present', await page.locator('text=Saved scans').count() > 0);
  assert('History storage note present', await page.locator('text=Local').count() > 0);
  assert('Scan comparison section heading present', await page.locator('text=Scan comparison').count() > 0);
  assert('Baseline vs candidate heading present', await page.locator('text=Baseline vs candidate').count() > 0);
  assert('Select baseline option present', await page.locator('option', { hasText: 'Select baseline' }).count() > 0);
  assert('Select candidate option present', await page.locator('option', { hasText: 'Select candidate' }).count() > 0);

  if (!seededHistory?.entries?.length) {
    assert('History empty-state message present', await page.locator('text=No scan history yet').count() > 0);
  } else {
    const reviewButtons = page.locator('button', { hasText: 'Review' });
    assert('Seeded history entries render review actions', await reviewButtons.count() >= 2);

    const balancedCard = page.locator('article').filter({ hasText: 'balanced' }).first();
    await balancedCard.locator('button', { hasText: 'Review' }).click();
    await page.waitForTimeout(500);
    assert('Expanded history entry renders advisory details', await page.locator('text=SMB management surface detected').count() > 0);

    const jsonDownload = page.waitForEvent('download');
    await balancedCard.locator('button', { hasText: 'JSON' }).click();
    const jsonArtifact = await jsonDownload;
    assert('History JSON export triggers download', (await jsonArtifact.suggestedFilename()).endsWith('.json'));

    const csvDownload = page.waitForEvent('download');
    await balancedCard.locator('button', { hasText: 'CSV' }).click();
    const csvArtifact = await csvDownload;
    assert('History CSV export triggers download', (await csvArtifact.suggestedFilename()).endsWith('.csv'));

    await balancedCard.locator('button', { hasText: 'Collapse' }).click();
    await page.waitForTimeout(300);
    assert('Collapse hides expanded advisory details', await page.locator('text=SMB management surface detected').count() === 0);

    const baselineId = seededHistory.baselineId;
    const candidateId = seededHistory.candidateId;
    await page.locator('select').nth(0).selectOption(baselineId);
    await page.locator('select').nth(1).selectOption(candidateId);
    await page.waitForTimeout(500);

    const advisoryDeltaCard = page.locator('article').filter({ hasText: 'Advisory total delta' }).first();
    const introducedCard = page.locator('article').filter({ hasText: 'Newly introduced advisories' }).first();
    const changedHostsCard = page.locator('article').filter({ hasText: 'Hosts with changed findings' }).first();
    const severityPanel = page.locator('div').filter({ hasText: 'Severity comparison' }).first();
    assert('Comparison advisory delta renders non-empty increase', (await advisoryDeltaCard.innerText()).includes('+1'));
    assert('Introduced advisories list renders real advisory', (await introducedCard.innerText()).includes('SMB management surface detected'));
    assert('Changed-host findings render real host delta', (await changedHostsCard.innerText()).includes('Runtime Probe Localhost'));
    assert('Severity delta summary renders high severity change', (await severityPanel.innerText()).includes('0 -> 1'));

    await page.locator('select').nth(0).selectOption(candidateId);
    await page.locator('select').nth(1).selectOption(baselineId);
    await page.waitForTimeout(500);
    const resolvedCard = page.locator('article').filter({ hasText: 'Resolved advisories' }).first();
    assert('Resolved advisories list works when comparison direction reverses', (await resolvedCard.innerText()).includes('SMB management surface detected'));

    const initialReviewCount = await page.locator('button', { hasText: 'Review' }).count();
    await page.locator('button', { hasText: 'Delete' }).first().click();
    await page.locator('button', { hasText: 'Confirm delete' }).first().click();
    await page.waitForTimeout(400);
    assert('Delete removes history entry from seeded list', (await page.locator('button', { hasText: 'Review' }).count()) === initialReviewCount - 1);
  }

  // Navigate back to vulnerabilities and verify no regressions
  const vulnBtn2 = page.locator('button', { hasText: 'Vulnerabilities' });
  await vulnBtn2.click();
  await page.waitForTimeout(400);
  assert('Vulnerabilities page still loads after navigation', await page.locator('text=Export Filters').count() > 0);

  // ── 18. No JS errors or uncaught exceptions during session ──────────────────
  assert('No uncaught JS exceptions', uncaughtErrors.length === 0);
  const relevantErrors = consoleErrors.filter(
    (e) => !e.includes('favicon') && !e.includes('__TAURI__') && !e.includes('net::ERR'),
  );
  assert('No unexpected console errors', relevantErrors.length === 0);

  // ── Summary ─────────────────────────────────────────────────────────────────
  console.log(`\nResults: ${passed} passed, ${failed} failed`);
  if (uncaughtErrors.length > 0) console.log('Uncaught errors:', uncaughtErrors);
  if (relevantErrors.length > 0) console.log('Console errors:', relevantErrors);

  await browser.close();
  process.exit(failed > 0 ? 1 : 0);
}

run().catch((err) => {
  console.error('\x1b[31mVerification script threw:\x1b[0m', err);
  process.exit(1);
});

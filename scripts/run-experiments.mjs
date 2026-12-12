// Optional local experiment runner. Uses Playwright installed separately; does
// not add browser automation to the application or manufacture fingerprints.
import { createHash, randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { arch, release, type as osType } from 'node:os';

process.umask(0o077);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = resolve(root, `experiment-results-${new Date().toISOString().replace(/[:.]/g, '-')}`);
mkdirSync(output, { mode: 0o700 });
const password = randomBytes(24).toString('base64url');
const secrets = new Set([password]);
const scrub = error => {
  let value = String(error?.message ?? error).split('\n')[0];
  for (const secret of secrets) value = value.replaceAll(secret, '[redacted]');
  return value;
};
const save = (name, data) => writeFileSync(join(output, name), typeof data === 'string' ? data : JSON.stringify(data, null, 2) + '\n');
const quote = value => `"${String(value ?? '').replaceAll('"', '""')}"`;
const columns = ['experiment_id','trial','mode','browser_label','browser_version','device_label','ground_truth',
  'checkpoint_reached','fingerprint_status','mismatch_alert','access_granted','collection_ms','session_ref','event_id','notes',
  'observation','source_browser','target_browser','paired_session_ref','source','enrolled_fingerprint','observed_fingerprint',
  'dashboard_http_status','access_http_status','continued_access_http_status','post_logout_source_http_status',
  'post_logout_target_http_status','target_cookie_retained_after_logout','at_utc','error'];
const rows = [];
const evidence = [];
const contexts = new Set();
const browsers = {};
const servers = [];
const origin = { detect: 'http://127.0.0.1:3021', baseline: 'http://127.0.0.1:3022' };
const settings = { viewport: { width: 1280, height: 720 }, locale: 'en-US', timezoneId: 'UTC', colorScheme: 'light', deviceScaleFactor: 1 };
const metadata = {
  started_at: new Date().toISOString(), planned_rows: 48, repetitions: 3,
  environment: { os: osType(), kernel: release(), architecture: arch(), node: process.version,
    bun: spawnSync('bun', ['--version'], { encoding: 'utf8' }).stdout.trim(), device_label: 'linux-host-1' },
  browser_settings: { headless: true, persistent_profile: false, ...settings, launch_arguments: 'Playwright defaults, no overrides' },
  browser_versions: {}, origins: origin, fingerprintjs_version: '5.0.1',
  git_head: spawnSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).stdout.trim(),
  git_status: spawnSync('git', ['status', '--porcelain'], { cwd: root, encoding: 'utf8' }).stdout.trim(),
  source_sha256: {},
  protocol: [
    'Preselected 3 repetitions; no fingerprint substitution, no Testing-page synthetic actions, no user-agent/canvas spoofing.',
    'E1: one session per browser, 3 rounds of manual check, refresh, and new tab = 18 repeated observations.',
    'E3: 3 independent-login pairs, one initial dashboard checkpoint per browser = 6 observations.',
    'E4: 3 trials per direction per mode; Chromium->Firefox and Firefox->Chromium = 12 reused-session trials, 6 per mode.',
    'E5: 3 independent same-account session pairs, initial and manual check per browser = 12 observations.',
    'Only designated rows are analyzed; all other setup/enrollment/checks remain supporting security events.',
    'Baseline intentionally runs no fingerprint checkpoint. A disabled status records the configured condition, not a received comparison.',
    'Collection durations are backend-rounded milliseconds reported by actual frontend collection, not page or network latency.',
    'E1 isolates repeated observations. E3/E5 initial checks follow login collection; all are on one host, not independent devices.',
    'Fresh isolated contexts per scenario/condition, except E1 repeated observations and E4 intentional cookie transfer.',
  ],
};
save('protocol.json', metadata); // Written before any measured trials.
const sourceFiles = ['package.json','bun.lock','tsconfig.json','src/app.ts','src/config.ts','src/db.ts','src/security.ts',
  'src/server.ts','src/views.ts','frontend/app.ts','public/app.js','public/style.css','scripts/seed.ts',
  'scripts/run-experiments.mjs','docs/experiments.md','docs/results-template.csv'];
for (const file of sourceFiles) {
  const bytes = readFileSync(join(root, file));
  metadata.source_sha256[file] = createHash('sha256').update(bytes).digest('hex');
  const target = join(output, 'source', file);
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(join(root, file), target);
}
save('metadata.json', metadata);
function persist() {
  save('results.csv', [columns.join(','), ...rows.map(row => columns.map(key => quote(row[key])).join(','))].join('\r\n') + '\r\n');
  save('observations.json', evidence);
}
function record(row, measurement) {
  if (measurement) evidence.push({ experiment_id: row.experiment_id, trial: row.trial, observation: row.observation,
    browser_label: row.browser_label, session_ref: row.session_ref, ...measurement });
  rows.push(row); persist();
}
async function startServer(mode) {
  const child = spawn('bun', ['src/server.ts'], { cwd: root, env: { ...process.env,
    APP_ORIGIN: origin[mode], BIND_HOST: '127.0.0.1', DB_PATH: join(output, 'experiment.sqlite'),
    MONITORING_MODE: mode, SESSION_HOURS: '8' }, stdio: ['ignore','pipe','pipe'] });
  servers.push(child);
  let text = '';
  child.stdout.on('data', data => { text += data; });
  child.stderr.on('data', data => { text += data; });
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (child.exitCode != null) throw new Error(`Experiment server ${mode} failed: ${text}`);
    if (text.includes('Session security lab:')) return;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Experiment server ${mode} startup timed out`);
}
async function context(kind) {
  const ctx = await browsers[kind].newContext(settings);
  contexts.add(ctx);
  return ctx;
}
async function checkpoint(page, mode, action) {
  let received;
  let attempted = false;
  const onRequest = req => { if (new URL(req.url()).pathname === '/api/fingerprint/check') attempted = true; };
  const onResponse = async response => {
    if (new URL(response.url()).pathname !== '/api/fingerprint/check' || received) return;
    received = { check_http_status: response.status() };
    try { received.result = await response.json(); }
    catch { received.error = 'Non-JSON checkpoint response'; }
    received.complete = true;
  };
  page.on('request', onRequest); page.on('response', onResponse);
  let dashboardStatus = null;
  let error = null;
  try {
    const navigation = await action();
    dashboardStatus = navigation?.status?.() ?? null;
    if (mode === 'detect') {
      const deadline = Date.now() + 12_000;
      while (!received?.complete && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 50));
      if (!received?.complete) error = 'No confirmed checkpoint response within 12 seconds';
    }
  } catch (err) { error = scrub(err); }
  finally { page.off('request', onRequest); page.off('response', onResponse); }
  return { dashboardStatus, page_path: new URL(page.url()).pathname,
    checkpoint_reached: received?.complete ? 'yes' : attempted ? 'unknown' : 'no',
    check_http_status: received?.check_http_status ?? null, result: received?.result ?? null,
    error: error ?? received?.error ?? null };
}
async function login(kind, mode) {
  const ctx = await context(kind);
  const page = await ctx.newPage();
  await page.goto(origin[mode] + '/login');
  await page.getByLabel('Username').fill('alice');
  await page.getByLabel('Password').fill(password);
  const first = await checkpoint(page, mode, async () => {
    const navigation = page.waitForResponse(response => response.request().isNavigationRequest() && response.url() === origin[mode] + '/dashboard');
    await page.getByRole('button', { name: 'Log in', exact: true }).click();
    await page.waitForURL(origin[mode] + '/dashboard');
    return navigation;
  });
  const access = await page.request.get(origin[mode] + '/api/sessions');
  if (access.status() !== 200 || new URL(page.url()).pathname !== '/dashboard') throw new Error(`Login did not establish protected access for ${kind}/${mode}`);
  const current = (await access.json()).current;
  return { ctx, page, kind, mode, ref: current, first };
}
async function observe(state, experiment, trial, observation, measurement, extra = {}) {
  const response = await state.page.request.get(origin[state.mode] + '/api/sessions');
  const identity = response.ok() ? await response.json() : null;
  const result = measurement.result;
  const row = {
    experiment_id: experiment, trial, mode: state.mode, browser_label: state.kind,
    browser_version: browsers[state.kind].version(), device_label: 'linux-host-1',
    ground_truth: experiment === 'E4' ? 'simulated_reuse' : 'legitimate',
    checkpoint_reached: measurement.checkpoint_reached,
    fingerprint_status: result?.status ?? (state.mode === 'baseline' ? 'disabled' : 'not_run'),
    mismatch_alert: result ? (result.status === 'mismatch' ? 'yes' : 'no') : state.mode === 'baseline' ? 'no' : 'unknown',
    access_granted: response.status() === 200 && identity?.current === state.ref && measurement.page_path === '/dashboard' ? 'yes' : 'no',
    collection_ms: result?.durationMs ?? null, session_ref: state.ref, event_id: result?.eventId ?? null,
    notes: state.mode === 'baseline' ? 'Fingerprint observation intentionally disabled by baseline mode.' : '',
    observation, source: result?.source ?? null, enrolled_fingerprint: result?.enrolled ?? null,
    observed_fingerprint: result?.observed ?? null, dashboard_http_status: measurement.dashboardStatus,
    access_http_status: response.status(), at_utc: result?.checkedAt ? new Date(result.checkedAt).toISOString() : new Date().toISOString(),
    error: measurement.error, ...extra,
  };
  return row;
}
async function logout(state) {
  const csrf = await state.page.locator('meta[name="csrf-token"]').getAttribute('content');
  const response = await state.page.request.post(origin[state.mode] + '/logout', {
    headers: { Origin: origin[state.mode], 'X-CSRF-Token': csrf }, data: {}, maxRedirects: 0,
  });
  if (response.status() !== 303) throw new Error(`Logout returned HTTP ${response.status()}`);
}
async function close(state) {
  try { await logout(state); } catch { /* Final cleanup also revokes leftover experiment sessions. */ }
  await state.ctx.close(); contexts.delete(state.ctx);
}
async function trial(experiment, number, work, plannedFailures) {
  console.log(`${experiment} trial ${number}`);
  const before = rows.length;
  try { await work(); }
  catch (error) {
    for (const item of plannedFailures) {
      if (rows.slice(before).some(row => row.browser_label === item.kind && row.observation === item.observation)) continue;
      record({ experiment_id: experiment, trial: number, mode: item.mode ?? 'detect', browser_label: item.kind,
        browser_version: browsers[item.kind]?.version() ?? '', device_label: 'linux-host-1',
        ground_truth: experiment === 'E4' ? 'simulated_reuse' : 'legitimate', checkpoint_reached: 'no',
        fingerprint_status: 'not_run', mismatch_alert: 'unknown', access_granted: 'unknown',
        observation: item.observation, at_utc: new Date().toISOString(), notes: 'Planned observation retained after a harness/setup failure.', error: scrub(error) });
    }
  }
}

try {
  const playwright = await import(process.env.PLAYWRIGHT_MODULE ?? 'playwright');
  const dbPath = join(output, 'experiment.sqlite');
  const seed = spawnSync('bun', ['scripts/seed.ts'], { cwd: root, env: { ...process.env, DB_PATH: dbPath, DEMO_PASSWORD: password }, stdio: ['ignore','ignore','pipe'] });
  if (seed.status !== 0) throw new Error('Disposable account setup failed');
  for (const kind of ['chromium','firefox']) {
    browsers[kind] = await playwright[kind].launch({ headless: true });
    metadata.browser_versions[kind] = browsers[kind].version();
  }
  save('metadata.json', metadata);
  await startServer('detect'); await startServer('baseline');

  // Observer is only for event export; its setup checks are never trial rows.
  const observer = await login('chromium', 'detect');
  for (const kind of ['chromium','firefox']) {
    const state = await login(kind, 'detect');
    for (let n = 1; n <= 3; n++) {
      await trial('E1', n, async () => {
        const manual = await checkpoint(state.page, 'detect', () => state.page.getByRole('button', { name: 'Check fingerprint', exact: true }).click());
        record(await observe(state, 'E1', n, 'manual', manual), manual);
        const refresh = await checkpoint(state.page, 'detect', () => state.page.reload());
        record(await observe(state, 'E1', n, 'refresh', refresh), refresh);
        const tab = await state.ctx.newPage();
        const newTab = await checkpoint(tab, 'detect', () => tab.goto(origin.detect + '/dashboard'));
        record(await observe({ ...state, page: tab }, 'E1', n, 'new_tab', newTab), newTab);
        await tab.close();
      }, ['manual','refresh','new_tab'].map(observation => ({ kind, observation })));
    }
    await close(state);
  }
  for (let n = 1; n <= 3; n++) {
    await trial('E3', n, async () => {
      for (const kind of ['chromium','firefox']) {
        const state = await login(kind, 'detect');
        record(await observe(state, 'E3', n, 'independent_initial', state.first), state.first);
        await close(state);
      }
    }, ['chromium','firefox'].map(kind => ({ kind, observation: 'independent_initial' })));
  }
  for (const mode of ['baseline','detect']) for (const [sourceKind,targetKind] of [['chromium','firefox'],['firefox','chromium']]) {
    for (let n = 1; n <= 3; n++) {
      await trial('E4', n, async () => {
        const source = await login(sourceKind, mode);
        const targetContext = await context(targetKind);
        const copied = (await source.ctx.cookies(origin[mode])).filter(cookie => cookie.name === 'lab_session');
        if (copied.length !== 1) throw new Error('Disposable source session cookie missing');
        secrets.add(copied[0].value); // In memory only; never serialize bearer values.
        await targetContext.addCookies(copied);
        const target = { ctx: targetContext, page: await targetContext.newPage(), kind: targetKind, mode, ref: source.ref };
        const measurement = await checkpoint(target.page, mode, () => target.page.goto(origin[mode] + '/dashboard'));
        const row = await observe(target, 'E4', n, 'reuse', measurement, { source_browser: sourceKind, target_browser: targetKind });
        // Preserve the primary measurement before auxiliary logout/access checks.
        // A later cleanup error must not replace a real event with a generic row.
        record(row, measurement);
        try {
          row.continued_access_http_status = (await target.page.request.get(origin[mode] + '/testing', { maxRedirects: 0 })).status();
          await logout(source);
          row.post_logout_source_http_status = (await source.page.request.get(origin[mode] + '/api/sessions')).status();
          row.post_logout_target_http_status = (await target.page.request.get(origin[mode] + '/api/sessions')).status();
          row.target_cookie_retained_after_logout = (await targetContext.cookies(origin[mode])).some(cookie => cookie.name === 'lab_session') ? 'yes' : 'no';
        } catch (error) {
          row.error = [row.error, `Post-observation validation failed: ${scrub(error)}`].filter(Boolean).join('; ');
        } finally { persist(); }
        await source.ctx.close(); contexts.delete(source.ctx);
        await targetContext.close(); contexts.delete(targetContext);
      }, [{ kind: targetKind, mode, observation: 'reuse' }]);
    }
  }
  for (let n = 1; n <= 3; n++) {
    await trial('E5', n, async () => {
      const a = await login('chromium', 'detect');
      const b = await login('firefox', 'detect');
      for (const state of [a,b]) {
        const paired = state === a ? b.ref : a.ref;
        record(await observe(state, 'E5', n, 'independent_initial', state.first, { paired_session_ref: paired }), state.first);
        const manual = await checkpoint(state.page, 'detect', () => state.page.getByRole('button', { name: 'Check fingerprint', exact: true }).click());
        record(await observe(state, 'E5', n, 'independent_manual', manual, { paired_session_ref: paired }), manual);
      }
      await close(a); await close(b);
    }, ['chromium','firefox'].flatMap(kind => ['independent_initial','independent_manual'].map(observation => ({ kind, observation }))));
  }
  const exported = await observer.page.request.get(origin.detect + '/api/events/export.csv');
  if (!exported.ok()) throw new Error('Security event export failed');
  save('events.csv', await exported.text());
  await close(observer);
  metadata.completed_at = new Date().toISOString();
  metadata.completed_rows = rows.length;
  metadata.rows_with_errors = rows.filter(row => row.error).length;
  metadata.export_note = 'All events through the final measurement are included. Observer logout and final database cleanup occur after export.';
} catch (error) {
  metadata.fatal_error = scrub(error); process.exitCode = 1;
} finally {
  for (const ctx of contexts) await ctx.close().catch(() => {});
  for (const browser of Object.values(browsers)) await browser.close().catch(() => {});
  for (const child of servers) child.kill('SIGTERM');
  await Promise.all(servers.map(child => child.exitCode != null ? Promise.resolve() : new Promise(resolve => child.once('exit', resolve))));
  // Revoke any disposable session left behind by a technical failure; hashes and
  // public experiment evidence stay in the private database for auditing.
  if (existsSync(join(output, 'experiment.sqlite'))) {
    const cleaned = spawnSync('bun', ['-e', 'import { Database } from "bun:sqlite"; const db=new Database(process.env.DB_PATH); db.query("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL").run(Date.now()); db.close();'],
      { cwd: root, env: { ...process.env, DB_PATH: join(output, 'experiment.sqlite') }, stdio: 'ignore' });
    metadata.remaining_sessions_revoked = cleaned.status === 0;
  }
  persist(); save('metadata.json', metadata);
  console.log(`Saved ${rows.length}/48 planned observations in ${output}`);
  if (metadata.fatal_error) console.error(metadata.fatal_error);
}

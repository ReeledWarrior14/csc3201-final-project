// Optional E2/E6/E7 experiment harness. Browser tooling is installed separately.
// Real measurements, labeled synthetic reports, and denied checks stay distinct.
import { createHash, randomBytes } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { tmpdir, arch, release, type as osType } from 'node:os';
import { fileURLToPath } from 'node:url';

process.umask(0o077);
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const output = resolve(root, `experiment-results-followup-${new Date().toISOString().replace(/[:.]/g, '-')}`);
mkdirSync(output, { mode: 0o700 });
const password = randomBytes(24).toString('base64url');
const secrets = new Set([password]);
const origin = { detect: 'http://127.0.0.1:3031', baseline: 'http://127.0.0.1:3032' };
const settings = { viewport: { width: 1280, height: 720 }, locale: 'en-US', timezoneId: 'UTC', colorScheme: 'light', deviceScaleFactor: 1 };
const rows = [], evidence = [], servers = [], profiles = [], plan = [];
const browsers = {}, contexts = new Set();
const cleanError = error => {
  let value = String(error?.message ?? error).split('\n')[0];
  for (const secret of secrets) value = value.replaceAll(secret, '[redacted]');
  return value;
};
const save = (name, data) => writeFileSync(join(output, name), typeof data === 'string' ? data : JSON.stringify(data, null, 2) + '\n');
const csv = value => `"${String(value ?? '').replaceAll('"', '""')}"`;
const columns = ['experiment_id','trial','mode','browser_label','browser_version','device_label','ground_truth',
  'checkpoint_reached','fingerprint_status','mismatch_alert','access_granted','collection_ms','session_ref','event_id','notes',
  'observation','source_browser','target_browser','source','event_type','event_outcome','enrolled_fingerprint','observed_fingerprint',
  'pre_restart_fingerprint','pre_restart_event_id','cookie_present_after_restart','cookie_unchanged_after_restart',
  'same_session_after_restart','elapsed_restart_ms','dashboard_http_status','dashboard_path','access_http_status',
  'controller_session_ref','controller_access_http_status','copy_access_http_status','source_dashboard_redirect','copy_dashboard_redirect',
  'denied_check_http_status','copy_denied_check_http_status','source_cookie_retained','copy_cookie_retained',
  'no_checkpoint_requests','prior_event_ids','subsequent_event_ids','synthetic','at_utc','error','plan_id'];
for (const kind of ['chromium','firefox']) for (let trial=1;trial<=3;trial++)
  plan.push({ experiment_id:'E2', trial, mode:'detect', browser_label:kind, observation:'persistent_restart', ground_truth:'legitimate' });
for (const [source,target] of [['chromium','firefox'],['firefox','chromium']]) for (let trial=1;trial<=3;trial++) {
  for (const observation of ['no_javascript','missing_report','replayed_enrollment','actual_browser_control'])
    plan.push({ experiment_id:'E6', trial, mode:'detect', browser_label:target, source_browser:source, target_browser:target,
      observation, ground_truth:'simulated_reuse' });
}
for (const mode of ['baseline','detect']) for (const [controller,target] of [['chromium','firefox'],['firefox','chromium']]) for (let trial=1;trial<=3;trial++)
  plan.push({ experiment_id:'E7', trial, mode, browser_label:target, source_browser:controller, target_browser:target,
    observation:'manual_revocation', ground_truth:'controlled_revocation' });
plan.forEach((item,index) => { item.plan_id=index+1; });
const metadata = {
  started_at:new Date().toISOString(), planned_rows:plan.length, repetitions:3, plan,
  environment:{os:osType(),kernel:release(),architecture:arch(),node:process.version,
    bun:spawnSync('bun',['--version'],{encoding:'utf8'}).stdout.trim(),device_label:'linux-host-1'},
  playwright_version:null, browser_versions:{}, browser_settings:{headless:true,...settings,launch_arguments:'Playwright defaults; no overrides'},
  fingerprintjs_version:JSON.parse(readFileSync(join(root,'node_modules/@fingerprintjs/fingerprintjs/package.json'),'utf8')).version,
  origins:origin, source_sha256:{},
  git_head:spawnSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).stdout.trim(),
  git_status:spawnSync('git',['status','--porcelain'],{cwd:root,encoding:'utf8'}).stdout.trim(),
  protocol:[
    '42 planned rows, fixed order E2/E6/E7, 3 repetitions. All planned failures/not-run observations retained; no outcome-based reruns.',
    'E2: 3 fresh persistent test profiles per engine, close browser process and reopen SAME profile directory with SAME settings, no cookie/storage injection and no login after restart.',
    'E2 moves the last pre-restart tab to /testing to avoid restored dashboard auto-checks. Cookie equality is compared in memory only. Temporary profiles are destroyed after closure.',
    'E6: 3 intentionally issued sessions per browser direction. First a JS-disabled target uses the copied session without reporting; compare per-session event IDs before/after and count checkpoint requests.',
    'E6 then uses a new JS-enabled context in the same target engine with the SAME disposable cookie: /testing Missing, Replay, Actual browser, in that fixed order. Only Missing/Replay are synthetic.',
    'E6 actual browser control follows spoofed reports. Replay does not remove prior events. These limitations trials are not pooled into core reuse detection rates.',
    'E7: 3 trials per direction per mode. Controller and target log in independently to same account. Third isolated context copies target cookie. Native controller UI revokes target public reference.',
    'E7 checks both copies API401 and dashboard303->login, rejects a matching-enrollment/previous-CSRF POST, retains exact bearer cookie in memory, and confirms controller still works.',
    'E7 primary event is manual_revocation, not fingerprint_check or logout. Denied synthetic probes have no comparison result or duration.',
    'Separate localhost servers share ONE disposable SQLite DB; conditions use separate browser contexts. Existing app database and earlier datasets are untouched.',
    'Agent cache is bypassed for genuine E2 measurements by process/document restart; E6 actual control is first collection on its test page. No raw fingerprint components/HAR/cookie storage files are saved.',
  ],
};
save('protocol.json', metadata);
const files=['package.json','bun.lock','src/app.ts','src/config.ts','src/db.ts','src/security.ts','src/server.ts','src/views.ts',
  'frontend/app.ts','public/app.js','public/style.css','scripts/seed.ts','scripts/run-followup-experiments.mjs','docs/results-template.csv'];
for (const file of files) {
  const bytes=readFileSync(join(root,file)); metadata.source_sha256[file]=createHash('sha256').update(bytes).digest('hex');
  const target=join(output,'source',file);mkdirSync(dirname(target),{recursive:true});copyFileSync(join(root,file),target);
}
function persist() {
  save('results.csv',[columns.join(','),...rows.map(row=>columns.map(key=>csv(row[key])).join(','))].join('\r\n')+'\r\n');
  save('observations.json',evidence); save('metadata.json',metadata);
}
function record(item, values={}, details={}) {
  const row={...item,browser_version:metadata.browser_versions[item.browser_label]??'',device_label:'linux-host-1',
    checkpoint_reached:'no',fingerprint_status:'not_run',mismatch_alert:'unknown',access_granted:'unknown',
    collection_ms:null,synthetic:'no',at_utc:new Date().toISOString(),error:null,...values};
  rows.push(row);evidence.push({plan_id:item.plan_id,...details});persist();return row;
}
async function execute(items, work) {
  console.log(`${items[0].experiment_id} ${items[0].mode} ${items[0].source_browser??items[0].browser_label}->${items[0].target_browser??items[0].browser_label} trial ${items[0].trial}`);
  try {await work();} catch(error) {
    for(const item of items) if(!rows.some(row=>row.plan_id===item.plan_id))record(item,{error:cleanError(error),notes:'Planned observation retained after setup/harness failure.'});
  }
}
async function startServer(mode) {
  const child=spawn('bun',['src/server.ts'],{cwd:root,env:{...process.env,APP_ORIGIN:origin[mode],BIND_HOST:'127.0.0.1',
    DB_PATH:join(output,'experiment.sqlite'),MONITORING_MODE:mode,SESSION_HOURS:'8'},stdio:['ignore','pipe','pipe']});servers.push(child);
  let text='';child.stdout.on('data',data=>{text+=data});child.stderr.on('data',data=>{text+=data});
  const deadline=Date.now()+15_000;
  while(Date.now()<deadline){if(child.exitCode!=null)throw new Error(`Server ${mode} failed: ${text}`);if(text.includes('Session security lab:'))return;await new Promise(r=>setTimeout(r,100));}
  throw new Error(`Server ${mode} did not start`);
}
async function newContext(kind,options={}){const ctx=await browsers[kind].newContext({...settings,...options});contexts.add(ctx);return ctx;}
function state(ctx,kind,mode,page){return {ctx,kind,mode,page,ref:null,initial:null};}
async function capture(page,action,expectCheck=true) {
  let pending=null,requests=0;
  const onRequest=req=>{if(new URL(req.url()).pathname==='/api/fingerprint/check')requests++;};
  const onResponse=response=>{if(new URL(response.url()).pathname==='/api/fingerprint/check'&&!pending)
    pending=response.json().then(result=>({http_status:response.status(),result})).catch(()=>({http_status:response.status(),result:null}));};
  page.on('request',onRequest);page.on('response',onResponse);
  let navigation=null,error=null,check=null;
  try {
    const result=await action();navigation=result?.status?.()??null;
    if(expectCheck){const deadline=Date.now()+12_000;while(!pending&&Date.now()<deadline)await new Promise(r=>setTimeout(r,50));if(pending)check=await pending;else error='No checkpoint response confirmed within 12 seconds';}
  }catch(err){error=cleanError(err);}
  finally{page.off('request',onRequest);page.off('response',onResponse);}
  return {navigation_http_status:navigation,page_path:new URL(page.url()).pathname,checkpoint_requests:requests,
    checkpoint_http_status:check?.http_status??null,result:check?.result??null,error};
}
async function authenticate(s){
  await s.page.goto(origin[s.mode]+'/login');await s.page.getByLabel('Username').fill('alice');await s.page.getByLabel('Password').fill(password);
  s.initial=await capture(s.page,async()=>{
    await s.page.getByRole('button',{name:'Log in',exact:true}).click();await s.page.waitForURL(origin[s.mode]+'/dashboard');
  },s.mode==='detect');
  const access=await s.page.request.get(origin[s.mode]+'/api/sessions');
  if(access.status()!==200||new URL(s.page.url()).pathname!=='/dashboard')throw new Error(`Login continuity failed for ${s.kind}/${s.mode}`);
  s.ref=(await access.json()).current;return s;
}
async function login(kind,mode='detect'){const ctx=await newContext(kind);return authenticate(state(ctx,kind,mode,await ctx.newPage()));}
async function sessionAccess(s){const response=await s.page.request.get(origin[s.mode]+'/api/sessions');return {status:response.status(),ref:response.ok()?(await response.json()).current:null};}
async function eventList(observer,ref,type=null){const response=await observer.page.request.get(origin.detect+'/api/events');if(!response.ok())throw new Error('Observer could not read events');
  return (await response.json()).events.filter(event=>event.session_ref===ref&&(!type||event.type===type)).sort((a,b)=>a.id-b.id);}
async function cookieFor(s){const cookie=(await s.ctx.cookies(origin[s.mode])).find(cookie=>cookie.name==='lab_session');if(cookie)secrets.add(cookie.value);return cookie;}
async function copiedState(kind,mode,cookie,options={}){const ctx=await newContext(kind,options);await ctx.addCookies([cookie]);return state(ctx,kind,mode,await ctx.newPage());}
async function closeState(s,logout=true){if(logout&&s.ref){try{const csrf=await s.page.locator('meta[name="csrf-token"]').getAttribute('content');await s.page.request.post(origin[s.mode]+'/logout',{
  headers:{Origin:origin[s.mode],'X-CSRF-Token':csrf},data:{},maxRedirects:0});}catch{/* final DB cleanup revokes leftovers */}}
  await s.ctx.close();contexts.delete(s.ctx);}
async function measuredRow(item,s,measurement,extra={}) {
  const access=await sessionAccess(s),r=measurement.result;
  return record(item,{session_ref:s.ref,checkpoint_reached:r?'yes':measurement.checkpoint_requests?'unknown':'no',
    fingerprint_status:r?.status??'not_run',mismatch_alert:r?(r.status==='mismatch'?'yes':'no'):'unknown',
    access_granted:access.status===200&&access.ref===s.ref?'yes':'no',access_http_status:access.status,
    collection_ms:r?.durationMs??null,event_id:r?.eventId??null,source:r?.source??null,event_type:r?'fingerprint_check':null,
    event_outcome:r?.status??null,enrolled_fingerprint:r?.enrolled??null,observed_fingerprint:r?.observed??null,
    dashboard_http_status:measurement.navigation_http_status,dashboard_path:measurement.page_path,
    at_utc:r?.checkedAt?new Date(r.checkedAt).toISOString():new Date().toISOString(),error:measurement.error,...extra},measurement);
}
async function buttonCheck(s,name){
  if(await s.page.getByRole('button',{name,exact:true}).isDisabled())return {
    navigation_http_status:null,page_path:new URL(s.page.url()).pathname,checkpoint_requests:0,checkpoint_http_status:null,result:null,
    error:'Action disabled because this session has no enrollment'};
  const measured=await capture(s.page,()=>s.page.getByRole('button',{name,exact:true}).click());
  // Let the page finish its access/event refresh before the next explicit action.
  if(measured.result){try{await s.page.waitForFunction(label=>[...document.querySelectorAll('[data-test-action]')].some(button=>button.textContent===label&&!button.disabled),name,{timeout:5000});}
    catch(error){measured.error=`Result captured, but UI readiness failed: ${cleanError(error)}`;}}
  return measured;
}

try {
  const playwright=await import(process.env.PLAYWRIGHT_MODULE??'playwright');
  if(process.env.PLAYWRIGHT_MODULE)metadata.playwright_version=JSON.parse(readFileSync(join(dirname(process.env.PLAYWRIGHT_MODULE),'package.json'),'utf8')).version;
  const seeded=spawnSync('bun',['scripts/seed.ts'],{cwd:root,env:{...process.env,DB_PATH:join(output,'experiment.sqlite'),DEMO_PASSWORD:password},stdio:['ignore','ignore','pipe']});
  if(seeded.status!==0)throw new Error('Disposable account setup failed');
  for(const kind of ['chromium','firefox']){browsers[kind]=await playwright[kind].launch({headless:true});metadata.browser_versions[kind]=browsers[kind].version();}
  await startServer('detect');await startServer('baseline');const observer=await login('chromium');await observer.page.goto(origin.detect+'/testing');persist();

  for(const item of plan.filter(item=>item.experiment_id==='E2'))await execute([item],async()=>{
    const profile=mkdtempSync(join(tmpdir(),'session-lab-restart-'));profiles.push(profile);
    let ctx=await playwright[item.browser_label].launchPersistentContext(profile,{headless:true,...settings});contexts.add(ctx);
    const first=await authenticate(state(ctx,item.browser_label,'detect',ctx.pages()[0]??await ctx.newPage()));
    const originalCookie=await cookieFor(first);
    for(const tab of ctx.pages())await tab.goto(origin.detect+'/testing');
    const before={ref:first.ref,fingerprint:first.initial.result?.enrolled??null,event_id:first.initial.result?.eventId??null};
    const started=Date.now();await ctx.close();contexts.delete(ctx);
    ctx=await playwright[item.browser_label].launchPersistentContext(profile,{headless:true,...settings});contexts.add(ctx);
    const after=state(ctx,item.browser_label,'detect',ctx.pages()[0]??await ctx.newPage());after.ref=before.ref;
    const retained=await cookieFor(after);const restartMs=Date.now()-started;
    const access=await sessionAccess(after);
    const measurement=await capture(after.page,()=>after.page.goto(origin.detect+'/dashboard'),access.status===200);
    await measuredRow(item,after,measurement,{pre_restart_fingerprint:before.fingerprint,pre_restart_event_id:before.event_id,
      cookie_present_after_restart:retained?'yes':'no',cookie_unchanged_after_restart:retained&&originalCookie&&retained.value===originalCookie.value?'yes':'no',
      same_session_after_restart:access.ref===before.ref?'yes':'no',elapsed_restart_ms:restartMs,
      notes:'Actual process restart with same persistent profile; no re-login/cookie injection. Restart timing is browser close/relaunch only.'});
    await closeState(after,access.status===200);
  });

  const e6=plan.filter(item=>item.experiment_id==='E6');
  for(let i=0;i<e6.length;i+=4){const items=e6.slice(i,i+4);await execute(items,async()=>{
    const source=await login(items[0].source_browser),cookie=await cookieFor(source);if(!cookie)throw new Error('Disposable cookie missing');
    const target=await copiedState(items[0].target_browser,'detect',cookie,{javaScriptEnabled:false});target.ref=source.ref;
    const before=await eventList(observer,source.ref,'fingerprint_check');
    const noJs=await capture(target.page,()=>target.page.goto(origin.detect+'/dashboard'),false);
    const after=await eventList(observer,source.ref,'fingerprint_check');const access=await sessionAccess(target);
    const sameEvents=JSON.stringify(before.map(event=>event.id))===JSON.stringify(after.map(event=>event.id));
    record(items[0],{session_ref:source.ref,checkpoint_reached:sameEvents&&noJs.checkpoint_requests===0?'no':'unknown',
      fingerprint_status:'not_run',mismatch_alert:after.some(event=>event.id>(before.at(-1)?.id??0)&&event.outcome==='mismatch')?'yes':'no',
      access_granted:access.status===200&&access.ref===source.ref&&noJs.page_path==='/dashboard'?'yes':'no',access_http_status:access.status,
      dashboard_http_status:noJs.navigation_http_status,dashboard_path:noJs.page_path,no_checkpoint_requests:noJs.checkpoint_requests,
      prior_event_ids:before.map(event=>event.id).join(';'),subsequent_event_ids:after.map(event=>event.id).join(';'),
      enrolled_fingerprint:source.initial.result?.enrolled??null,error:noJs.error,
      notes:'Controlled reuse in another engine with JavaScript disabled. Not_run is not a match or unavailable report.'},
      {measurement:noJs,prior_events:before,subsequent_events:after,access});
    await closeState(target,false);
    const active=await copiedState(items[0].target_browser,'detect',cookie);active.ref=source.ref;await active.page.goto(origin.detect+'/testing');
    const labels=['Send missing fingerprint','Replay enrolled fingerprint','Check actual browser'];
    for(let n=1;n<=3;n++)await measuredRow(items[n],active,await buttonCheck(active,labels[n-1]),{
      synthetic:n<3?'yes':'no',notes:n<3?'Explicit labeled synthetic report in changed browser; exclude from genuine collection/detection rates.':
        'Actual library collection after synthetic probes, without modifying enrollment. A mismatch does not erase earlier replay/missing events.'});
    await closeState(active,false);await closeState(source);
  });}

  for(const item of plan.filter(item=>item.experiment_id==='E7'))await execute([item],async()=>{
    const controller=await login(item.source_browser,item.mode),victim=await login(item.target_browser,item.mode);
    const cookie=await cookieFor(victim);if(!cookie)throw new Error('Disposable target cookie missing');
    const copy=await copiedState(item.source_browser,item.mode,cookie);copy.ref=victim.ref;await copy.page.goto(origin[item.mode]+'/testing');
    const beforeVictim=await sessionAccess(victim),beforeCopy=await sessionAccess(copy);
    const csrf=await victim.page.locator('meta[name="csrf-token"]').getAttribute('content');
    const enrollment=victim.initial.result?.enrolled??null;
    // Refresh controller's table so it includes the independently created victim.
    await capture(controller.page,()=>controller.page.reload(),item.mode==='detect');
    const route=`/api/sessions/${victim.ref}/revoke`;
    const revokeResponse=controller.page.waitForResponse(response=>new URL(response.url()).pathname===route&&response.request().method()==='POST');
    await controller.page.locator(`form[action="${route}"] button`).click();const revokeStatus=(await revokeResponse).status();
    const events=await eventList(observer,victim.ref,'manual_revocation'),revocation=events.at(-1);
    const row=record(item,{session_ref:victim.ref,controller_session_ref:controller.ref,event_id:revocation?.id??null,
      event_type:revocation?.type??null,event_outcome:revocation?.outcome??null,enrolled_fingerprint:revocation?.enrolled_fp??null,
      mismatch_alert:'no',notes:`Native UI revoke POST HTTP ${revokeStatus}; pre-revocation source/copy API ${beforeVictim.status}/${beforeCopy.status}. Denied replay probes are synthetic; no comparison is performed.`},
      {pre_source_access:beforeVictim,pre_copy_access:beforeCopy,revocation_post_status:revokeStatus,revocation_event:revocation??null});
    try {
      const sourceAccess=await sessionAccess(victim),copyAccess=await sessionAccess(copy),controllerAccess=await sessionAccess(controller);
      row.access_http_status=sourceAccess.status;row.copy_access_http_status=copyAccess.status;row.controller_access_http_status=controllerAccess.status;
      row.access_granted=sourceAccess.status===200?'yes':'no';
      for(const [s,prefix]of [[victim,'source'],[copy,'copy']]){
        const redirect=await s.page.request.get(origin[item.mode]+'/dashboard',{maxRedirects:0});
        row[`${prefix}_dashboard_redirect`]=`${redirect.status()}:${redirect.headers().location??''}`;
        const denied=await s.page.request.post(origin[item.mode]+'/api/fingerprint/check',{
          headers:{Origin:origin[item.mode],'X-CSRF-Token':csrf},data:{fingerprint:enrollment,durationMs:null,source:'simulated_replay'},maxRedirects:0});
        row[prefix==='source'?'denied_check_http_status':'copy_denied_check_http_status']=denied.status();
        const retained=await cookieFor(s);row[`${prefix}_cookie_retained`]=retained?.value===cookie.value?'yes':'no';
      }
      // Confirm actual browser navigation ends at login, not a misleading HTTP200.
      await victim.page.goto(origin[item.mode]+'/dashboard');row.dashboard_path=new URL(victim.page.url()).pathname;
      const afterChecks=await eventList(observer,victim.ref,'fingerprint_check');
      evidence.at(-1).post_revocation_check_events=afterChecks;
      evidence.at(-1).initial_check_event_id=victim.initial.result?.eventId??null;
    }catch(error){row.error=cleanError(error);}finally{persist();}
    await closeState(victim,false);await closeState(copy,false);await closeState(controller);
  });
  const exported=await observer.page.request.get(origin.detect+'/api/events/export.csv');if(!exported.ok())throw new Error('Event export failed');save('events.csv',await exported.text());
  await closeState(observer);metadata.completed_at=new Date().toISOString();
}catch(error){metadata.fatal_error=cleanError(error);process.exitCode=1;}
finally{
  for(const ctx of contexts)await ctx.close().catch(()=>{});
  for(const browser of Object.values(browsers))await browser.close().catch(()=>{});
  for(const child of servers)child.kill('SIGTERM');
  await Promise.all(servers.map(child=>child.exitCode!=null?Promise.resolve():new Promise(resolve=>child.once('exit',resolve))));
  metadata.temporary_profiles_deleted=true;
  for(const profile of profiles){try{rmSync(profile,{recursive:true,force:true});}catch{metadata.temporary_profiles_deleted=false;}}
  if(existsSync(join(output,'experiment.sqlite'))){const cleanup=spawnSync('bun',['-e','import { Database } from "bun:sqlite"; const db=new Database(process.env.DB_PATH); db.query("UPDATE sessions SET revoked_at=? WHERE revoked_at IS NULL").run(Date.now()); db.close();'],
    {cwd:root,env:{...process.env,DB_PATH:join(output,'experiment.sqlite')},stdio:'ignore'});metadata.remaining_sessions_revoked=cleanup.status===0;}
  for(const item of plan)if(!rows.some(row=>row.plan_id===item.plan_id))record(item,{error:'Not attempted after fatal run setup failure',notes:'Retained planned row, not an observed outcome.'});
  metadata.completed_rows=rows.length;metadata.rows_with_errors=rows.filter(row=>row.error).length;
  metadata.export_note='CSV includes events through last designated measurement; observer logout/final cleanup occur afterward. E6 synthetic events remain labeled and separate from real measurements.';
  persist();console.log(`Saved ${rows.length}/${plan.length} planned rows in ${output}`);if(metadata.fatal_error)console.error(metadata.fatal_error);
}

'use strict';
// "litmiq inventory": show the MCP servers set up on this computer, and send that list to a company workspace when the person says yes.
const fs = require('fs');
const os = require('os');
const path = require('path');
const readline = require('readline');
const { spawnSync } = require('child_process');
const C = require('./inventory-core.js');

const HOST = 'https://app.litmiq.com', DOCS = 'https://litmiq.com/inventory#what-is-sent';
const HELP = `Usage: litmiq inventory [options]

Without a token: list the MCP servers in your AI apps' config files. Nothing leaves this computer.
With a token from your company: show what would be sent, ask, then send it to your company's Litmiq workspace.

  --org-token TOKEN   enrollment token from your company (or set LITMIQ_ORG_TOKEN)
  --email ADDRESS     add your work email, so your security team knows whose computer this is (optional)
  --label TEXT        add a name for this computer (optional)
  --project DIR       also read the MCP files in this project folder (repeat for more)
  --yes               send without asking
  --json              print the exact report as JSON
  --schedule WHEN     daily, weekly or off: repeat the report by itself on this computer
  --status            show what is set up here
  --show-last         show the last report that was sent
  --unenroll          delete this computer's data from the workspace and stop
  --managed           company rollout: read the managed config file and send without asking

Sent for each server: AI app, scope, server name, transport, command name, package and version, web address without
keys, and yes or no risk flags. Never sent: values of environment variables, headers, tokens, arguments, file paths,
file contents, computer name, user name. Details: ${DOCS}`;

const FLAG_TEXT = { secret: 'secret in the config', unpinned: 'no exact version', plain_http: 'plain http', no_auth: 'no sign-in set in the config', broad_files: 'can reach your whole home folder or disk', privileged: 'privileged container', pipe_shell: 'pipes a download to a shell', auto_approve: 'runs tools without asking' };
const NAMES = { 'claude-desktop': 'Claude Desktop', 'claude-code': 'Claude Code', cursor: 'Cursor', vscode: 'VS Code', 'copilot-cli': 'Copilot CLI', windsurf: 'Windsurf', devin: 'Devin', 'gemini-cli': 'Gemini CLI', codex: 'Codex', continue: 'Continue', zed: 'Zed', cline: 'Cline', kiro: 'Kiro', 'lm-studio': 'LM Studio', opencode: 'OpenCode', goose: 'Goose', 'roo-code': 'Roo Code' };
const EMAIL = /^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]{2,}$/;

function managedFile(env) { return env.LITMIQ_INVENTORY_CONFIG || (process.platform === 'darwin' ? '/Library/Application Support/Litmiq/inventory.json' : process.platform === 'win32' ? path.join(env.ProgramData || 'C:\\ProgramData', 'Litmiq', 'inventory.json') : '/etc/litmiq/inventory.json'); }
function readManaged(env) { try { const c = C.parseJsonc(fs.readFileSync(managedFile(env), 'utf8')); return c && typeof c === 'object' ? c : null; } catch { return null; } }
function hostOf(u) { const x = new URL(u); if (x.protocol !== 'https:' && !/^(localhost|127\.0\.0\.1)$/.test(x.hostname)) throw new Error('the server address must use https'); return x.origin; }

async function call(host, token, body) {
  let r; try { r = await fetch(host + '/api/inventory/collect', { method: 'POST', headers: { 'Content-Type': 'application/json', 'User-Agent': 'litmiq-inventory', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: JSON.stringify(body), signal: AbortSignal.timeout(30000) }); } catch { throw new Error('could not reach ' + host + '. Nothing was sent.'); }
  let j = {}; try { j = await r.json(); } catch { /* no body */ }
  if (!r.ok) { const e = new Error(j.message || 'the server answered ' + r.status); e.status = r.status; e.code = j.error; throw e; }
  return j;
}
const ask = (q) => new Promise((res) => { const rl = readline.createInterface({ input: process.stdin, output: process.stdout }); let done = false; rl.question(q, (a) => { done = true; rl.close(); res(a.trim()); }); rl.on('close', () => { if (!done) res(''); }); });

function table(c, log) {
  if (!c.servers.length) log('No MCP servers found in the known config files.');
  let last = '';
  for (const s of c.servers) {
    if (s.client !== last) { log('\n' + (NAMES[s.client] || s.client)); last = s.client; }
    log('  ' + s.name + '  ' + (s.package ? s.package + (s.version ? '@' + s.version : '') : s.url || s.command || '') + (s.package && s.url ? '  ' + s.url : '') + (s.flags.length ? '\n      check: ' + s.flags.map((f) => FLAG_TEXT[f]).join(', ') : ''));
  }
  for (const p of c.problems) log('\nCould not read the ' + (NAMES[p.client] || p.client) + ' config, so it is not included.');
}

/* ---------- schedule, only when the person asks for it ---------- */
const xml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
function scheduleFiles(when, cmd, platform, home) {
  const weekly = when === 'weekly';
  if (platform === 'darwin') return { files: [[path.posix.join(home, 'Library/LaunchAgents/com.litmiq.inventory.plist'), '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>Label</key><string>com.litmiq.inventory</string><key>ProgramArguments</key><array>' + cmd.map((x) => '<string>' + xml(x) + '</string>').join('') + '</array><key>StartCalendarInterval</key><dict>' + (weekly ? '<key>Weekday</key><integer>1</integer>' : '') + '<key>Hour</key><integer>11</integer><key>Minute</key><integer>17</integer></dict></dict></plist>\n']], on: [['launchctl', 'unload', '{0}'], ['launchctl', 'load', '{0}']], off: [['launchctl', 'unload', '{0}']] };
  if (platform === 'win32') return { files: [], on: [['schtasks', '/Create', '/F', '/TN', 'Litmiq inventory', '/SC', weekly ? 'WEEKLY' : 'DAILY', '/ST', '11:17', '/TR', cmd.map((x) => (/\s/.test(x) ? '"' + x + '"' : x)).join(' ')]], off: [['schtasks', '/Delete', '/F', '/TN', 'Litmiq inventory']] };
  const d = path.posix.join(home, '.config/systemd/user'), q = (x) => '"' + String(x).replace(/%/g, '%%').replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
  return { files: [[d + '/litmiq-inventory.service', '[Unit]\nDescription=Litmiq inventory report\n[Service]\nType=oneshot\nExecStart=' + cmd.map(q).join(' ') + '\n'], [d + '/litmiq-inventory.timer', '[Unit]\nDescription=Litmiq inventory report\n[Timer]\nOnCalendar=' + (weekly ? 'Mon ' : '') + '*-*-* 11:17:00\nPersistent=true\n[Install]\nWantedBy=timers.target\n']], on: [['systemctl', '--user', 'daemon-reload'], ['systemctl', '--user', 'enable', '--now', 'litmiq-inventory.timer']], off: [['systemctl', '--user', 'disable', '--now', 'litmiq-inventory.timer']] };
}
function setSchedule(when, cmd) {
  const p = scheduleFiles(when === 'off' ? 'daily' : when, cmd, process.platform, os.homedir()), go = (l) => l.map((c) => spawnSync(c[0], c.slice(1).map((x) => (x === '{0}' ? p.files[0][0] : x)), { stdio: 'ignore' }).status === 0);
  if (when === 'off') { go(p.off); for (const [f] of p.files) try { fs.unlinkSync(f); } catch { /* was not there */ } return true; }
  for (const [f, t] of p.files) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, t, { mode: 0o600 }); }
  return go(p.on).pop();
}

async function main(argv, o) {
  o = o || {}; const env = o.env || process.env, log = o.log || console.log, err = o.err || console.error, tty = o.tty !== undefined ? o.tty : Boolean(process.stdin.isTTY && process.stdout.isTTY), question = o.ask || ask;
  const a = { projects: [] }, need = { '--org-token': 'token', '--email': 'email', '--label': 'label', '--schedule': 'schedule', '--endpoint': 'endpoint' }, bool = { '--yes': 'yes', '-y': 'yes', '--json': 'json', '--status': 'status', '--show-last': 'last', '--unenroll': 'unenroll', '--managed': 'managed', '--scheduled': 'scheduled', '-h': 'help', '--help': 'help' };
  for (let i = 0; i < argv.length; i++) {
    let x = argv[i], v = null; const m = /^(--[a-z-]+)=(.*)$/.exec(x); if (m) { x = m[1]; v = m[2]; }
    if (bool[x]) a[bool[x]] = true;
    else if (need[x] || x === '--project') { if (v === null) v = argv[++i]; if (v === undefined) { err('litmiq inventory: ' + x + ' needs a value'); return 2; } if (x === '--project') a.projects.push(v); else a[need[x]] = v; }
    else { err('litmiq inventory: unknown option ' + x); return 2; }
  }
  if (a.help) { log(HELP); return 0; }
  const st = C.readState(env), mc = a.managed ? readManaged(env) : null;
  if (a.last) { log(st.last ? JSON.stringify(st.last, null, 2) : 'Nothing has been sent from this computer.'); return 0; }
  if (a.schedule && !['daily', 'weekly', 'off'].includes(a.schedule)) { err('litmiq inventory: --schedule takes daily, weekly or off'); return 2; }
  if (a.status) { log((st.enrolled ? 'Enrolled in ' + (st.org || 'a company workspace') + '. Last sent: ' + (st.sent_at || 'never') + '.' : 'Not enrolled. Nothing is sent from this computer.') + ' Schedule: ' + (st.schedule || 'off') + '.'); return 0; }
  let host; try { host = hostOf(a.endpoint || (mc && mc.endpoint) || env.LITMIQ_INVENTORY_URL || st.host || HOST); } catch (e) { err('litmiq inventory: ' + e.message); return 2; }

  if (a.unenroll) {
    if (!st.install_id) { log('This computer is not enrolled. Nothing to delete.'); return 0; }
    const id = C.identity(st); try { await call(host, null, { op: 'unenroll', machine: id.machine, key: id.key }); } catch (e) { if (e.status !== 404) { err('litmiq inventory: ' + e.message + ' Your data was not deleted yet. Please run this again.'); return 2; } }
    if (st.schedule && st.schedule !== 'off') (o.setSchedule || setSchedule)('off', []);
    C.writeState({ unenrolled: true }, env); log('Done. The data from this computer was deleted from the workspace, and nothing more is sent.'); return 0;
  }
  if (a.managed) {
    if (!mc) { err('litmiq inventory: no managed config at ' + managedFile(env)); return 2; }
    if (st.unenrolled && mc.allow_unenroll !== false) { log('Unenrolled on this computer. Nothing was sent.'); return 0; }
  }
  if (a.scheduled && !st.enrolled) { log('Not enrolled. Nothing was sent.'); return 0; }
  const token = a.token || env.LITMIQ_ORG_TOKEN || (mc && mc.org_token) || (a.scheduled ? st.token : null) || (!a.json && a.schedule ? st.token : null), c = C.collect({ env, projects: a.projects.length ? a.projects : a.scheduled ? st.projects || [] : [] });
  const id = C.identity(st); let email = a.email || (mc && mc.email) || (a.scheduled || a.schedule ? st.email : null) || null; const label = a.label || (mc && mc.label) || (a.scheduled || a.schedule ? st.label : null) || null;
  if (email && !EMAIL.test(email)) { err('litmiq inventory: that email address does not look right'); return 2; }
  const make = () => C.report(c.servers, id, { collector: 'npm ' + (o.version || '0'), managed: a.managed, email, label });
  if (!token) {
    if (a.schedule === 'off') { (o.setSchedule || setSchedule)('off', []); st.schedule = 'off'; C.writeState(st, env); log('The schedule is off. Nothing is sent by itself.'); return 0; }
    if (a.json) { log(JSON.stringify(make(), null, 2)); return 0; }
    table(c, log); log('\n' + c.servers.length + ' MCP server' + (c.servers.length === 1 ? '' : 's') + ' in ' + c.files.length + ' config file' + (c.files.length === 1 ? '' : 's') + '. Nothing was sent.');
    log('To add this computer to your company\'s Litmiq inventory, use the token your security team gave you: litmiq inventory --org-token TOKEN'); return 0;
  }
  if (!/^lqi_[a-f0-9]{40}$/.test(token)) { err('litmiq inventory: that is not a Litmiq enrollment token. It starts with lqi_.'); return 2; }
  if (a.schedule === 'off') { (o.setSchedule || setSchedule)('off', []); st.schedule = 'off'; delete st.token; C.writeState(st, env); log('The schedule is off. Nothing is sent by itself.'); return 0; }
  let org; try { org = await call(host, token, { op: 'check' }); } catch (e) { err('litmiq inventory: ' + e.message); return 2; }
  const quiet = a.yes || a.managed || a.scheduled;
  if (!quiet && !tty) { err('litmiq inventory: nothing was sent. Run this in a terminal to review the report, or add --yes.'); return 2; }
  log((a.managed ? 'Your company set up this report. ' : '') + 'Workspace: ' + org.org + '. Data is kept for ' + org.retention_days + ' days after the last report.' + (org.contact ? ' Questions: ' + org.contact + '.' : ''));
  if (!quiet) {
    table(c, log); if (!email) { email = await question('\nAdd your work email so your security team knows whose computer this is? Leave empty to stay unnamed: ') || null; if (email && !EMAIL.test(email)) { err('litmiq inventory: that email address does not look right. Nothing was sent.'); return 2; } }
    log('\nThis is everything that will be sent:\n' + JSON.stringify(make(), null, 2));
    if (!/^y(es)?$/i.test(await question('\nSend this to ' + org.org + '? [y/N] '))) { log('Nothing was sent.'); return 0; }
  }
  const rep = make(); if (a.json) log(JSON.stringify(rep, null, 2));
  let r; try { r = await call(host, token, { op: 'report', key: id.key, report: rep }); } catch (e) { err('litmiq inventory: ' + e.message); return 2; }
  delete st.unenrolled; Object.assign(st, { enrolled: true, org: org.org, host, email, label, projects: a.projects.length ? a.projects.map((p) => path.resolve(p)) : st.projects || [], sent_at: new Date().toISOString(), last: rep });
  if (a.schedule) { const tmp = /[\\/]_npx[\\/]/.test(o.script || ''); if (tmp) err('litmiq inventory: to use --schedule, install the command first (npm install -g), because npx copies are temporary.'); const ok = !tmp && (o.setSchedule || setSchedule)(a.schedule, [process.execPath, path.resolve(o.script || process.argv[1]), 'inventory', '--scheduled']); if (ok) { st.schedule = a.schedule; st.token = token; } else err('litmiq inventory: the schedule could not be set up here. The report itself was sent.'); }
  C.writeState(st, env);
  log('Sent ' + r.servers + ' server' + (r.servers === 1 ? '' : 's') + ' to ' + org.org + '. See it again: litmiq inventory --show-last. Leave any time: litmiq inventory --unenroll'); return 0;
}
module.exports = { main, scheduleFiles, HELP };

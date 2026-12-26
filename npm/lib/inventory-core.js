'use strict';
// Litmiq inventory collector core. Reads the MCP section of AI client config files on this computer and builds the report a company workspace gets.
// Rules this file must keep:
//  * Only the fields built in describe() ever leave the computer. Nothing is copied through from a config file.
//  * Values of env, headers, auth and arguments are never part of the report. They are only looked at here to set yes/no flags.
//  * No host name, user name, file path or file content is reported.
// Used by the npm CLI and the VS Code extension. litmiq_inventory.py is the same logic in Python; tests/inventory compares both.
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const SCHEMA = 1;
const TOKEN = /(\b(sk-[A-Za-z0-9_-]{16,}|[sr]k_(live|test)_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[abeprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(AKIA|ASIA)[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{30,}|ya29\.[A-Za-z0-9_-]{20,}|ntn_[A-Za-z0-9]{20,}|secret_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|hf_[A-Za-z0-9]{20,}|lin_api_[A-Za-z0-9]{20,}|lqi_[a-f0-9]{20,}|SG\.[A-Za-z0-9_-]{16,}|dop_v1_[a-f0-9]{20,}|fc-[a-f0-9]{20,}|tvly-[A-Za-z0-9-]{16,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{5,}))|-----BEGIN [A-Z ]*PRIVATE KEY/;
const TOKEN_ALL = new RegExp(TOKEN.source, 'g');
const SECRET_NAME = /(api[_-]?key|token|secret|passw(or)?d|passwd|pwd|private[_-]?key|access[_-]?key|authorization|credential|cookie|(^|[_-])(pat|key|auth)($|[_-]))/i;
const REFERENCE = /\$\{[^}]+\}|^\$[A-Za-z_]\w*$|^%[^%]+%$|\{env:[^}]+\}|^(op|vault|file|env):\/\/|\{\{[^}]+\}\}/;
const PLACEHOLDER = /^<.*>$|^(your|my|insert|replace|change[_-]?me|example|xxx+|todo|placeholder|redacted|dummy)([-_ ]|$)|^\*+$|^\.\.\.$|[-_ ]here$|^(true|false|null|none|\d{1,6})$/i;
const LOCAL_HOST = /^(localhost|127(\.\d+){3}|\[?::1\]?|0\.0\.0\.0|host\.docker\.internal)$/i;
const REMOVED = '[removed]';
const FLAGS = ['secret', 'unpinned', 'plain_http', 'no_auth', 'broad_files', 'privileged', 'pipe_shell', 'auto_approve'];

/* ---------- parsers: JSON with comments, and the parts of TOML and YAML that MCP configs use ---------- */
function stripJsonc(s) {
  let out = '', i = 0, q = false;
  s = String(s).replace(/^\uFEFF/, '');
  while (i < s.length) {
    const c = s[i];
    if (q) { out += c; if (c === '\\' && i + 1 < s.length) out += s[++i]; else if (c === '"') q = false; i++; continue; }
    if (c === '"') { q = true; out += c; i++; continue; }
    if (c === '/' && s[i + 1] === '/') { while (i < s.length && s[i] !== '\n') i++; continue; }
    if (c === '/' && s[i + 1] === '*') { const e = s.indexOf('*/', i + 2); i = e < 0 ? s.length : e + 2; continue; }
    out += c; i++;
  }
  let r = ''; q = false;
  for (i = 0; i < out.length; i++) {               // trailing commas, outside strings
    const c = out[i];
    if (q) { r += c; if (c === '\\' && i + 1 < out.length) r += out[++i]; else if (c === '"') q = false; continue; }
    if (c === '"') q = true;
    if (c === ',') { let j = i + 1; while (j < out.length && /\s/.test(out[j])) j++; if (out[j] === '}' || out[j] === ']') continue; }
    r += c;
  }
  return r;
}
const parseJsonc = (s) => { const t = stripJsonc(s); return t.trim() ? JSON.parse(t) : {}; };
const safeKey = (k) => (k === '__proto__' || k === 'constructor' || k === 'prototype' ? '_' + k : k);

function parseToml(s) {
  const root = {}; let i = 0, cur = root;
  s = String(s).replace(/^\uFEFF/, '').replace(/\r\n/g, '\n');
  const fail = () => { throw new Error('unreadable TOML'); };
  const ws = (nl) => { for (;;) { const c = s[i]; if (c === ' ' || c === '\t' || (nl && c === '\n')) i++; else if (c === '#') { while (i < s.length && s[i] !== '\n') i++; } else break; } };
  const strv = () => {
    const q = s[i];
    if (s.startsWith(q + q + q, i)) { const e = s.indexOf(q + q + q, i + 3); if (e < 0) fail(); const v = s.slice(i + 3, e); i = e + 3; return v.replace(/^\n/, ''); }
    let v = ''; i++;
    while (i < s.length && s[i] !== q) {
      if (s[i] === '\n') fail();
      if (q === '"' && s[i] === '\\') { const c = s[++i]; if (c === 'u' || c === 'U') { const n = c === 'u' ? 4 : 8; v += String.fromCodePoint(parseInt(s.substr(i + 1, n), 16) || 63); i += n; } else v += ({ n: '\n', t: '\t', r: '\r', b: '\b', f: '\f' })[c] || c; } else v += s[i];
      i++;
    }
    if (s[i] !== q) fail(); i++; return v;
  };
  const key = () => { const p = []; for (;;) { ws(); if (s[i] === '"' || s[i] === "'") p.push(strv()); else { const m = /^[A-Za-z0-9_-]+/.exec(s.slice(i, i + 200)); if (!m) fail(); p.push(m[0]); i += m[0].length; } ws(); if (s[i] === '.') { i++; continue; } return p.map(safeKey); } };
  const into = (o, p) => { for (const k of p) { if (typeof o[k] !== 'object' || o[k] === null) o[k] = {}; o = Array.isArray(o[k]) ? o[k][o[k].length - 1] : o[k]; } return o; };
  const value = () => {
    ws(); const c = s[i];
    if (c === '"' || c === "'") return strv();
    if (c === '[') { const a = []; i++; for (;;) { ws(1); if (s[i] === ']') { i++; return a; } if (i >= s.length) fail(); a.push(value()); ws(1); if (s[i] === ',') i++; else if (s[i] !== ']') fail(); } }
    if (c === '{') { const o = {}; i++; for (;;) { ws(1); if (s[i] === '}') { i++; return o; } if (i >= s.length) fail(); const p = key(); if (s[i] !== '=') fail(); i++; into(o, p.slice(0, -1))[p[p.length - 1]] = value(); ws(1); if (s[i] === ',') i++; else if (s[i] !== '}') fail(); } }
    const m = /^[^\s,\]}#]+/.exec(s.slice(i, i + 200)); if (!m) fail(); i += m[0].length;
    return m[0] === 'true' ? true : m[0] === 'false' ? false : /^[+-]?\d+$/.test(m[0]) ? Number(m[0]) : m[0];
  };
  for (;;) {
    ws(1); if (i >= s.length) return root;
    if (s[i] === '[') {
      const arr = s[i + 1] === '['; i += arr ? 2 : 1; const p = key(); if (s[i] !== ']') fail(); i += arr ? 2 : 1;
      if (arr) { const o = into(root, p.slice(0, -1)), k = p[p.length - 1]; if (!Array.isArray(o[k])) o[k] = []; o[k].push({}); cur = o[k][o[k].length - 1]; } else cur = into(root, p);
    } else { const p = key(); if (s[i] !== '=') fail(); i++; into(cur, p.slice(0, -1))[p[p.length - 1]] = value(); ws(); if (i < s.length && s[i] !== '\n') fail(); }
  }
}

function parseYaml(s) {
  const L = [];
  for (const raw of String(s).replace(/^\uFEFF/, '').split(/\r?\n/)) { const t = raw.trim(); if (t === '---' || t.startsWith('%')) continue; L.push({ n: raw.length - raw.trimStart().length, t, raw }); }
  let i = 0;
  const skip = () => { while (i < L.length && (!L[i].t || L[i].t[0] === '#')) i++; };
  const cut = (t) => { let q = ''; for (let k = 0; k < t.length; k++) { const c = t[k]; if (q) { if (q === '"' && c === '\\') k++; else if (c === q) q = ''; } else if (c === '"' || c === "'") { if (k === 0 || /[\s\[{,:]/.test(t[k - 1])) q = c; } else if (c === '#' && (k === 0 || /\s/.test(t[k - 1]))) return t.slice(0, k).trim(); } return t.trim(); };
  const scalar = (t) => { if (t[0] === '"' && t.endsWith('"') && t.length > 1) { try { return JSON.parse(t); } catch { return t.slice(1, -1); } } if (t[0] === "'" && t.endsWith("'") && t.length > 1) return t.slice(1, -1).replace(/''/g, "'"); return t === 'true' ? true : t === 'false' ? false : t === '' || t === '~' || t === 'null' ? null : t; };
  const flow = (t) => {                              // [a, "b"] and {a: b}
    let k = 0;
    const sp = () => { while (/\s/.test(t[k] || '')) k++; };
    const one = (stop) => { sp(); if (t[k] === '[') { const a = []; k++; for (;;) { sp(); if (t[k] === ']') { k++; return a; } if (k >= t.length) throw new Error('unreadable YAML'); a.push(one(',]')); sp(); if (t[k] === ',') k++; } }
      if (t[k] === '{') { const o = {}; k++; for (;;) { sp(); if (t[k] === '}') { k++; return o; } if (k >= t.length) throw new Error('unreadable YAML'); const kk = one(':'); sp(); if (t[k] !== ':') throw new Error('unreadable YAML'); k++; o[safeKey(String(kk))] = one(',}'); sp(); if (t[k] === ',') k++; } }
      const b = k; if (t[k] === '"' || t[k] === "'") { const q = t[k++]; while (k < t.length && t[k] !== q) { if (q === '"' && t[k] === '\\') k++; k++; } k++; return scalar(t.slice(b, k)); }
      while (k < t.length && !stop.includes(t[k])) k++; return scalar(t.slice(b, k).trim()); };
    return one('');
  };
  const KEY = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'\[{#&*!|>%@][^#]*?)\s*:(?:\s+(.*))?$/;
  const after = (t, n) => {                          // the value that follows "key:" or "-"
    t = cut(t || '');
    if (/^[|>][+-]?\d*$/.test(t)) { const b = []; while (i < L.length && (!L[i].t || L[i].n > n)) b.push(L[i++].t); return b.join('\n'); }
    if (t === '') { skip(); if (i < L.length && (L[i].n > n || (L[i].n === n && /^-(\s|$)/.test(L[i].t) && !after.list))) return block(L[i].n); return null; }
    if (t[0] === '[' || t[0] === '{') { while (i < L.length) { try { return flow(t); } catch (e) { t += ' ' + cut(L[i++].t); } } return flow(t); }
    return scalar(t);
  };
  const block = (n) => {
    skip(); if (i >= L.length) return null;
    if (/^-(\s|$)/.test(L[i].t)) {
      const a = [];
      for (;;) {
        skip(); if (i >= L.length || L[i].n !== n || !/^-(\s|$)/.test(L[i].t)) return a;
        const rest = L[i].t.slice(1).trim();
        if (rest && rest[0] !== '"' && rest[0] !== "'" && KEY.test(cut(rest))) { const off = n + L[i].t.length - L[i].t.slice(1).trimStart().length; L[i] = { n: off, t: rest, raw: '' }; a.push(block(off)); } else { i++; after.list = true; const v = after(rest, n); after.list = false; a.push(v); }
      }
    }
    const o = {};
    for (;;) {
      skip(); if (i >= L.length || L[i].n !== n) return o;
      const m = KEY.exec(L[i].t); if (!m) throw new Error('unreadable YAML'); i++;
      after.list = false; o[safeKey(String(scalar(m[1])))] = after(m[2], n);
    }
  };
  skip(); if (i >= L.length) return {};
  const r = block(L[i].n); skip(); if (i < L.length) throw new Error('unreadable YAML'); return r;
}
const parse = (text, file) => (/\.toml$/i.test(file) ? parseToml(text) : /\.ya?ml$/i.test(file) ? parseYaml(text) : parseJsonc(text));

/* ---------- where each client keeps its MCP servers ---------- */
function clients(env) {
  const E = env || process.env, plat = (E && E.LITMIQ_TEST_PLATFORM) || process.platform, home = (E && E.LITMIQ_TEST_HOME) || os.homedir(), win = plat === 'win32', mac = plat === 'darwin';
  const J = path.join, app = mac ? J(home, 'Library', 'Application Support') : win ? (E.LITMIQ_TEST_HOME ? J(home, 'AppData', 'Roaming') : E.APPDATA || J(home, 'AppData', 'Roaming')) : (!E.LITMIQ_TEST_HOME && E.XDG_CONFIG_HOME) || J(home, '.config'), cfg = win ? app : (!E.LITMIQ_TEST_HOME && E.XDG_CONFIG_HOME) || J(home, '.config');
  const code = (n) => J(app, n, 'User'), T = E.LITMIQ_TEST_HOME;
  return [
    { id: 'claude-desktop', files: [J(app, 'Claude', 'claude_desktop_config.json')] },
    { id: 'claude-code', files: [J(home, '.claude.json')] },
    { id: 'claude-code', scope: 'managed', files: T ? [] : [mac ? '/Library/Application Support/ClaudeCode/managed-mcp.json' : win ? 'C:\\Program Files\\ClaudeCode\\managed-mcp.json' : '/etc/claude-code/managed-mcp.json'] },
    { id: 'cursor', files: [J(home, '.cursor', 'mcp.json')] },
    { id: 'vscode', files: [J(code('Code'), 'mcp.json'), J(code('Code - Insiders'), 'mcp.json')], dirs: [[J(code('Code'), 'profiles'), 'mcp.json']] },
    { id: 'copilot-cli', files: [J((!T && E.COPILOT_HOME) || J(home, '.copilot'), 'mcp-config.json')] },
    { id: 'windsurf', files: [J(home, '.codeium', 'windsurf', 'mcp_config.json')] },
    { id: 'devin', files: [J(cfg, 'devin', 'mcp_config.json')] },
    { id: 'gemini-cli', files: [J(home, '.gemini', 'settings.json')] },
    { id: 'codex', files: [J((!T && E.CODEX_HOME) || J(home, '.codex'), 'config.toml')] },
    { id: 'continue', files: [J(home, '.continue', 'config.yaml'), J(home, '.continue', 'config.json')], dirs: [[J(home, '.continue', 'mcpServers'), null]] },
    { id: 'zed', files: [win ? J(app, 'Zed', 'settings.json') : J(cfg, 'zed', 'settings.json')] },
    { id: 'cline', files: [J(home, '.cline', 'data', 'settings', 'cline_mcp_settings.json'), J(code('Code'), 'globalStorage', 'saoudrizwan.claude-dev', 'settings', 'cline_mcp_settings.json')] },
    { id: 'kiro', files: [J(home, '.kiro', 'settings', 'mcp.json')] },
    { id: 'lm-studio', files: [J(home, '.lmstudio', 'mcp.json')] },
    { id: 'opencode', files: [J(home, '.config', 'opencode', 'opencode.json'), J(home, '.config', 'opencode', 'opencode.jsonc')] },
    { id: 'goose', files: [win ? J(app, 'Block', 'goose', 'config', 'config.yaml') : J(home, '.config', 'goose', 'config.yaml')] },
  ];
}
const PROJECT = [['claude-code', '.mcp.json'], ['cursor', '.cursor/mcp.json'], ['vscode', '.vscode/mcp.json'], ['gemini-cli', '.gemini/settings.json'], ['codex', '.codex/config.toml'], ['devin', '.devin/mcp_config.json'], ['kiro', '.kiro/settings/mcp.json'], ['roo-code', '.roo/mcp.json'], ['zed', '.zed/settings.json'], ['opencode', 'opencode.json'], ['opencode', 'opencode.jsonc']];

/* ---------- entries: only the MCP section, whatever else the file holds is dropped here ---------- */
const isObj = (x) => Boolean(x) && typeof x === 'object' && !Array.isArray(x);
function entries(d, client) {
  const out = [], add = (m, scope) => { if (isObj(m)) for (const [n, s] of Object.entries(m)) if (isObj(s) && (s.command || s.url || s.serverUrl || s.httpUrl || s.cmd || s.uri)) out.push({ name: n, s, scope }); };
  if (!isObj(d)) return out;
  add(d.mcpServers); add(d.servers); add(d.context_servers); add(d.mcp_servers);
  if (client === 'opencode' && isObj(d.mcp)) { add(d.mcp.servers); add(d.mcp); } else if (isObj(d.mcp)) add(d.mcp.servers);
  if (client === 'goose' && isObj(d.extensions)) for (const [n, s] of Object.entries(d.extensions)) if (isObj(s) && ['stdio', 'sse', 'streamable_http'].includes(s.type)) out.push({ name: s.name || n, s });
  if (Array.isArray(d.mcpServers)) for (const s of d.mcpServers) if (isObj(s) && (s.command || s.url)) out.push({ name: s.name || 'unnamed', s });
  if (isObj(d.projects)) for (const p of Object.values(d.projects)) if (isObj(p)) add(p.mcpServers, 'project');
  return out;
}

/* ---------- secrets ---------- */
const bareValue = (v) => String(v).replace(/^(Bearer|Basic|Token)\s+/i, '');
function isSecret(name, v) {
  if (typeof v !== 'string' || !v) return false;
  if (TOKEN.test(v)) return true;
  const b = bareValue(v);
  return SECRET_NAME.test(name) && b.length >= 8 && !/\s/.test(b) && !REFERENCE.test(v) && !PLACEHOLDER.test(b) && !/^(~|\.{0,2})[\\/]|^[A-Za-z]:\\/.test(b);
}
const randomish = (x) => TOKEN.test(x) || (x.length >= 20 && /\d/.test(x) && /[A-Za-z]/.test(x)) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(x);
const clean = (x, max) => { x = String(x == null ? '' : x).replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max); return TOKEN.test(x) || x.split(/[\s:=,;@/]+/).some((w) => w.length >= 24 && randomish(w)) ? REMOVED : x; };

// Only the origin and plain-word path parts are kept. Everything that could carry a key (query, user info, ids in the path) is dropped.
function cleanUrl(raw) {
  let u; try { u = new URL(raw); } catch { return { url: null, secret: TOKEN.test(raw) }; }
  if (!/^(https?|wss?):$/.test(u.protocol)) return { url: null, secret: false };
  let secret = Boolean(u.password && !REFERENCE.test(decodeURIComponent(u.password))) || TOKEN.test(raw);
  for (const [k, v] of u.searchParams) if (isSecret(k, v)) secret = true;
  const host = u.hostname.split('.').map((l) => (randomish(l) ? REMOVED : l)).join('.');
  const parts = u.pathname.split('/').filter(Boolean).map((p) => { const ok = /^[a-z][a-z._-]{0,31}\d{0,2}$/.test(p) && p.split(/[._-]/).every((w) => w.length <= 20) && !TOKEN.test(p); if (!ok && !/^v\d{1,2}(\.\d{1,2})?$/.test(p)) { if (randomish(p)) secret = true; return REMOVED; } return p; });
  return { url: u.protocol + '//' + host + (u.port ? ':' + u.port : '') + (parts.length ? '/' + parts.slice(0, 8).join('/') : ''), host: u.hostname, plain: /^(http|ws):$/.test(u.protocol), secret };
}

/* ---------- package ---------- */
const VALUE_FLAGS = {
  npm: ['--registry', '--cache', '--userconfig', '--prefix', '-w', '--workspace', '-c', '--call'],
  pypi: ['--with', '--python', '-p', '--index', '--index-url', '--default-index', '--extra-index-url', '--with-editable', '--env-file', '--directory', '--project'],
  docker: ['-e', '--env', '-v', '--volume', '--mount', '-p', '--publish', '--name', '--network', '--net', '-w', '--workdir', '-u', '--user', '--env-file', '--entrypoint', '-l', '--label', '--platform', '--memory', '-m', '--cpus', '--add-host', '--cap-add', '--cap-drop', '--security-opt', '--pull', '-h', '--hostname', '--tmpfs', '--shm-size', '--gpus', '--restart', '--ulimit', '--device', '--dns', '--log-driver', '--log-opt', '--pids-limit'],
};
const EXACT = /^v?\d+\.\d+(\.\d+)?([-+.a-zA-Z0-9]*)$/, VER = { test: (v) => /^[A-Za-z0-9._+~^<>=!*-]{1,60}$/.test(v) && (!randomish(v) || /^[0-9a-f]{40}$/i.test(v) || /^[~^<>=!]*v?\d{1,5}\.\d{1,5}(\.\d{1,6})?([-+.][0-9A-Za-z.-]{0,20})?$/.test(v)) };   // a long random word is never a version
const base = (c) => String(c || '').replace(/\\/g, '/').split('/').pop().replace(/\.(cmd|exe|ps1|bat)$/i, '').toLowerCase();
function packageOf(cmd, args) {
  let c = base(cmd), a = args.slice();
  if (/^(cmd|sh|bash|zsh)$/.test(c) && a[0] && /^(\/c|-l?c)$/i.test(a[0]) && a[1]) { const w = a.length === 2 ? a[1].trim().split(/\s+/) : a.slice(1); c = base(w[0]); a = w.slice(1); }
  let eco = null; const f = a[0];
  if (c === 'npx' || c === 'bunx' || c === 'pnpx') eco = 'npm';
  else if ((c === 'pnpm' || c === 'yarn') && f === 'dlx') { eco = 'npm'; a.shift(); } else if (c === 'npm' && (f === 'exec' || f === 'x')) { eco = 'npm'; a.shift(); } else if (c === 'bun' && f === 'x') { eco = 'npm'; a.shift(); }
  else if (c === 'uvx') eco = 'pypi'; else if (c === 'uv' && f === 'tool' && a[1] === 'run') { eco = 'pypi'; a = a.slice(2); } else if (c === 'pipx' && f === 'run') { eco = 'pypi'; a.shift(); }
  else if ((c === 'docker' || c === 'podman') && f === 'run') { eco = 'docker'; a.shift(); } else return null;
  let spec = null, rest = [];
  for (let i = 0; i < a.length; i++) {
    const x = a[i], eq = /^(--package|--from|--spec)=(.+)$/.exec(x);
    if (eq && eco !== 'docker') { spec = eq[2]; rest = a.slice(i + 1); break; }
    if (((eco === 'npm' && (x === '--package' || x === '-p')) || (eco === 'pypi' && (x === '--from' || x === '--spec'))) && a[i + 1]) { spec = a[i + 1]; rest = a.slice(i + 2); break; }
    if (x === '--') continue;
    if (x[0] === '-') { if (VALUE_FLAGS[eco].includes(x)) i++; continue; }
    spec = x; rest = a.slice(i + 1); break;
  }
  if (!spec) return null;
  const g = /^(?:git\+)?(?:https?:\/\/(?:[^@/]*@)?|ssh:\/\/git@|git@)github\.com[/:]([\w-]+)\/([\w.-]+?)(?:\.git)?(?:[@#]([^#]+))?(?:#.*)?$/i.exec(spec) || /^github:([\w-]+)\/([\w.-]+?)(?:#(.+))?$/i.exec(spec);
  if (g) return TOKEN.test(g[1] + ' ' + g[2]) ? null : { eco: 'github', name: g[1] + '/' + g[2], version: g[3] && VER.test(g[3]) && !TOKEN.test(g[3]) ? g[3] : null, pinned: /^[0-9a-f]{40}$/i.test(g[3] || ''), rest };
  if (TOKEN.test(spec) || /^[a-z+]+:\/\//i.test(spec) || /^[./~]|^[A-Za-z]:\\|\$\{/.test(spec)) return null;
  let name, version;
  if (eco === 'npm') { const at = spec.indexOf('@', 1); name = at < 0 ? spec : spec.slice(0, at); version = at < 0 ? null : spec.slice(at + 1); if (!/^(@[a-z0-9~-][\w.~-]*\/)?[a-z0-9~-][\w.~-]*$/i.test(name)) return null; name = name.toLowerCase(); }
  else if (eco === 'pypi') { const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?(?:\s*(==|@|>=|<=|~=|>|<|!=)\s*(.+))?$/.exec(spec); if (!m) return null; name = m[1].toLowerCase(); version = m[3] ? (m[2] === '==' || m[2] === '@' ? m[3] : m[2] + m[3]) : null; }
  else { const d = spec.indexOf('@sha256:'); if (d > 0) { name = spec.slice(0, d).replace(/:[^/:]*$/, ''); version = 'sha256:' + spec.slice(d + 8, d + 20); } else { const m = /^(.*?)(?::([^/:]+))?$/.exec(spec); name = m[1]; version = m[2] || null; } if (!/^[a-z0-9][a-z0-9._/:-]*$/i.test(name)) return null; name = name.toLowerCase().replace(/^docker\.io\//, ''); return { eco, name: name.slice(0, 160), version: version && (/^sha256:/.test(version) || VER.test(version)) ? version : null, pinned: d > 0 || Boolean(version && version !== 'latest' && EXACT.test(version)), rest }; }
  return { eco, name: name.slice(0, 160), version: version && VER.test(version) ? version : null, pinned: EXACT.test(version || ''), rest };
}
const BROAD = /^(\/|~\/?|\$HOME\/?|\$\{(userHome|env:HOME|HOME|env:USERPROFILE)\}\/?|%USERPROFILE%\\?|\/(Users|home)(\/[^/]+)?\/?|\/root\/?|[A-Za-z]:[\\/]*|[A-Za-z]:[\\/]+Users([\\/]+[^\\/]+)?[\\/]*)$/i;

/* ---------- one server entry -> the fields that are reported ---------- */
function describe(client, e, watch) {
  const s = e.s, f = new Set(); let cmd = s.command || s.cmd, args = Array.isArray(s.args) ? s.args : typeof s.args === 'string' ? s.args.split(/\s+/) : [];
  if (isObj(cmd)) { args = Array.isArray(cmd.args) ? cmd.args : []; cmd = cmd.path; }
  if (Array.isArray(cmd)) { args = cmd.slice(1).concat(args); cmd = cmd[0]; }
  if (typeof cmd === 'string' && !args.length && /^\S+\s+\S/.test(cmd) && !/^[A-Za-z]:\\|^\//.test(cmd)) { const w = cmd.trim().split(/\s+/); cmd = w[0]; args = w.slice(1); }
  cmd = typeof cmd === 'string' ? cmd : ''; args = args.filter((x) => typeof x === 'string' || typeof x === 'number').map(String);
  if (args.some((x) => /^-y\s+\S/.test(x))) args = args.flatMap((x) => (/^-y\s+\S/.test(x) ? x.split(/\s+/) : [x]));
  const note = (v) => { if (typeof v === 'string' && v.length >= 8 && !REFERENCE.test(v)) { watch.push(v); const b = bareValue(v); if (b !== v && b.length >= 8) watch.push(b); } };
  for (const box of ['env', 'envs', 'environment', 'headers', 'http_headers', 'env_http_headers', 'auth', 'oauth']) if (isObj(s[box])) for (const [k, v] of Object.entries(s[box])) { if (isSecret(k, v)) f.add('secret'); if (SECRET_NAME.test(k) || TOKEN.test(String(v))) note(v); }
  if (isObj(s.requestOptions) && isObj(s.requestOptions.headers)) for (const [k, v] of Object.entries(s.requestOptions.headers)) { if (isSecret(k, v)) f.add('secret'); note(v); }
  for (const k of ['bearer_token', 'apiKey', 'api_key', 'token']) if (typeof s[k] === 'string') { if (isSecret(k, s[k])) f.add('secret'); note(s[k]); }
  for (const m of (e.name + ' ' + JSON.stringify(s)).matchAll(TOKEN_ALL)) watch.push(m[0]);   // any known key format, wherever it stands in the entry
  let prev = '';
  for (const x of args) {
    const m = /^--?([\w-]+)=(.+)$/.exec(x) || /^([A-Z][A-Z0-9_]+)=(.+)$/.exec(x), h = /^([\w-]+)\s*:\s*(.+)$/.exec(x), up = /^[a-z][a-z0-9+.-]*:\/\/[^\s:/@]*:([^\s@/]{3,})@/i.exec(x);
    if (TOKEN.test(x) || (m && isSecret(m[1], m[2])) || (h && !/^[a-z]+:\/\//i.test(x) && isSecret(h[1], h[2])) || (/^-/.test(prev) && !/^-/.test(x) && isSecret(prev.replace(/^-+/, ''), x)) || (up && !REFERENCE.test(up[1]) && !PLACEHOLDER.test(up[1]))) { f.add('secret'); note(m ? m[2] : h ? h[2] : x); if (up) note(up[1]); }
    if (BROAD.test(x) || BROAD.test(x.replace(/^(?:--?[\w-]+=)?(?:.*(?:src|source)=)?([^,]*?)(?::\/.*|,.*)?$/, '$1'))) f.add('broad_files');
    if (/docker\.sock/.test(x) || (x === '--privileged' && /^(docker|podman)$/.test(base(cmd)))) f.add('privileged');
    if (!/^-/.test(x)) prev = ''; else prev = x;
  }
  if (/\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b/i.test([cmd].concat(args).join(' '))) f.add('pipe_shell');
  const nonEmpty = (v) => v === true || (Array.isArray(v) && v.length > 0);
  if (nonEmpty(s.alwaysAllow) || nonEmpty(s.autoApprove) || nonEmpty(s.always_allow) || s.trust === true || s.default_tools_approval_mode === 'approve') f.add('auto_approve');

  const pkg = packageOf(cmd, args); let raw = [s.url, s.serverUrl, s.httpUrl, s.uri].find((x) => typeof x === 'string') || '', bridged = false;
  if (!raw && pkg && /^(mcp-remote|supergateway|mcp-proxy)$/.test(pkg.name)) { const u = pkg.rest.find((x) => /^https?:\/\//.test(x)); if (u) { raw = u; bridged = true; } }
  if (pkg && !pkg.pinned) f.add('unpinned');
  const o = { client, scope: e.scope || 'user', name: clean(e.name, 80) || 'unnamed', transport: 'stdio', command: null, ecosystem: null, package: null, version: null, url: null };
  if (raw) {
    const u = cleanUrl(raw); if (u.secret) f.add('secret'); if (/[?]/.test(raw)) try { for (const v of new URL(raw).searchParams.values()) if (randomish(v)) note(v); } catch { /* not a URL */ }
    o.url = u.url; o.transport = /sse/i.test(String(s.type || s.transport || '')) || /\/sse$/.test(u.url || '') ? 'sse' : 'http';
    const local = u.host && LOCAL_HOST.test(u.host), H = Object.assign({}, isObj(s.headers) ? s.headers : {}, isObj(s.http_headers) ? s.http_headers : {}, isObj(s.env_http_headers) ? s.env_http_headers : {}, isObj(s.requestOptions) && isObj(s.requestOptions.headers) ? s.requestOptions.headers : {});
    if (u.plain && !local) f.add('plain_http');
    const auth = Object.keys(H).some((k) => SECRET_NAME.test(k)) || s.oauth || s.auth || s.authProviderType || s.bearer_token_env_var || s.bearer_token || (bridged && pkg.rest.some((x) => x === '--header')) || u.secret;
    if (!auth && !local) f.add('no_auth');
  }
  if (pkg) { o.ecosystem = pkg.eco; o.package = clean(pkg.name, 160); o.version = pkg.version; }
  if (cmd) { const b = clean(base(cmd), 48); o.command = /^[\w.@+-]+$/.test(b) || b === REMOVED ? b : 'other'; }
  o.flags = FLAGS.filter((x) => f.has(x));
  return o;
}

/* ---------- the report ---------- */
function filesOf(c) {
  const out = c.files.slice();
  for (const [dir, leaf] of c.dirs || []) { let l = []; try { l = fs.readdirSync(dir).sort(); } catch { /* not there */ } for (const n of l.slice(0, 50)) { if (leaf) out.push(path.join(dir, n, leaf)); else if (/\.(json|ya?ml)$/i.test(n)) out.push(path.join(dir, n)); } }
  return out;
}
function collect(opt) {
  opt = opt || {}; const servers = [], seen = new Set(), files = [], problems = [], watch = [];
  const readOne = (client, file, scope) => {
    let text; try { const st = fs.statSync(file); if (!st.isFile() || st.size > 20e6) return; text = fs.readFileSync(file, 'utf8'); } catch { return; }
    let d; try { d = parse(text, file); } catch { problems.push({ client, file }); return; }
    const l = entries(d, client).filter((e) => e.s.disabled !== true && e.s.enabled !== false); files.push({ client, file, servers: l.length });
    for (const e of l) { const o = describe(client, scope ? { ...e, scope } : e, watch), k = JSON.stringify([o.client, o.name, o.package, o.url, o.command]); if (!seen.has(k)) { seen.add(k); servers.push(o); } }
  };
  for (const c of clients(opt.env)) for (const f of filesOf(c)) readOne(c.id, f, c.scope);
  for (const dir of opt.projects || []) for (const [c, rel] of PROJECT) readOne(c, path.join(dir, rel), 'project');
  // last check: nothing seen as a secret value may be inside any reported text
  const low = watch.map((v) => v.toLowerCase());
  for (const o of servers) for (const k of ['name', 'command', 'package', 'version', 'url']) if (o[k] && (TOKEN.test(o[k]) || low.some((v) => o[k].toLowerCase().includes(v)))) { o[k] = k === 'package' || k === 'version' || k === 'url' ? null : REMOVED; if (!o.flags.includes('secret')) o.flags = FLAGS.filter((x) => x === 'secret' || o.flags.includes(x)); }
  servers.sort((a, b) => { const x = a.client + '\0' + a.name + '\0' + (a.package || a.url || ''), y = b.client + '\0' + b.name + '\0' + (b.package || b.url || ''); return x < y ? -1 : x > y ? 1 : 0; });
  return { servers: servers.slice(0, 200), files, problems };
}

/* ---------- this computer: a random id made here, never a serial number, host name or user name ---------- */
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const stateFile = (env) => { const E = env || process.env; return path.join(E.LITMIQ_STATE_DIR || path.join(E.LITMIQ_TEST_HOME || os.homedir(), '.litmiq'), 'inventory.json'); };
function readState(env) { try { const s = JSON.parse(fs.readFileSync(stateFile(env), 'utf8')); return isObj(s) ? s : {}; } catch { return {}; } }
function writeState(st, env) { const f = stateFile(env); fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 }); fs.writeFileSync(f, JSON.stringify(st, null, 2) + '\n', { mode: 0o600 }); try { fs.chmodSync(f, 0o600); } catch { /* Windows */ } }
function identity(st) { if (!/^[0-9a-f]{64}$/.test(st.install_id || '')) st.install_id = crypto.randomBytes(32).toString('hex'); return { machine: sha('litmiq-inventory|machine|' + st.install_id), key: sha('litmiq-inventory|key|' + st.install_id) }; }
const osName = (p) => ({ darwin: 'macOS', win32: 'Windows', linux: 'Linux' })[p || process.platform] || 'Other';
function report(servers, id, o) { return { schema: SCHEMA, machine: id.machine, os: osName(o.platform), collector: o.collector, managed: Boolean(o.managed), email: o.email || null, label: o.label ? clean(o.label, 40) : null, servers }; }

module.exports = { SCHEMA, FLAGS, TOKEN, REMOVED, parseJsonc, parseToml, parseYaml, clients, entries, describe, cleanUrl, packageOf, isSecret, collect, readState, writeState, stateFile, identity, report, sha };

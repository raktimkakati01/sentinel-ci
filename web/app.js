'use strict';
/* Sentinel CI dashboard — vanilla JS, DOM-built (no innerHTML => no XSS sink), strict-CSP friendly. */

// ---------- tiny DOM helper ----------
const SVGNS = 'http://www.w3.org/2000/svg';
function h(tag, attrs, ...kids) {
  const svg = ['svg', 'path', 'circle', 'rect', 'line', 'polyline', 'g', 'text', 'polygon', 'defs', 'linearGradient', 'stop'].includes(tag);
  const e = svg ? document.createElementNS(SVGNS, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.setAttribute('class', v);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(9)) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(String(k)));
  return e;
}
const $ = (s, r = document) => r.querySelector(s);
const SEV = ['critical', 'high', 'medium', 'low', 'info'];
const SEVC = { critical: '#ff4d6d', high: '#ff8a3d', medium: '#f5c542', low: '#5aa9ff', info: '#8892a0' };
const ICON = {
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  flow: 'M6 3v6m0 0a3 3 0 1 0 0 6 3 3 0 0 0 0-6zm12 12v-6m0 0a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 15c0 3 3 3 6 3h3',
  play: 'M7 4l13 8-13 8z', bug: 'M8 8h8v8a4 4 0 0 1-8 0zM9 4l1.5 2M15 4l-1.5 2M4 12h4M16 12h4M5 19l3-2M19 19l-3-2',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 4-6 8-6s8 2 8 6',
  key: 'M14 10a4 4 0 1 1-3.5 6L4 22v-3H2v-2h3l5.5-5.5A4 4 0 0 1 14 10z', shield: 'M12 2 4 5v6c0 5 3.5 9 8 11 4.5-2 8-6 8-11V5z',
};
const icon = (d) => h('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }, h('path', { d }));

// ---------- API ----------
let TOKEN = '';
let ME = { username: '', role: 'viewer' };
const RANK = { viewer: 0, developer: 1, admin: 2 };
const can = (role) => RANK[ME.role] >= RANK[role];
(function initToken() {
  const m = location.hash.match(/token=([A-Za-z0-9]+)/);
  if (m) { TOKEN = m[1]; localStorage.setItem('sentinel_token', TOKEN); history.replaceState(null, '', location.pathname + '#/'); }
  else TOKEN = localStorage.getItem('sentinel_token') || '';
})();
async function api(path, opts = {}) {
  const r = await fetch('/api' + path, { ...opts, headers: { Authorization: 'Bearer ' + TOKEN, 'Content-Type': 'application/json', ...(opts.headers || {}) } });
  if (r.status === 401) { localStorage.removeItem('sentinel_token'); TOKEN = ''; showLogin('Session expired — please sign in again.'); throw new Error('unauthorized'); }
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || r.statusText);
  return data;
}
async function download(path, filename) {
  const r = await fetch('/api' + path, { headers: { Authorization: 'Bearer ' + TOKEN } });
  if (!r.ok) { toast('Download failed: ' + r.statusText); return; }
  const a = h('a', { href: URL.createObjectURL(await r.blob()), download: filename });
  a.click();
}
const fmtBytes = (n) => n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KiB' : (n / 1048576).toFixed(1) + ' MiB';
const post = (p, body) => api(p, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });

// ---------- helpers ----------
const fmtDur = (a, b) => { if (!a) return '—'; const s = ((b ? new Date(b) : new Date()) - new Date(a)) / 1000; return s < 60 ? s.toFixed(1) + 's' : Math.floor(s / 60) + 'm ' + Math.round(s % 60) + 's'; };
const ago = (t) => { if (!t) return '—'; const s = (Date.now() - new Date(t)) / 1000; if (s < 5) return 'just now'; if (s < 60) return Math.floor(s) + 's ago'; if (s < 3600) return Math.floor(s / 60) + 'm ago'; if (s < 86400) return Math.floor(s / 3600) + 'h ago'; return Math.floor(s / 86400) + 'd ago'; };
const pill = (s) => h('span', { class: 'pill s-' + s }, h('i'), s);
const sevPill = (s) => h('span', { class: 'pill sev-' + s }, s);
function toast(msg) { const t = h('div', { class: 'toast' }, msg); document.body.append(t); setTimeout(() => t.remove(), 2600); }
const stripAnsi = (s) => s.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '');
function riskColor(r) { return r >= 60 ? '#ff4d6d' : r >= 25 ? '#f5c542' : '#3ddc97'; }

function gauge(risk) {
  const R = 36, C = 2 * Math.PI * R, off = C * (1 - Math.min(risk, 100) / 100);
  return h('div', { class: 'gauge' },
    h('svg', { viewBox: '0 0 86 86', width: 86, height: 86 },
      h('circle', { cx: 43, cy: 43, r: R, fill: 'none', stroke: '#222a34', 'stroke-width': 8 }),
      h('circle', { cx: 43, cy: 43, r: R, fill: 'none', stroke: riskColor(risk), 'stroke-width': 8, 'stroke-linecap': 'round', 'stroke-dasharray': C, 'stroke-dashoffset': off, transform: 'rotate(-90 43 43)' })),
    h('b', { style: 'color:' + riskColor(risk) }, risk));
}

// ---------- charts ----------
function trendChart(trend) {
  const W = 640, H = 190, P = 28;
  if (!trend.length) return h('div', { class: 'empty' }, 'No finished runs yet — trigger a pipeline.');
  const n = trend.length, bw = Math.min(26, (W - P * 2) / n - 4);
  const x = (i) => P + (i + 0.5) * ((W - P * 2) / n);
  const y = (v) => H - P - (v / 100) * (H - P * 2);
  const g = h('svg', { viewBox: `0 0 ${W} ${H}`, width: '100%', style: 'display:block' });
  for (const t of [0, 25, 50, 75, 100]) {
    g.append(h('line', { x1: P, x2: W - P, y1: y(t), y2: y(t), stroke: '#1c232c', 'stroke-width': 1 }));
    g.append(h('text', { x: 2, y: y(t) + 4, fill: '#566170', 'font-size': 10 }, t));
  }
  trend.forEach((t, i) => {
    const r = h('rect', { x: x(i) - bw / 2, y: y(Math.max(t.risk, 1.5)), width: bw, height: H - P - y(Math.max(t.risk, 1.5)), rx: 3, fill: riskColor(t.risk), opacity: t.status === 'failed' ? 1 : 0.65 });
    r.append(h('title', {}, `#${t.number} ${t.pipeline}\nrisk ${t.risk} · ${t.status}`));
    g.append(r);
  });
  return g;
}
function donut(sev) {
  const total = SEV.reduce((a, s) => a + (sev[s] || 0), 0);
  const R = 52, C = 2 * Math.PI * R;
  const svg = h('svg', { viewBox: '0 0 140 140', width: 140, height: 140 });
  svg.append(h('circle', { cx: 70, cy: 70, r: R, fill: 'none', stroke: '#1a2028', 'stroke-width': 18 }));
  let off = 0;
  for (const s of SEV) {
    const v = sev[s] || 0; if (!v) continue;
    const len = (v / total) * C;
    const c = h('circle', { cx: 70, cy: 70, r: R, fill: 'none', stroke: SEVC[s], 'stroke-width': 18, 'stroke-dasharray': `${len} ${C - len}`, 'stroke-dashoffset': -off, transform: 'rotate(-90 70 70)' });
    c.append(h('title', {}, `${s}: ${v}`)); svg.append(c); off += len;
  }
  svg.append(h('text', { x: 70, y: 68, 'text-anchor': 'middle', fill: '#d9e0e8', 'font-size': 26, 'font-weight': 700 }, total));
  svg.append(h('text', { x: 70, y: 86, 'text-anchor': 'middle', fill: '#7d8896', 'font-size': 10 }, 'FINDINGS'));
  return svg;
}

// ---------- layout ----------
const app = $('#app');
const NAV = [['#/', 'Overview', 'grid'], ['#/pipelines', 'Pipelines', 'flow'], ['#/runs', 'Runs', 'play'], ['#/findings', 'Findings', 'bug'], ['#/secrets', 'Secrets', 'key'], ['#/users', 'Users', 'user', 'admin'], ['#/audit', 'Audit log', 'shield', 'admin']];
let cleanup = null;
function shell(active, ...content) {
  app.replaceChildren(h('div', { class: 'shell' },
    h('aside', {},
      h('div', { class: 'logo' }, h('svg', { viewBox: '0 0 32 32' }, h('path', { d: 'M16 2 4 7v8c0 8 5 13 12 15 7-2 12-7 12-15V7z', fill: '#b8f35a' }), h('path', { d: 'm10.5 16 4 4 7-8', fill: 'none', stroke: '#0b1200', 'stroke-width': 3, 'stroke-linecap': 'round', 'stroke-linejoin': 'round' })), h('div', {}, 'Sentinel CI', h('small', {}, 'DevSecOps engine'))),
      h('nav', {}, NAV.filter((n) => !n[3] || can(n[3])).map(([href, label, ic]) => h('a', { href, class: active === href ? 'on' : '' }, icon(ICON[ic]), h('span', { class: 'lbl' }, label)))),
      h('div', { class: 'side-foot' }, h('div', {}, h('span', { class: 'dot' }), 'engine online'), h('div', {}, h('b', { style: 'color:var(--text)' }, ME.username || 'user'), ' · ', ME.role), h('a', { href: '#', onclick: (e) => { e.preventDefault(); changePassword(); } }, 'change password'), h('a', { href: '#', onclick: async (e) => { e.preventDefault(); try { await post('/auth/logout'); } catch {} localStorage.removeItem('sentinel_token'); TOKEN = ''; ME = { username: '', role: 'viewer' }; showLogin(); } }, 'sign out'))),
    h('main', {}, ...content)));
}
function showLogin(msg) {
  if (cleanup) cleanup(); cleanup = null;
  const user = h('input', { type: 'text', placeholder: 'username', autofocus: true, autocomplete: 'username' });
  const pass = h('input', { type: 'password', placeholder: 'password', autocomplete: 'current-password' });
  const tok = h('input', { type: 'password', placeholder: 'API token' });
  const err = h('div', { class: 'note err', style: msg ? '' : 'display:none' }, msg || '');
  const fail = (m) => { err.textContent = m; err.style.display = ''; };
  const goUser = async () => {
    try {
      const r = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user.value.trim(), password: pass.value }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) return fail(d.error || 'sign-in failed');
      TOKEN = d.token; localStorage.setItem('sentinel_token', TOKEN); location.hash = '#/'; route();
    } catch (e) { fail(e.message); }
  };
  const goTok = () => { TOKEN = tok.value.trim(); localStorage.setItem('sentinel_token', TOKEN); route(); };
  for (const i of [user, pass]) i.addEventListener('keydown', (e) => e.key === 'Enter' && goUser());
  tok.addEventListener('keydown', (e) => e.key === 'Enter' && goTok());
  const tokBox = h('div', { style: 'display:none;margin-top:12px' }, tok, h('p', {}, h('button', { class: 'btn', onclick: goTok }, 'Use token')));
  app.replaceChildren(h('div', { class: 'card login' }, h('h1', {}, h('svg', { viewBox: '0 0 32 32', width: 28, height: 28 }, h('path', { d: 'M16 2 4 7v8c0 8 5 13 12 15 7-2 12-7 12-15V7z', fill: '#b8f35a' })), 'Sentinel CI'),
    h('p', { class: 'sub' }, 'Sign in to continue.'), user, h('div', { style: 'height:8px' }), pass, err,
    h('p', {}, h('button', { class: 'btn primary', onclick: goUser }, 'Sign in')),
    h('p', { class: 'dim', style: 'font-size:12.5px' }, 'Admin bootstrap? ', h('a', { href: '#', class: 'hl', onclick: (e) => { e.preventDefault(); tokBox.style.display = ''; } }, 'use the API token printed at startup')), tokBox));
}

function changePassword() {
  const cur = h('input', { type: 'password', placeholder: 'current password' }), nw = h('input', { type: 'password', placeholder: 'new password (10+ characters)' }), msg = h('div');
  const bg = h('div', { class: 'modal-bg', onmousedown: (e) => e.target === bg && bg.remove() }, h('div', { class: 'modal', style: 'width:min(440px,100%)' },
    h('header', {}, 'Change password', h('button', { class: 'btn', onclick: () => bg.remove() }, '✕')),
    h('div', { class: 'body' }, cur, h('div', { style: 'height:8px' }), nw, msg),
    h('footer', {}, h('button', { class: 'btn primary', onclick: async () => { try { await post('/auth/password', { current: cur.value, new: nw.value }); bg.remove(); toast('Password changed — please sign in again'); localStorage.removeItem('sentinel_token'); TOKEN = ''; showLogin(); } catch (e) { msg.replaceChildren(h('div', { class: 'note err' }, e.message)); } } }, 'Change'))));
  document.body.append(bg);
}

// ---------- pages ----------
async function pageOverview() {
  const [stats, runs] = await Promise.all([api('/stats'), api('/runs?limit=8')]);
  const sev = stats.severity || {};
  shell('#/',
    h('div', { class: 'spread' }, h('div', {}, h('h1', {}, 'Security posture'), h('p', { class: 'sub' }, 'Every run is scanned, scored, gated and cryptographically attested.'))),
    h('div', { class: 'grid g4' },
      kpi('Runs', stats.runs, `${stats.pipelines} pipelines`),
      kpi('Pass rate', stats.pass_rate + '%', `${stats.success} passed · ${stats.failed} failed`),
      kpi('Avg duration', stats.avg_duration_secs + 's', 'per finished run'),
      kpi('Active', stats.active, 'queued or running')),
    h('div', { class: 'grid g2', style: 'margin-top:14px' },
      h('div', { class: 'card' }, h('h3', {}, 'Risk score per run (0–100)'), trendChart(stats.trend)),
      h('div', { class: 'card' }, h('h3', {}, 'Open findings · latest run per pipeline'),
        h('div', { class: 'row', style: 'gap:22px' }, donut(sev),
          h('div', { class: 'legend', style: 'flex-direction:column;margin:0' }, SEV.map((s) => h('div', {}, h('i', { style: 'background:' + SEVC[s] }), `${s} `, h('b', {}, sev[s] || 0))))))),
    h('div', { class: 'grid', style: 'grid-template-columns:1.6fr 1fr;margin-top:14px' },
      h('div', { class: 'card' }, h('h3', {}, 'Recent runs'), runsTable(runs)),
      h('div', { class: 'card' }, h('h3', {}, 'Top rules triggered'),
        stats.top_rules.length ? h('table', {}, h('tbody', {}, stats.top_rules.map((r) => h('tr', {}, h('td', { class: 'mono' }, r.rule), h('td', { class: 'muted', style: 'font-size:12.5px' }, r.title), h('td', { style: 'text-align:right' }, h('b', {}, r.count)))))) : h('div', { class: 'empty' }, 'Nothing triggered 🎉'))));
}
const kpi = (l, v, d) => h('div', { class: 'card kpi' }, h('div', { class: 'l' }, l), h('div', { class: 'v' }, v), h('div', { class: 'd' }, d));

function runsTable(runs) {
  if (!runs.length) return h('div', { class: 'empty' }, 'No runs yet.');
  return h('table', {}, h('thead', {}, h('tr', {}, ['Run', 'Status', 'Risk', 'Trigger', 'Duration', 'When'].map((x) => h('th', {}, x)))),
    h('tbody', {}, runs.map((r) => h('tr', { class: 'click', onclick: () => (location.hash = '#/runs/' + r.id) },
      h('td', {}, h('b', {}, r.pipeline_name), h('span', { class: 'muted' }, ' #' + r.number)),
      h('td', {}, pill(r.status)),
      h('td', {}, h('span', { class: 'mono', style: 'color:' + riskColor(r.risk) }, r.risk)),
      h('td', { class: 'muted' }, r.trigger), h('td', { class: 'mono muted' }, fmtDur(r.started_at, r.finished_at)), h('td', { class: 'muted' }, ago(r.created_at))))));
}

async function pageRuns() {
  const runs = await api('/runs?limit=100');
  shell('#/runs', h('h1', {}, 'Runs'), h('p', { class: 'sub' }, 'Everything the engine has executed.'), h('div', { class: 'card' }, runsTable(runs)));
  const t = setInterval(async () => { if (location.hash === '#/runs') { const r = await api('/runs?limit=100').catch(() => null); if (r) $('.card').replaceChildren(runsTable(r)); } }, 3000);
  cleanup = () => clearInterval(t);
}

const STARTER = `name: my-service
on: { manual: true, webhook: true }
source: ./tests/fixtures/vuln-app     # directory copied into each run's workspace
policy: { fail_on: high, max_secrets: 0 }
stages:
  - name: build
    jobs:
      - name: compile
        steps:
          - run: echo "building..." && sleep 1
  - name: security
    jobs:
      - name: scans
        steps:
          - scan: secrets
          - scan: sast
          - scan: deps
          - scan: iac
          - scan: pipeline
          - scan: sbom
  - name: gate
    jobs:
      - name: policy
        steps: [ { gate: policy } ]
`;

async function pagePipelines() {
  const ps = await api('/pipelines');
  const cards = ps.map((p) => h('div', { class: 'card pcard' },
    h('div', { class: 'spread', style: 'margin:0' }, h('div', {}, h('h2', { style: 'margin:0;font-size:17px' }, p.name), h('div', { class: 'dim mono', style: 'font-size:12px' }, p.id)), p.last_run ? pill(p.last_run.status) : pill('pending')),
    h('div', { class: 'chips' }, (p.stages || []).map((s) => h('span', {}, s.name + ' ×' + s.jobs)), p.triggers && p.triggers.webhook ? h('span', {}, 'webhook') : null, p.triggers && p.triggers.interval_secs ? h('span', {}, 'every ' + p.triggers.interval_secs + 's') : null),
    p.policy ? h('div', { class: 'muted', style: 'font-size:12.5px' }, `Gate: fail on ≥ ${p.policy.fail_on}`, p.policy.max_secrets != null ? ` · max secrets ${p.policy.max_secrets}` : '', p.policy.max_risk != null ? ` · max risk ${p.policy.max_risk}` : '') : null,
    p.last_run ? h('div', { class: 'muted', style: 'font-size:12.5px' }, 'Last: ', h('a', { class: 'hl', href: '#/runs/' + p.last_run.id }, '#' + p.last_run.number), ` · risk ${p.last_run.risk} · ${ago(p.last_run.created_at)}`) : h('div', { class: 'dim', style: 'font-size:12.5px' }, 'Never run'),
    h('div', { class: 'row' },
      can('developer') ? h('button', { class: 'btn primary', onclick: async (e) => { e.target.disabled = true; try { const r = await post('/pipelines/' + p.id + '/run'); location.hash = '#/runs/' + r.id; } catch (er) { toast(er.message); e.target.disabled = false; } } }, '▶ Run') : null,
      can('admin') ? h('button', { class: 'btn', onclick: () => editor(p.yaml) }, 'Edit YAML') : h('button', { class: 'btn', onclick: () => editor(p.yaml, true) }, 'View YAML'),
      can('admin') && p.hook_token ? h('button', { class: 'btn', title: 'Copy webhook URL', onclick: () => { navigator.clipboard && navigator.clipboard.writeText(location.origin + '/api/hooks/' + p.hook_token); toast('Webhook URL copied'); } }, '⛓ Hook') : null,
      can('admin') ? h('button', { class: 'btn danger', onclick: async () => { if (confirm('Delete pipeline ' + p.name + '?')) { await api('/pipelines/' + p.id, { method: 'DELETE' }); pagePipelines(); } } }, 'Delete') : null)));
  shell('#/pipelines',
    h('div', { class: 'spread' }, h('div', {}, h('h1', {}, 'Pipelines'), h('p', { class: 'sub' }, 'YAML-defined stages → jobs → steps, with built-in security scanners and gates.')), can('admin') ? h('button', { class: 'btn primary', onclick: () => editor(STARTER) }, '+ New pipeline') : null),
    ps.length ? h('div', { class: 'grid g3' }, cards) : h('div', { class: 'card empty' }, 'No pipelines yet. Create one to get started.'));
}

function editor(yaml, readonly) {
  const ta = h('textarea', { spellcheck: false, readonly: !!readonly }); ta.value = yaml;
  const msg = h('div');
  const bg = h('div', { class: 'modal-bg', onmousedown: (e) => e.target === bg && bg.remove() },
    h('div', { class: 'modal' }, h('header', {}, 'Pipeline definition', h('button', { class: 'btn', onclick: () => bg.remove() }, '✕')),
      h('div', { class: 'body' }, ta, msg),
      readonly ? null : h('footer', {},
        h('button', { class: 'btn', onclick: async () => { const r = await post('/pipelines/validate', { yaml: ta.value }); msg.replaceChildren(r.valid ? h('div', { class: 'note ok' }, `✓ valid — ${r.name}, ${r.stages} stage(s)`, r.lint.length ? h('div', {}, r.lint.map((l) => h('div', { class: 'note warn' }, `⚠ ${l.rule}: ${l.title} (line ${l.line})`))) : null) : h('div', { class: 'note err' }, r.error)); } }, 'Validate'),
        h('button', { class: 'btn primary', onclick: async () => { try { await post('/pipelines', { yaml: ta.value }); bg.remove(); toast('Pipeline saved'); pagePipelines(); } catch (e) { msg.replaceChildren(h('div', { class: 'note err' }, e.message)); } } }, 'Save'))));
  document.body.append(bg);
}

function findingCard(f) {
  return h('div', { class: 'finding' },
    h('div', { class: 'top' }, sevPill(f.severity), h('span', { class: 'ti' }, f.title), h('span', { class: 'pill s-pending mono' }, f.rule_id), h('span', { class: 'dim', style: 'font-size:12px' }, f.scanner + ' · ' + Math.round(f.confidence * 100) + '% conf')),
    h('div', { class: 'loc' }, f.file + ':' + f.line), f.evidence ? h('pre', {}, f.evidence) : null, h('div', { class: 'fix' }, '↳ ', f.remediation));
}
function findingsView(findings) {
  let sev = 'all', sc = 'all';
  const list = h('div');
  const bar = h('div', { class: 'filters' });
  const scanners = [...new Set(findings.map((f) => f.scanner))];
  const draw = () => {
    const rows = findings.filter((f) => (sev === 'all' || f.severity === sev) && (sc === 'all' || f.scanner === sc));
    list.replaceChildren(...(rows.length ? rows.map(findingCard) : [h('div', { class: 'empty' }, findings.length ? 'No findings match these filters.' : '✓ No findings.')]));
    bar.replaceChildren(...['all', ...SEV].map((s) => h('button', { class: 'chip' + (sev === s ? ' on' : ''), onclick: () => { sev = s; draw(); } }, s + (s === 'all' ? ` ${findings.length}` : ` ${findings.filter((f) => f.severity === s).length}`))), h('span', { class: 'dim' }, '|'), ...['all', ...scanners].map((s) => h('button', { class: 'chip' + (sc === s ? ' on' : ''), onclick: () => { sc = s; draw(); } }, s)));
  };
  draw();
  return h('div', {}, bar, list);
}

async function pageFindings() {
  const runs = (await api('/runs?limit=200')).filter((r) => r.status === 'success' || r.status === 'failed');
  const sel = h('select', { class: 'btn' }, runs.map((r) => h('option', { value: r.id }, `${r.pipeline_name} #${r.number} — risk ${r.risk}`)));
  const box = h('div');
  const load = async () => { box.replaceChildren(findingsView(await api('/runs/' + sel.value + '/findings'))); };
  sel.addEventListener('change', load);
  shell('#/findings', h('div', { class: 'spread' }, h('div', {}, h('h1', {}, 'Findings explorer'), h('p', { class: 'sub' }, 'Every issue found by the native scanners, with remediation.')), runs.length ? sel : null), runs.length ? box : h('div', { class: 'card empty' }, 'No finished runs yet.'));
  if (runs.length) load();
}

async function pageSecrets() {
  const ss = await api('/secrets');
  const name = h('input', { type: 'text', placeholder: 'NAME (e.g. DEPLOY_TOKEN)' }), val = h('input', { type: 'password', placeholder: 'value' });
  shell('#/secrets', h('h1', {}, 'Secrets'), h('p', { class: 'sub' }, 'Injected into steps as environment variables. Values are masked in every log line and never returned by the API.'),
    !can('admin') ? h('div', { class: 'note warn' }, 'Only admins can add or remove secrets.') : h('div', { class: 'card', style: 'margin-bottom:14px' }, h('div', { class: 'row' }, name, val, h('button', { class: 'btn primary', onclick: async () => { try { await api('/secrets/' + encodeURIComponent(name.value), { method: 'PUT', body: JSON.stringify({ value: val.value }) }); toast('Secret saved'); pageSecrets(); } catch (e) { toast(e.message); } } }, 'Save'))),
    h('div', { class: 'card' }, ss.length ? h('table', {}, h('tbody', {}, ss.map((s) => h('tr', {}, h('td', { class: 'mono' }, s.name), h('td', { class: 'muted' }, '••••••••'), h('td', { class: 'muted' }, ago(s.created_at)), h('td', { style: 'text-align:right' }, can('admin') ? h('button', { class: 'btn danger', onclick: async () => { await api('/secrets/' + s.name, { method: 'DELETE' }); pageSecrets(); } }, 'Delete') : null))))) : h('div', { class: 'empty' }, 'No secrets stored.')));
}

async function pageUsers() {
  const users = await api('/users');
  const name = h('input', { type: 'text', placeholder: 'username' }), pw = h('input', { type: 'password', placeholder: 'password (10+ chars)' });
  const role = h('select', { class: 'btn' }, ['viewer', 'developer', 'admin'].map((r) => h('option', { value: r }, r)));
  const act = async (fn) => { try { await fn(); pageUsers(); } catch (e) { toast(e.message); } };
  shell('#/users', h('h1', {}, 'Users & roles'), h('p', { class: 'sub' }, 'viewer: read-only · developer: + run & cancel · admin: everything (pipelines, secrets, users).'),
    h('div', { class: 'card', style: 'margin-bottom:14px' }, h('div', { class: 'row' }, name, pw, role, h('button', { class: 'btn primary', onclick: () => act(() => post('/users', { username: name.value.trim(), password: pw.value, role: role.value })) }, 'Add user'))),
    h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'Status', 'Created', ''].map((x) => h('th', {}, x)))), h('tbody', {}, users.map((u) => h('tr', {},
      h('td', { class: 'mono' }, u.username),
      h('td', {}, h('select', { class: 'btn', onchange: (e) => act(() => api('/users/' + u.username, { method: 'PATCH', body: JSON.stringify({ role: e.target.value }) })) }, ['viewer', 'developer', 'admin'].map((r) => h('option', { value: r, selected: r === u.role }, r)))),
      h('td', {}, h('span', { class: 'pill ' + (u.disabled ? 's-cancelled' : 's-success') }, h('i'), u.disabled ? 'disabled' : 'active')), h('td', { class: 'muted' }, ago(u.created_at)),
      h('td', { style: 'text-align:right;white-space:nowrap' },
        h('button', { class: 'btn', onclick: () => { const p = prompt('New password for ' + u.username + ' (10+ chars):'); if (p) act(() => api('/users/' + u.username, { method: 'PATCH', body: JSON.stringify({ password: p }) })); } }, 'Reset password'), ' ',
        h('button', { class: 'btn', onclick: () => act(() => api('/users/' + u.username, { method: 'PATCH', body: JSON.stringify({ disabled: !u.disabled }) })) }, u.disabled ? 'Enable' : 'Disable'), ' ',
        h('button', { class: 'btn danger', onclick: () => { if (confirm('Delete ' + u.username + '?')) act(() => api('/users/' + u.username, { method: 'DELETE' })); } }, 'Delete'))))))));
}

async function pageAudit() {
  const log = await api('/audit?limit=300');
  shell('#/audit', h('h1', {}, 'Audit log'), h('p', { class: 'sub' }, 'Who did what, newest first. Secret values are never recorded.'),
    h('div', { class: 'card' }, log.length ? h('table', {}, h('thead', {}, h('tr', {}, ['When', 'Actor', 'Action', 'Target'].map((x) => h('th', {}, x)))), h('tbody', {}, log.map((e) => h('tr', {}, h('td', { class: 'muted mono' }, new Date(e.ts).toLocaleString()), h('td', {}, h('b', {}, e.actor)), h('td', {}, h('span', { class: 'pill ' + (e.action.includes('failed') ? 's-failed' : 's-queued') + ' mono' }, e.action)), h('td', { class: 'mono muted' }, e.target))))) : h('div', { class: 'empty' }, 'No events yet.')));
}

// ---------- run detail ----------
async function pageRun(id) {
  let run = await api('/runs/' + id);
  let selStep = null, tab = 'logs', follow = true;
  const lines = []; // {seq, step_id, stream, line}
  let findings = null, sbom, att, verifyRes, approvals = [], triage = [], artifacts = [];
  const body = h('div'), head = h('div'), graph = h('div'), tabsEl = h('div', { class: 'tabs' });
  const termEl = h('div', { class: 'term' });
  let stepNames = {};

  const drawHead = () => {
    const v = run.verdict;
    head.replaceChildren(
      h('div', { class: 'spread' },
        h('div', {}, h('div', { class: 'dim', style: 'font-size:12px' }, h('a', { href: '#/runs', class: 'hl' }, 'Runs'), ' / ', run.id), h('div', { class: 'row' }, h('h1', { style: 'margin:0' }, run.pipeline_name, h('span', { class: 'muted' }, ' #' + run.number)), pill(run.status)),
          h('p', { class: 'sub', style: 'margin-top:4px' }, `${run.trigger} · started ${ago(run.started_at || run.created_at)} · ${fmtDur(run.started_at, run.finished_at)}`, run.commit ? h('span', { class: 'chips', style: 'display:inline-flex;margin-left:10px' }, h('span', {}, '⎇ ' + (run.branch || 'HEAD')), h('span', { title: run.commit }, run.commit.slice(0, 8))) : null)),
        h('div', { class: 'row' }, !can('developer') ? null : run.status === 'running' || run.status === 'queued' ? h('button', { class: 'btn danger', onclick: () => post('/runs/' + id + '/cancel') }, '■ Cancel') : h('button', { class: 'btn', onclick: async () => { const r = await post('/pipelines/' + run.pipeline_id + '/run'); location.hash = '#/runs/' + r.id; } }, '↻ Re-run'))),
      ...approvals.map((a) => h('div', { class: 'note warn', style: 'margin-top:14px;display:flex;justify-content:space-between;align-items:center;gap:12px' },
        h('span', {}, '⏸ Waiting for approval: ', h('b', {}, a.message)),
        can('developer') ? h('span', { class: 'row' }, h('button', { class: 'btn primary', onclick: async () => { await post('/approvals/' + a.step_id + '/approve'); toast('Approved'); } }, '✓ Approve'), h('button', { class: 'btn danger', onclick: async () => { await post('/approvals/' + a.step_id + '/reject'); toast('Rejected'); } }, '✗ Reject')) : h('span', { class: 'muted' }, 'needs a developer or admin'))),
      ...triage.map((t) => h('div', { class: 'card', style: 'margin-top:14px;padding:14px 16px' },
        h('div', { class: 'muted', style: 'font-size:12px;margin-bottom:6px' }, '🔎 WHY IT FAILED — ' + t.stage + ' / ' + t.job + ' / ' + t.name),
        t.hints.length ? t.hints.map((x) => h('div', { style: 'margin-bottom:8px' }, h('b', {}, x.cause), h('span', { class: 'muted' }, ' · ' + x.confidence + ' confidence'), h('div', { class: 'mono dim', style: 'font-size:12px;margin:3px 0' }, x.evidence), h('div', {}, '→ ' + x.fix))) : h('div', { class: 'muted' }, 'No known pattern matched — see the step log.'))),
      v ? h('div', { class: 'verdict ' + (v.passed ? 'pass' : 'fail') }, gauge(v.risk),
        h('div', {}, h('h2', {}, v.passed ? '✓ Security gate passed' : '✗ Security gate failed'), h('div', { class: 'muted' }, `${v.counts.critical} critical · ${v.counts.high} high · ${v.counts.medium} medium · ${v.counts.low} low · ${v.counts.secrets} secret(s)`), v.baseline ? h('div', { class: 'muted', style: 'margin-top:4px' }, `Δ vs run ${v.baseline.run_id.slice(0, 8)}: `, h('b', { style: 'color:' + (v.baseline.new ? '#ff4d6d' : '#3ddc97') }, v.baseline.new + ' new'), ` · ${v.baseline.existing} existing · ${v.baseline.fixed} fixed`) : null, v.violations.length ? h('ul', {}, v.violations.map((x) => h('li', {}, x))) : null))
        : h('div', { class: 'verdict none' }, h('div', { class: 'muted' }, run.status === 'running' ? 'Scanning… verdict will appear when the run completes.' : 'No verdict.')));
  };
  const drawGraph = () => {
    const stages = [];
    for (const s of run.steps) { let st = stages.find((x) => x.name === s.stage); if (!st) stages.push((st = { name: s.stage, jobs: [] })); let j = st.jobs.find((x) => x.name === s.job); if (!j) st.jobs.push((j = { name: s.job, steps: [] })); j.steps.push(s); stepNames[s.id] = s.name; }
    const order = ['source', ...((run.pipeline && run.pipeline.stages) || []), 'policy'];
    stages.sort((a, b) => (order.indexOf(a.name) + 1 || 99) - (order.indexOf(b.name) + 1 || 99));
    graph.replaceChildren(h('div', { class: 'pipeline-graph' }, stages.map((st) => h('div', { class: 'stage' }, h('h4', {}, st.name), st.jobs.map((j) => h('div', { class: 'job' }, h('div', { class: 'jn' }, j.name), j.steps.map((s) => h('div', { class: 'stp ' + s.status + (selStep === s.id ? ' sel' : ''), title: s.name, onclick: () => { selStep = selStep === s.id ? null : s.id; drawGraph(); drawTerm(true); } }, h('i', { class: 'sd' }), h('span', { class: 't' }, s.name)))))))));
  };
  const lnEl = (l) => { const sn = stepNames[l.step_id]; const m = l.line.match(/^\[(CRITICAL|HIGH|MEDIUM)/); return h('div', { class: 'ln ' + l.stream + (m ? ' c-' + m[1].toLowerCase() : '') }, stripAnsi(l.line)); };
  const drawTerm = (full) => {
    if (full) { termEl.replaceChildren(...lines.filter((l) => selStep == null || l.step_id === selStep).map(lnEl)); }
    if (follow) termEl.scrollTop = termEl.scrollHeight;
  };
  termEl.addEventListener('scroll', () => { follow = termEl.scrollTop + termEl.clientHeight >= termEl.scrollHeight - 30; });
  const drawTabs = () => {
    tabsEl.replaceChildren(...[['logs', 'Logs'], ['findings', 'Findings'], ['artifacts', 'Artifacts'], ['sbom', 'SBOM'], ['att', 'Attestation']].map(([k, l]) => h('button', { class: tab === k ? 'on' : '', onclick: () => { tab = k; drawTabs(); drawBody(); } }, l, k === 'findings' && findings ? h('span', { class: 'n' }, findings.length) : null, k === 'artifacts' && artifacts.length ? h('span', { class: 'n' }, artifacts.length) : null)));
  };
  const drawBody = async () => {
    if (tab === 'logs') { body.replaceChildren(h('div', { class: 'term-head' }, h('span', {}, selStep ? 'Step: ' + (stepNames[selStep] || selStep) + ' (click again to show all)' : 'All steps'), h('span', {}, lines.length + ' lines')), termEl); drawTerm(true); }
    else if (tab === 'findings') { findings = await api('/runs/' + id + '/findings'); drawTabs(); body.replaceChildren(findingsView(findings)); }
    else if (tab === 'artifacts') {
      artifacts = await api('/runs/' + id + '/artifacts'); drawTabs();
      body.replaceChildren(artifacts.length ? h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['File', 'Size', 'SHA-256', ''].map((x) => h('th', {}, x)))), h('tbody', {}, artifacts.map((a) => h('tr', {}, h('td', { class: 'mono' }, a.path), h('td', { class: 'muted' }, fmtBytes(a.size)), h('td', { class: 'mono dim', title: a.sha256 }, a.sha256.slice(0, 16) + '…'), h('td', {}, h('button', { class: 'btn', onclick: () => download('/runs/' + id + '/artifacts/' + a.path.split('/').map(encodeURIComponent).join('/'), a.path.split('/').pop()) }, '⬇ Download'))))))) : h('div', { class: 'card empty' }, 'No artifacts. Add `artifacts: ["dist/**"]` to a step to keep build outputs.'));
    }
    else if (tab === 'sbom') {
      try { sbom = await api('/runs/' + id + '/sbom'); } catch { sbom = null; }
      if (!sbom) return body.replaceChildren(h('div', { class: 'card empty' }, 'No SBOM for this run. Add a `scan: sbom` step.'));
      const vm = {}; for (const v of sbom.vulnerabilities || []) for (const a of v.affects) (vm[a.ref] = vm[a.ref] || []).push(v);
      body.replaceChildren(h('div', { class: 'row', style: 'margin-bottom:12px;justify-content:space-between' }, h('span', { class: 'muted' }, `CycloneDX ${sbom.specVersion} · ${sbom.components.length} components · ${(sbom.vulnerabilities || []).length} vulnerabilities`), h('button', { class: 'btn', onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(sbom, null, 2)], { type: 'application/json' })), download: `sbom-${id}.cdx.json` }); a.click(); } }, '⬇ Download JSON')),
        h('div', { class: 'card' }, h('table', {}, h('thead', {}, h('tr', {}, ['Component', 'Version', 'Ecosystem', 'Source', 'Vulnerabilities'].map((x) => h('th', {}, x)))), h('tbody', {}, sbom.components.map((c) => h('tr', {}, h('td', { class: 'mono' }, c.name), h('td', { class: 'mono' }, c.version), h('td', { class: 'muted' }, c.properties[1].value), h('td', { class: 'mono dim' }, c.properties[0].value), h('td', {}, (vm[c['bom-ref']] || []).map((v) => h('span', { class: 'pill sev-' + v.ratings[0].severity, style: 'margin-right:4px', title: v.description }, v.id)))))))));
    } else {
      att = await api('/runs/' + id + '/attestation');
      const res = h('div');
      const doVerify = async () => { verifyRes = await api('/runs/' + id + '/verify'); res.replaceChildren(h('div', { class: 'note ' + (verifyRes.ok ? 'ok' : 'err') }, verifyRes.ok ? `✓ Chain intact — ${verifyRes.checked} attestations, signatures and log/finding hashes verified.` : '✗ TAMPERING DETECTED', verifyRes.errors.map((e) => h('div', {}, '• ' + e)))); };
      body.replaceChildren(h('div', { class: 'row', style: 'justify-content:space-between;margin-bottom:12px' }, h('span', { class: 'muted' }, 'Each step is hash-chained to the previous one and HMAC-signed. Verification recomputes hashes from the stored logs and findings.'), h('span', { class: 'row' }, h('button', { class: 'btn', title: 'Signed evidence you can verify offline with: sentinel verify-bundle <file>', onclick: () => download('/runs/' + id + '/bundle', 'sentinel-provenance-' + id.slice(0, 12) + '.json') }, '⬇ Provenance bundle'), h('button', { class: 'btn primary', onclick: doVerify }, '🛡 Verify integrity'))), res,
        h('div', { class: 'chain' }, att.map((a) => h('div', { class: 'link' }, h('div', { class: 'row', style: 'justify-content:space-between' }, h('b', {}, `#${a.seq} · ${a.kind === 'run' ? 'RUN' : a.subject}`), pill(a.status)), h('div', { class: 'hs' }, 'hash  ', h('span', { class: 'hl' }, a.hash)), h('div', { class: 'hs' }, 'prev  ' + a.prev_hash), h('div', { class: 'hs' }, 'sig   ' + a.sig)))));
    }
  };

  // initial logs + live stream
  for (const l of await api('/runs/' + id + '/logs')) lines.push(l);
  shell('#/runs', head, h('div', { style: 'margin-top:16px' }, graph), tabsEl, body);
  approvals = (await api('/approvals').catch(() => [])).filter((a) => a.run_id === id);
  if (run.status === 'failed') triage = (await api('/runs/' + id + '/triage').catch(() => ({ failed_steps: [] }))).failed_steps;
  artifacts = await api('/runs/' + id + '/artifacts').catch(() => []);
  drawHead(); drawGraph(); drawTabs(); drawBody();

  let es = null, pend = [], raf = 0, refreshT = 0;
  const reload = async () => {
    run = await api('/runs/' + id);
    approvals = (await api('/approvals').catch(() => [])).filter((a) => a.run_id === id);
    triage = run.status === 'failed' ? ((await api('/runs/' + id + '/triage').catch(() => ({ failed_steps: [] }))).failed_steps) : [];
    drawHead(); drawGraph();
  };
  if (run.status === 'running' || run.status === 'queued') {
    const last = lines.length ? lines[lines.length - 1].seq : 0;
    es = new EventSource(`/api/runs/${id}/logs/stream?after=${last}&token=${TOKEN}`);
    es.addEventListener('log', (e) => { const l = JSON.parse(e.data); lines.push(l); if (tab === 'logs' && (selStep == null || l.step_id === selStep)) { pend.push(l); if (!raf) raf = requestAnimationFrame(() => { raf = 0; termEl.append(...pend.map(lnEl)); pend = []; drawTerm(false); const c = $('.term-head span:last-child'); if (c) c.textContent = lines.length + ' lines'; }); } });
    const soon = () => { clearTimeout(refreshT); refreshT = setTimeout(reload, 250); };
    es.addEventListener('step', soon); es.addEventListener('run', soon); es.addEventListener('approval', soon);
    es.addEventListener('done', async () => { es.close(); await reload(); if (tab !== 'logs') drawBody(); });
    es.onerror = () => { /* browser auto-reconnects; stream resumes from replay */ };
  }
  cleanup = () => { if (es) es.close(); clearTimeout(refreshT); };
}

// ---------- router ----------
async function route() {
  if (cleanup) { cleanup(); cleanup = null; }
  if (!TOKEN) return showLogin();
  const h0 = location.hash || '#/';
  try {
    ME = await api('/auth/me');
    if (h0 === '#/' || h0 === '#') await pageOverview();
    else if (h0 === '#/pipelines') await pagePipelines();
    else if (h0 === '#/runs') await pageRuns();
    else if (h0.startsWith('#/runs/')) await pageRun(h0.slice(7));
    else if (h0 === '#/findings') await pageFindings();
    else if (h0 === '#/secrets') await pageSecrets();
    else if (h0 === '#/users' && can('admin')) await pageUsers();
    else if (h0 === '#/audit' && can('admin')) await pageAudit();
    else shell('', h('h1', {}, 'Not found'));
  } catch (e) { if (e.message !== 'unauthorized') shell(h0, h('div', { class: 'card empty' }, 'Error: ' + e.message)); }
}
window.addEventListener('hashchange', route);
route();

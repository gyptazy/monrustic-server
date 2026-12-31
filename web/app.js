'use strict';

/* ======================================================================
 * Monrustic web interface
 * Plain JavaScript single page application, hash based routing.
 * ==================================================================== */

const STATES = ['OK', 'WARNING', 'CRITICAL', 'UNKNOWN', 'PENDING'];
const SEVERITY = { CRITICAL: 4, UNKNOWN: 3, WARNING: 2, PENDING: 1, OK: 0 };
const REFRESH_MS = 15000;

/* Theme: 'light', 'dark' or 'system' (follows the operating system), remembered per browser. */
const THEME_KEY = 'monrustic-theme';
const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');
function themeChoice() {
  try { return localStorage.getItem(THEME_KEY) || 'system'; } catch (_) { return 'system'; }
}
function applyTheme() {
  const choice = themeChoice();
  const dark = choice === 'dark' || (choice === 'system' && darkQuery.matches);
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
}
applyTheme();
darkQuery.addEventListener('change', applyTheme);

const state = {
  me: null,
  plugins: [],
  osTypes: [],
  current: null,      // { fn, params, query }
  filters: { hosts: '', services: '', servicesStatus: '' },
  historyHours: 24,
  map: { x: 0, y: 0, k: 0, dragging: false },
  metric: null,
  refreshTimer: null,
};

/* ---------- helpers ---------- */

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const canEdit = () => state.me && (state.me.role === 'editor' || state.me.role === 'admin');
const isAdmin = () => state.me && state.me.role === 'admin';

function dur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m${s % 60 ? ' ' + (s % 60) + 's' : ''}`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
}
function ago(ts) {
  if (!ts) return '—';
  const d = Math.floor(Date.now() / 1000 - ts);
  return d < 0 ? `in ${dur(-d)}` : `${dur(d)} ago`;
}
const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : '—');
const fmtNum = (v) => (Math.abs(v) >= 100 ? v.toFixed(0) : Math.abs(v) >= 10 ? v.toFixed(1) : v.toFixed(2));
const worst = (list) => list.reduce((a, b) => (SEVERITY[b] > SEVERITY[a] ? b : a), 'OK');

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (_) { /* empty body */ }
  if (res.status === 401 && path !== '/api/login') {
    state.me = null;
    renderLogin();
    throw new Error('Your session has expired');
  }
  if (!res.ok) throw new Error((data && data.error) || `${res.status} ${res.statusText}`);
  return data;
}

function toast(msg, kind = '') {
  const t = document.createElement('div');
  t.className = `toast ${kind}`;
  t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), kind === 'error' ? 6000 : 3500);
}

/* ---------- icons ---------- */

const I = (d, extra = '') => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" ${extra}>${d}</svg>`;
const ICON = {
  dashboard: I('<rect x="3" y="3" width="7" height="9" rx="1"/><rect x="14" y="3" width="7" height="5" rx="1"/><rect x="14" y="12" width="7" height="9" rx="1"/><rect x="3" y="16" width="7" height="5" rx="1"/>'),
  server: I('<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/>'),
  layers: I('<path d="m12 2 10 5-10 5L2 7z"/><path d="m2 17 10 5 10-5M2 12l10 5 10-5"/>'),
  activity: I('<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>'),
  puzzle: I('<path d="M19.4 13.6a2 2 0 1 0 0-3.2V7a1 1 0 0 0-1-1h-3.4a2 2 0 1 0-3.2 0H8.4a1 1 0 0 0-1 1v3.4a2 2 0 1 0 0 3.2V17a1 1 0 0 0 1 1h3.4a2 2 0 1 0 3.2 0h3.4a1 1 0 0 0 1-1z"/>'),
  user: I('<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>'),
  users: I('<circle cx="9" cy="8" r="4"/><path d="M1 21a8 8 0 0 1 16 0"/><path d="M17 4a4 4 0 0 1 0 8M23 21a8 8 0 0 0-5-7.4"/>'),
  plus: I('<path d="M12 5v14M5 12h14"/>'),
  edit: I('<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>'),
  trash: I('<path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6"/>'),
  play: I('<path d="m6 4 14 8-14 8z"/>'),
  refresh: I('<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>'),
  logout: I('<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>'),
  key: I('<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.3-9.3M16 7l3 3M14 9l2 2"/>'),
  alert: I('<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>'),
  menu: I('<path d="M3 6h18M3 12h18M3 18h18"/>'),
  x: I('<path d="M18 6 6 18M6 6l12 12"/>'),
  check: I('<path d="M20 6 9 17l-5-5"/>'),
  inbox: I('<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.8 4H7.2a2 2 0 0 0-1.7 1.1z"/>'),
  map: I('<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5v4M12 11.5l-6 5.2M12 11.5l6 5.2"/>'),
  fit: I('<path d="M3 8V3h5M21 8V3h-5M3 16v5h5M21 16v5h-5"/>'),
  minus: I('<path d="M5 12h14"/>'),
  settings: I('<path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/>'),
  download: I('<path d="M12 3v12M7 10l5 5 5-5M5 21h14"/>'),
  external: I('<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>'),
  ack: I('<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>'),
  clock: I('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  copy: I('<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'),
};

/* ---------- small render helpers ---------- */

const badge = (st) => `<span class="badge st-${esc(st)}">${esc(st)}</span>`;
/** Profile picture, or the initial when there is none (or it fails to load, see the error listener). */
function avatar(u, cls = '') {
  const letter = esc((u.display_name || u.username || '?').slice(0, 1));
  return u.avatar_url
    ? `<img class="avatar avatar-img ${cls}" src="${esc(u.avatar_url)}" alt="" data-letter="${letter}">`
    : `<span class="avatar ${cls}">${letter}</span>`;
}

function renderUserChip() {
  const chip = $('.user-chip');
  if (!chip) return;
  const dd = $('.dropdown', chip);
  chip.innerHTML = `${avatar(state.me)}<span class="hide-sm">${esc(state.me.display_name || state.me.username)}</span>`;
  if (dd) chip.appendChild(dd);
}

/** Small markers for acknowledged problems and downtimes (x = service or host with ack/downtime). */
function handledMarks(x) {
  let out = '';
  if (x.ack) out += `<span class="mark mark-ack" title="Acknowledged by ${esc(x.ack.author)}: ${esc(x.ack.comment)}">${ICON.ack}</span>`;
  if (x.downtime) out += `<span class="mark mark-dt" title="In downtime${x.downtime.via === 'host' ? ' (host)' : ''} until ${esc(fmtTime(x.downtime.end_ts))}: ${esc(x.downtime.comment)}">${ICON.clock}</span>`;
  return out;
}
const isProblem = (st) => ['WARNING', 'CRITICAL', 'UNKNOWN'].includes(st);

const hostStateTag = (st) => `<span class="tag hs-${esc(st)}">${esc(st)}</span>`;
const dot = (st) => `<span class="dot st-${esc(st)}" title="${esc(st)}"></span>`;
const modeTag = (m) => `<span class="tag mode-${esc(m)}">${m === 'active' ? 'Active' : 'Passive'}</span>`;
const osType = (id) => state.osTypes.find((o) => o.id === id);

/** The Monrustic logo in the accent blue of both themes; the stylesheet shows the one of the active theme. */
const logo = (size) => {
  const dims = size ? ` width="${size}" height="${size}"` : '';
  return `<img class="logo logo-light" src="/assets/logo-light.svg" alt=""${dims}><img class="logo logo-dark" src="/assets/logo.svg" alt=""${dims}>`;
};

/** OS logo, or a small badge rendered as an SVG data URI when no logo exists (the CSP forbids inline styles). */
function osIcon(id, size = 20, placeholder = false) {
  const o = osType(id);
  if (!o) return placeholder ? `<span class="os-icon os-none" title="OS not set">${'?'}</span>` : '';
  if (o.icon) return `<img class="os-icon os-logo" width="${size}" height="${size}" alt="${esc(o.name)}" title="${esc(o.name)}" src="${esc(o.icon)}">`;
  const rgb = [1, 3, 5].map((i) => parseInt(o.color.slice(i, i + 2), 16));
  const light = rgb[0] * 0.299 + rgb[1] * 0.587 + rgb[2] * 0.114 > 160;
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><rect width="24" height="24" rx="6" fill="${o.color}"/>`
    + `<text x="12" y="12" dy=".36em" text-anchor="middle" font-family="Helvetica,Arial,sans-serif" font-weight="700" `
    + `font-size="${o.label.length > 2 ? 8 : 10.5}" fill="${light ? '#111' : '#fff'}">${esc(o.label)}</text></svg>`;
  return `<img class="os-icon" width="${size}" height="${size}" alt="${esc(o.name)}" title="${esc(o.name)}" src="data:image/svg+xml,${encodeURIComponent(svg)}">`;
}

const emptyState = (text) => `<div class="empty">${ICON.inbox}${esc(text)}</div>`;

function statebar(counts) {
  const total = STATES.reduce((a, s) => a + (counts[s] || 0), 0);
  if (!total) return '<div class="statebar"></div>';
  let x = 0;
  const rects = ['CRITICAL', 'UNKNOWN', 'WARNING', 'PENDING', 'OK'].map((s) => {
    const w = ((counts[s] || 0) / total) * 100;
    const r = w ? `<rect class="fill-${s}" x="${x}" y="0" width="${w}" height="6"/>` : '';
    x += w;
    return r;
  }).join('');
  return `<div class="statebar"><svg viewBox="0 0 100 6" preserveAspectRatio="none">${rects}</svg></div>`;
}

function countsChips(counts) {
  return `<span class="counts">${['CRITICAL', 'UNKNOWN', 'WARNING', 'OK', 'PENDING']
    .filter((s) => counts[s])
    .map((s) => `<span class="c st-${s}" title="${s}">${counts[s]}</span>`).join('')}</span>`;
}

function pageHead(title, sub, actions = '') {
  return `<div class="page-head"><div><h1>${title}</h1>${sub ? `<div class="sub">${sub}</div>` : ''}</div><div class="actions">${actions}</div></div>`;
}

const btn = (act, label, icon, cls = '', data = '') =>
  `<button type="button" class="btn ${cls}" data-act="${act}" ${data}>${icon ? ICON[icon] : ''}${label ? `<span>${label}</span>` : ''}</button>`;
const iconBtn = (act, icon, title, data = '', cls = '') =>
  `<button type="button" class="btn btn-ghost btn-icon ${cls}" data-act="${act}" title="${esc(title)}" ${data}>${ICON[icon]}</button>`;

/* ======================================================================
 * Login & shell
 * ==================================================================== */

async function renderLogin() {
  clearInterval(state.refreshTimer);
  closeModal();
  // Errors from an OpenID Connect sign-in come back as #/login?error=...
  const { path, query } = parseHash();
  const redirectError = path === '/login' ? query.get('error') : null;
  let realmList = [];
  try { realmList = await api('GET', '/api/auth/realms'); } catch (_) { /* offer the local login only */ }
  const ldapRealms = realmList.filter((r) => r.type === 'ldap');
  const oidcRealms = realmList.filter((r) => r.type === 'oidc');
  let lastRealm = 'local';
  try { lastRealm = localStorage.getItem('monrustic.realm') || 'local'; } catch (_) { /* storage unavailable */ }
  if (!ldapRealms.some((r) => r.id === lastRealm)) lastRealm = 'local';
  $('#app').innerHTML = `
    <div class="login-wrap">
      <form class="login-card" id="login-form" autocomplete="on">
        <div class="brand">${logo()}<div class="brand-name">Mon<span>rustic</span></div></div>
        <div class="tagline">Infrastructure monitoring</div>
        <div id="login-error">${redirectError ? `<div class="form-error">${esc(redirectError)}</div>` : ''}</div>
        <div class="field"><label for="lu">Username</label><input class="input" id="lu" name="username" autocomplete="username" required autofocus></div>
        <div class="field"><label for="lp">Password</label><input class="input" id="lp" name="password" type="password" autocomplete="current-password" required></div>
        ${ldapRealms.length ? `<div class="field"><label for="lr">Sign in with</label>${selectInput('realm', [['local', 'Monrustic account'], ...ldapRealms.map((r) => [r.id, r.name])], lastRealm).replace('<select', '<select id="lr"')}</div>` : ''}
        <button class="btn btn-primary" type="submit">Sign in</button>
        ${oidcRealms.length ? `<div class="login-sep"><span>or</span></div>
          ${oidcRealms.map((r) => `<a class="btn btn-sso" href="/api/auth/oidc/${encodeURIComponent(r.id)}/start">${ICON.key}<span>Sign in with ${esc(r.name)}</span></a>`).join('')}` : ''}
      </form>
    </div>`;
  if (redirectError) history.replaceState(null, '', location.pathname);
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const b = $('button[type=submit]', f);
    b.disabled = true;
    const realm = f.realm ? f.realm.value : 'local';
    try {
      await api('POST', '/api/login', { username: f.username.value, password: f.password.value, realm });
      try { localStorage.setItem('monrustic.realm', realm); } catch (_) { /* storage unavailable */ }
      await boot();
    } catch (err) {
      $('#login-error').innerHTML = `<div class="form-error">${esc(err.message)}</div>`;
      b.disabled = false;
      f.password.select();
    }
  });
}

const NAV = [
  { section: 'Monitoring' },
  { href: '#/dashboard', label: 'Dashboard', icon: 'dashboard', match: /^\/(dashboard)?$/ },
  { href: '#/hosts', label: 'Hosts', icon: 'server', match: /^\/hosts/ },
  { href: '#/hostgroups', label: 'Host Groups', icon: 'layers', match: /^\/hostgroups/ },
  { href: '#/services', label: 'Services', icon: 'activity', match: /^\/services/, problems: true },
  { href: '#/downtimes', label: 'Downtimes', icon: 'clock', match: /^\/downtimes/ },
  { href: '#/map', label: 'Map', icon: 'map', match: /^\/map/ },
  { section: 'Configuration' },
  { href: '#/plugins', label: 'Check Plugins', icon: 'puzzle', match: /^\/plugins/ },
  { href: '#/users', label: 'Users', icon: 'user', match: /^\/users/, admin: true },
  { href: '#/usergroups', label: 'User Groups', icon: 'users', match: /^\/usergroups/, admin: true },
  { href: '#/updates', label: 'Updates', icon: 'download', match: /^\/updates/ },
  { href: '#/settings', label: 'Settings', icon: 'settings', match: /^\/settings/, admin: true },
];

function renderShell() {
  const me = state.me;
  $('#app').innerHTML = `
    <div class="layout">
      <aside class="sidebar" id="sidebar">
        <a class="brand" href="#/dashboard">${logo()}<div class="brand-name">Mon<span>rustic</span></div></a>
        <nav class="nav">
          ${NAV.filter((n) => !n.admin || isAdmin()).map((n) => n.section
            ? `<div class="nav-section">${n.section}</div>`
            : `<a href="${n.href}" data-nav="${n.href}">${ICON[n.icon]}<span>${n.label}</span>${n.problems ? '<span class="count hidden" id="nav-problems"></span>' : ''}</a>`).join('')}
        </nav>
        <div class="sidebar-foot"><a href="https://monrustic.net" target="_blank" rel="noopener noreferrer">Monrustic</a> v${esc(me.version)}</div>
      </aside>
      <div class="main">
        <header class="topbar">
          <button class="btn btn-ghost btn-icon menu-btn" data-act="toggle-menu">${ICON.menu}</button>
          <div class="crumbs" id="crumbs"></div>
          <div class="grow"></div>
          <div class="refresh-ind hide-sm" title="Views refresh automatically"><span class="pulse"></span>Auto-refresh</div>
          <div class="user-chip" data-act="user-menu">${avatar(me)}<span class="hide-sm">${esc(me.display_name || me.username)}</span></div>
        </header>
        <div class="content">
          <div id="banner"></div>
          <div id="view"></div>
        </div>
      </div>
    </div>`;
  renderBanner();
}

function renderBanner() {
  const el = $('#banner');
  if (!el) return;
  el.innerHTML = state.me && state.me.default_password
    ? `<div class="banner">${ICON.alert}<div class="grow">You are still using the default password. Please change it now.</div><a class="btn btn-sm btn-primary" href="#/account">Change password</a></div>`
    : '';
}

function setCrumbs(parts) {
  const el = $('#crumbs');
  if (!el) return;
  el.innerHTML = parts.map((p, i) => (i === parts.length - 1 ? `<b>${esc(p[0])}</b>` : `<a href="${p[1]}">${esc(p[0])}</a>`)).join(' / ');
  document.title = `${parts[parts.length - 1][0]} · Monrustic`;
}

async function boot() {
  try {
    state.me = await api('GET', '/api/me');
  } catch (_) {
    renderLogin();
    return;
  }
  [state.plugins, state.osTypes] = await Promise.all([api('GET', '/api/check-types'), api('GET', '/api/os-types')]);
  renderShell();
  await route();
  clearInterval(state.refreshTimer);
  state.refreshTimer = setInterval(autoRefresh, REFRESH_MS);
}

/* ======================================================================
 * Routing
 * ==================================================================== */

const ROUTES = [
  [/^\/?$/, viewDashboard],
  [/^\/dashboard$/, viewDashboard],
  [/^\/login$/, viewDashboard],
  [/^\/hosts$/, viewHosts],
  [/^\/hosts\/(\d+)$/, viewHost],
  [/^\/hostgroups$/, viewHostGroups],
  [/^\/hostgroups\/(\d+)$/, viewHostGroup],
  [/^\/services$/, viewServices],
  [/^\/services\/(\d+)$/, viewService],
  [/^\/map$/, viewMap],
  [/^\/downtimes$/, viewDowntimes],
  [/^\/plugins$/, viewPlugins],
  [/^\/users$/, viewUsers],
  [/^\/usergroups$/, viewUserGroups],
  [/^\/account$/, viewAccount],
  [/^\/settings$/, viewSettings],
  [/^\/updates$/, viewUpdates],
];

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/';
  const [path, qs] = raw.split('?');
  return { path, query: new URLSearchParams(qs || '') };
}

async function route() {
  if (!state.me) return;
  const { path, query } = parseHash();
  $$('[data-nav]').forEach((a) => {
    const n = NAV.find((x) => x.href === a.dataset.nav);
    a.classList.toggle('active', !!(n && n.match.test(path)));
  });
  $('#sidebar')?.classList.remove('open');
  closeModal();
  for (const [re, fn] of ROUTES) {
    const m = path.match(re);
    if (m) {
      state.current = { fn, params: m.slice(1), query };
      await render(false);
      return;
    }
  }
  $('#view').innerHTML = emptyState('Page not found');
}

async function render(refresh) {
  const cur = state.current;
  if (!cur) return;
  try {
    await cur.fn(cur.params, cur.query, refresh);
  } catch (err) {
    if (!refresh && state.me) $('#view').innerHTML = `<div class="form-error">${esc(err.message)}</div>`;
  }
  updateProblemCount();
}

function autoRefresh() {
  if (!state.me || document.hidden || $('#modal-root').children.length) return;
  const ae = document.activeElement;
  if (ae && ae.closest && ae.closest('#view') && /INPUT|SELECT|TEXTAREA/.test(ae.tagName)) return;
  render(true);
}

async function updateProblemCount() {
  try {
    const crit = (await api('GET', '/api/services?status=CRITICAL')).filter((x) => !x.handled);
    const el = $('#nav-problems');
    if (el) {
      el.textContent = crit.length;
      el.classList.toggle('hidden', crit.length === 0);
    }
  } catch (_) { /* ignore */ }
}

window.addEventListener('hashchange', route);

/* ======================================================================
 * Modal & forms
 * ==================================================================== */

function closeModal() {
  const root = $('#modal-root');
  if (root) root.innerHTML = '';
}

/**
 * Opens a modal form. `onSubmit(form)` may throw to show an error; resolves to close.
 */
function openModal({ title, body, submitLabel = 'Save', wide = false, danger = false, onSubmit, onMount }) {
  const root = $('#modal-root');
  root.innerHTML = `
    <div class="modal-backdrop">
      <form class="modal ${wide ? 'wide' : ''}" novalidate>
        <div class="modal-head"><h2>${esc(title)}</h2>${iconBtn('modal-close', 'x', 'Close')}</div>
        <div class="modal-body"><div class="modal-error"></div>${body}</div>
        <div class="modal-foot">
          <button type="button" class="btn" data-act="modal-close">Cancel</button>
          <button type="submit" class="btn ${danger ? 'btn-danger solid' : 'btn-primary'}">${esc(submitLabel)}</button>
        </div>
      </form>
    </div>`;
  const form = $('form', root);
  const backdrop = $('.modal-backdrop', root);
  backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop) closeModal(); });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const submit = $('button[type=submit]', form);
    submit.disabled = true;
    try {
      // Returning false keeps the dialog open (e.g. to show a test result).
      if ((await onSubmit(form)) !== false) closeModal();
      else submit.disabled = false;
    } catch (err) {
      $('.modal-error', form).innerHTML = `<div class="form-error">${esc(err.message)}</div>`;
      submit.disabled = false;
    }
  });
  if (onMount) onMount(form);
  const first = $('input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select', form);
  if (first) first.focus();
}

function confirmDialog(title, text, onYes, label = 'Delete') {
  openModal({ title, body: `<p>${text}</p>`, submitLabel: label, danger: true, onSubmit: onYes });
}

const field = (label, input, help = '', req = false) =>
  `<div class="field"><label>${esc(label)}${req ? ' <span class="req">*</span>' : ''}</label>${input}${help ? `<div class="help">${esc(help)}</div>` : ''}</div>`;
const textInput = (name, value = '', attrs = '') => `<input class="input" name="${name}" value="${esc(value)}" ${attrs}>`;
const checkbox = (name, label, checked, value = '') =>
  `<label class="check"><input type="checkbox" name="${name}" ${value !== '' ? `value="${esc(value)}"` : ''} ${checked ? 'checked' : ''}> ${label}</label>`;
const selectInput = (name, options, selected) =>
  `<select class="input" name="${name}">${options.map(([v, l]) => `<option value="${esc(v)}" ${String(v) === String(selected) ? 'selected' : ''}>${esc(l)}</option>`).join('')}</select>`;
const checkedIds = (form, name) => $$(`input[name="${name}"]:checked`, form).map((c) => Number(c.value));

/* ======================================================================
 * Global click delegation
 * ==================================================================== */

const ACTIONS = {
  'modal-close': () => closeModal(),
  'toggle-menu': () => $('#sidebar').classList.toggle('open'),
  'user-menu': (el, e) => {
    if (e.target.closest('.dropdown')) return;
    const existing = $('.dropdown', el);
    if (existing) { existing.remove(); return; }
    const d = document.createElement('div');
    d.className = 'dropdown';
    d.innerHTML = `
      <div class="meta">Signed in as <b>${esc(state.me.username)}</b><br>Role: ${esc(state.me.role)}</div>
      <div class="theme-row">Theme<div class="segmented">${[['light', 'Light'], ['dark', 'Dark'], ['system', 'System']]
        .map(([v, l]) => `<button type="button" data-act="theme" data-theme="${v}" class="${themeChoice() === v ? 'active' : ''}">${l}</button>`).join('')}</div></div>
      <a href="#/account">My account &amp; API keys</a>
      <button data-act="logout">Sign out</button>`;
    el.appendChild(d);
  },
  theme: (el) => {
    try { localStorage.setItem(THEME_KEY, el.dataset.theme); } catch (_) { /* private mode */ }
    applyTheme();
    $$('.segmented button', el.parentElement.parentElement).forEach((b) => b.classList.toggle('active', b === el));
  },
  logout: async () => {
    try { await api('POST', '/api/logout'); } catch (_) { /* ignore */ }
    state.me = null;
    location.hash = '#/dashboard';
    renderLogin();
  },
  'map-zoom-in': () => mapZoom(1.25),
  'map-zoom-out': () => mapZoom(0.8),
  'map-fit': () => mapFit(),
  'service-ack': (el) => ackForm('service', el.dataset.id, el.dataset.name),
  'host-ack': (el) => ackForm('host', el.dataset.id, el.dataset.name),
  'ack-remove': async (el) => {
    await api('DELETE', `/api/${el.dataset.kind}s/${el.dataset.id}/acknowledge`);
    toast('Acknowledgement removed', 'ok');
    render(true);
  },
  'downtime-add': (el) => downtimeForm(el.dataset.host ? { host_id: Number(el.dataset.host), name: el.dataset.name }
    : el.dataset.service ? { service_id: Number(el.dataset.service), name: el.dataset.name } : null),
  'downtime-delete': (el) => confirmDialog('Remove downtime', `Remove the downtime for <b>${esc(el.dataset.name)}</b>? Alerts are sent again right away.`, async () => {
    await api('DELETE', `/api/downtimes/${el.dataset.id}`);
    toast('Downtime removed', 'ok');
    render(true);
  }, 'Remove'),
  'webhook-add': () => webhookForm(),
  'webhook-edit': (el) => webhookForm(Number(el.dataset.i)),
  'webhook-delete': (el) => {
    state.webhooks.splice(Number(el.dataset.i), 1);
    renderWebhooks();
    toast('Webhook removed - save the alerting settings to apply it');
  },
  'webhook-test': (el) => {
    const w = state.webhooks[Number(el.dataset.i)];
    if (!w.id) { toast('Save the alerting settings first, then test this webhook', 'error'); return; }
    return alertTest(w.id, `message to ${w.name}`);
  },
  'alert-test-email': () => alertTest('email', 'email'),
  'alert-log-refresh': () => refreshAlertLog(),
  'realm-add-ldap': () => realmForm('ldap', null),
  'realm-add-oidc': () => realmForm('oidc', null),
  'realm-edit': (el) => { const r = state.realms.find((x) => x.id === el.dataset.id); if (r) realmForm(r.type, r); },
  'realm-test': (el) => { const r = state.realms.find((x) => x.id === el.dataset.id); if (r) realmTest(r); },
  'realm-delete': (el) => confirmDialog('Delete realm', `Delete <b>${esc(el.dataset.name)}</b>?${Number(el.dataset.users)
    ? ` Its ${esc(el.dataset.users)} user(s) are kept but can no longer sign in.` : ''}`, async () => {
    await api('DELETE', `/api/realms/${el.dataset.id}`);
    toast('Realm deleted', 'ok');
    await refreshRealms();
  }),
  'settings-defaults': () => {
    $('#settings-fields').innerHTML = settingsForm(state.settingsData.defaults);
    toast('Loaded the config file values - save to apply them');
  },
  'avatar-upload': () => $('#avatar-file').click(),
  'avatar-remove': async () => {
    Object.assign(state.me, await api('DELETE', '/api/me/avatar'));
    renderUserChip();
    renderAvatarBox();
    toast('Profile picture removed', 'ok');
  },
  'apikey-add': () => apiKeyForm(),
  'apikey-delete': (el) => confirmDialog('Revoke API key?', `Tools using <b>${esc(el.dataset.name)}</b> lose access immediately.`, async () => {
    await api('DELETE', `/api/me/api-keys/${el.dataset.id}`);
    toast('API key revoked', 'ok');
    await refreshApiKeys();
  }, 'Revoke'),
  'update-check': async (el) => {
    el.disabled = true;
    try {
      state.update = await api('GET', '/api/update-check?force=true');
      $('#update-box').innerHTML = updateBox(state.update);
    } finally {
      el.disabled = false;
    }
  },
  'host-add': () => hostForm(null),
  'host-edit': async (el) => hostForm(await api('GET', `/api/hosts/${el.dataset.id}`)),
  'host-delete': (el) => confirmDialog('Delete host', `Delete host <b>${esc(el.dataset.name)}</b> and all of its services?`, async () => {
    await api('DELETE', `/api/hosts/${el.dataset.id}`);
    toast('Host deleted', 'ok');
    if (parseHash().path.startsWith('/hosts/')) location.hash = '#/hosts'; else render(true);
  }),
  'agent-key-generate': (el) => {
    const go = async () => {
      const k = await api('POST', `/api/hosts/${el.dataset.id}/agent-key`);
      render(true);
      setTimeout(() => showAgentKey(k), 0);
    };
    if (el.dataset.has) {
      confirmDialog('Generate new agent key', 'The agent with the current key is disconnected and must be reconfigured. Continue?', go, 'Generate');
    } else {
      go();
    }
  },
  'agent-key-set': (el) => openModal({
    title: 'Use public key of the agent',
    body: `${field('Public key', textInput('public_key', '', 'required class="input mono" placeholder="base64, 44 characters"'),
      'Generate a keypair on the host with "monrustic-agent genkey" and enter its public key. The private key never leaves the host.', true)}`,
    onSubmit: async (f) => {
      await api('PUT', `/api/hosts/${el.dataset.id}/agent-key`, { public_key: f.public_key.value });
      toast('Agent key saved', 'ok');
      render(true);
    },
  }),
  'agent-key-delete': (el) => confirmDialog('Remove agent key', 'The agent of this host can no longer connect. Continue?', async () => {
    await api('DELETE', `/api/hosts/${el.dataset.id}/agent-key`);
    toast('Agent key removed', 'ok');
    render(true);
  }, 'Remove'),
  'copy': async (el) => {
    const text = el.dataset.value;
    let ok = false;
    try {
      await navigator.clipboard.writeText(text);
      ok = true;
    } catch (_) {
      // The clipboard API needs HTTPS; plain HTTP falls back to a temporary text field.
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.className = 'offscreen';
      (el.closest('.modal') || document.body).appendChild(ta);
      ta.select();
      try { ok = document.execCommand('copy'); } catch (_e) { ok = false; }
      ta.remove();
    }
    toast(ok ? 'Copied to clipboard' : 'Copy failed - select the text and copy it manually', ok ? 'ok' : 'error');
  },
  'group-add': () => hostGroupForm(null),
  'group-edit': async (el) => hostGroupForm(await api('GET', `/api/hostgroups/${el.dataset.id}`)),
  'group-delete': (el) => confirmDialog('Delete host group', `Delete group <b>${esc(el.dataset.name)}</b>? Hosts are not deleted.`, async () => {
    await api('DELETE', `/api/hostgroups/${el.dataset.id}`);
    toast('Host group deleted', 'ok');
    if (parseHash().path.startsWith('/hostgroups/')) location.hash = '#/hostgroups'; else render(true);
  }),
  'service-add': (el) => serviceForm(null, el.dataset.host ? Number(el.dataset.host) : null),
  'service-edit': async (el) => serviceForm(await api('GET', `/api/services/${el.dataset.id}`)),
  'service-delete': (el) => confirmDialog('Delete service', `Delete service <b>${esc(el.dataset.name)}</b>?`, async () => {
    await api('DELETE', `/api/services/${el.dataset.id}`);
    toast('Service deleted', 'ok');
    if (parseHash().path.startsWith('/services/')) history.back(); else render(true);
  }),
  'service-run': async (el) => {
    el.disabled = true;
    const svg = $('svg', el);
    if (svg) svg.classList.add('spin');
    try {
      const r = await api('POST', `/api/services/${el.dataset.id}/check`);
      toast(`${r.status}: ${r.message}`, r.status === 'OK' ? 'ok' : r.status === 'CRITICAL' ? 'error' : '');
      await render(true);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      el.disabled = false;
      if (svg) svg.classList.remove('spin');
    }
  },
  'status-filter': (el) => {
    state.filters.servicesStatus = el.dataset.status;
    render(true);
  },
  'history-hours': (el) => { state.historyHours = Number(el.dataset.hours); render(true); },
  'metric-select': (el) => { state.metric = el.dataset.metric; render(true); },
  'plugins-reload': async () => {
    state.plugins = await api('POST', '/api/check-types/reload');
    toast(`Loaded ${state.plugins.length} check plugins`, 'ok');
    render(true);
  },
  'user-add': () => userForm(null),
  'user-edit': async (el) => {
    const users = await api('GET', '/api/users');
    userForm(users.find((u) => u.id === Number(el.dataset.id)));
  },
  'user-delete': (el) => confirmDialog('Delete user', `Delete user <b>${esc(el.dataset.name)}</b>?`, async () => {
    await api('DELETE', `/api/users/${el.dataset.id}`);
    toast('User deleted', 'ok');
    render(true);
  }),
  'ugroup-add': () => userGroupForm(null),
  'ugroup-edit': async (el) => {
    const groups = await api('GET', '/api/usergroups');
    userGroupForm(groups.find((g) => g.id === Number(el.dataset.id)));
  },
  'ugroup-delete': (el) => confirmDialog('Delete user group', `Delete user group <b>${esc(el.dataset.name)}</b>? Users are not deleted.`, async () => {
    await api('DELETE', `/api/usergroups/${el.dataset.id}`);
    toast('User group deleted', 'ok');
    render(true);
  }),
  'nav': (el) => { location.hash = el.dataset.href; },
};

// Profile pictures that cannot be loaded (e.g. no Gravatar for the address) fall back to the initial.
document.addEventListener('error', (e) => {
  const img = e.target;
  if (!(img instanceof HTMLImageElement) || !img.classList.contains('avatar-img')) return;
  const span = document.createElement('span');
  span.className = img.className.replace('avatar-img', '').trim();
  span.textContent = img.dataset.letter || '?';
  img.replaceWith(span);
}, true);

document.addEventListener('click', async (e) => {
  // Close open dropdowns when clicking elsewhere.
  $$('.dropdown').forEach((d) => { if (!d.parentElement.contains(e.target)) d.remove(); });
  const el = e.target.closest('[data-act]');
  if (!el) return;
  // A plain link inside an action element (e.g. the user menu) navigates normally.
  const link = e.target.closest('a[href]');
  if (link && link !== el && el.contains(link)) {
    $$('.dropdown').forEach((d) => d.remove());
    return;
  }
  const fn = ACTIONS[el.dataset.act];
  if (!fn) return;
  e.preventDefault();
  e.stopPropagation();
  try {
    await fn(el, e);
  } catch (err) {
    toast(err.message, 'error');
  }
});

document.addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

/* ======================================================================
 * Dashboard
 * ==================================================================== */

async function viewDashboard() {
  const s = await api('GET', '/api/summary');
  setCrumbs([['Dashboard']]);
  const tile = (label, value, cls, href) =>
    `<div class="tile ${cls}" data-act="nav" data-href="${href}"><div class="label">${label}</div><div class="value ${value ? '' : 'zero'}">${value}</div></div>`;
  const problems = s.problems.length
    ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>State</th><th>Host</th><th>Service</th><th>Message</th><th class="hide-sm">Since</th></tr></thead><tbody>
        ${s.problems.map((p) => `<tr class="${p.handled ? 'handled' : ''}">
          <td class="nowrap">${badge(p.status)}${handledMarks(p)}</td>
          <td class="nowrap"><a href="#/hosts/${p.host_id}">${esc(p.host_name)}</a></td>
          <td class="nowrap"><a href="#/services/${p.id}">${esc(p.name)}</a></td>
          <td class="msg msg-fill" title="${esc(p.message)}">${esc(p.message)}</td>
          <td class="nowrap muted hide-sm" title="${fmtTime(p.last_change)}">${ago(p.last_change)}</td></tr>`).join('')}
      </tbody></table></div>`
    : `<div class="empty">${ICON.check}All monitored services are fine.</div>`;
  const groups = s.groups.length
    ? `<div class="grid grid-groups card-body">${s.groups.map((g) => `
        <a class="card group-card" href="#/hostgroups/${g.id}">
          <div class="name">${dot(worst(Object.keys(g.counts)))}${esc(g.name)}</div>
          <div class="meta">${g.hosts} host${g.hosts === 1 ? '' : 's'} ${countsChips(g.counts)}</div>
          ${statebar(g.counts)}
        </a>`).join('')}</div>`
    : emptyState('No host groups defined yet');

  $('#view').innerHTML = `
    ${pageHead('Dashboard', 'Current state of your infrastructure')}
    <div class="grid grid-tiles">
      ${tile('Hosts', s.hosts.total, 'accent', '#/hosts')}
      ${tile('Services', s.services.total, 'accent', '#/services')}
      ${STATES.map((st) => tile(st === 'OK' ? 'OK' : st[0] + st.slice(1).toLowerCase(), s.services.counts[st] || 0, st.toLowerCase(), `#/services?status=${st}`)).join('')}
    </div>
    <div class="grid grid-dash section-gap">
      <div class="card">
        <div class="card-head"><h2>Current problems</h2><span class="muted">${s.problems.filter((p) => !p.handled).length} unhandled${s.problems.some((p) => p.handled) ? ` · ${s.problems.filter((p) => p.handled).length} handled` : ''}</span></div>
        ${problems}
      </div>
      <div>
        <div class="card">
          <div class="card-head"><h2>Host health</h2></div>
          <div class="card-body">
            ${statebar(s.hosts.counts)}
            <div class="counts section-gap">${STATES.map((st) => `<span class="badge st-${st}">${st} · ${s.hosts.counts[st] || 0}</span>`).join(' ')}</div>
          </div>
        </div>
        <div class="card">
          <div class="card-head"><h2>Host groups</h2><div class="actions"><a class="btn btn-sm" href="#/hostgroups">Manage</a></div></div>
          ${groups}
        </div>
      </div>
    </div>`;
}

/* ======================================================================
 * Hosts
 * ==================================================================== */

async function viewHosts(_p, _q, refresh) {
  const hosts = await api('GET', '/api/hosts');
  setCrumbs([['Hosts']]);
  const filter = state.filters.hosts.toLowerCase();
  const rows = hosts.filter((h) => !filter || [h.name, h.address, h.description, osType(h.os_type)?.name || '', ...h.groups.map((g) => g.name)].join(' ').toLowerCase().includes(filter));
  const table = rows.length
    ? `<div class="table-wrap"><table class="tbl"><thead><tr>
        <th>Host</th><th>Mode</th><th class="hide-sm">Groups</th><th>Services</th><th class="hide-sm">Health</th><th></th></tr></thead><tbody>
      ${rows.map((h) => `<tr class="${h.enabled ? '' : 'disabled'}">
        <td><div class="name-cell">${dot(h.status)}${osIcon(h.os_type, 22, true)}<div><a href="#/hosts/${h.id}">${esc(h.name)}</a><div class="addr">${esc(h.address)}</div></div></div></td>
        <td>${modeTag(h.monitoring)}${h.enabled ? '' : ' <span class="tag">disabled</span>'}</td>
        <td class="hide-sm">${h.groups.map((g) => `<a class="tag" href="#/hostgroups/${g.id}">${esc(g.name)}</a>`).join('') || '<span class="muted">—</span>'}</td>
        <td>${h.service_count ? countsChips(h.counts) : '<span class="muted">none</span>'}</td>
        <td class="hide-sm">${statebar(h.counts)}</td>
        <td><div class="row-actions">${canEdit() ? iconBtn('host-edit', 'edit', 'Edit', `data-id="${h.id}"`) + iconBtn('host-delete', 'trash', 'Delete', `data-id="${h.id}" data-name="${esc(h.name)}"`, 'btn-danger') : ''}</div></td>
      </tr>`).join('')}
      </tbody></table></div>`
    : emptyState(hosts.length ? 'No hosts match your search' : 'No hosts yet - add your first host to start monitoring');

  const html = `
    ${pageHead('Hosts', `${hosts.length} host${hosts.length === 1 ? '' : 's'} monitored`, canEdit() ? btn('host-add', 'Add host', 'plus', 'btn-primary') : '')}
    <div class="card">
      <div class="card-head"><input class="input search" id="host-search" placeholder="Search hosts, addresses, groups…" value="${esc(state.filters.hosts)}"></div>
      <div id="host-table">${table}</div>
    </div>`;
  if (refresh && $('#host-table')) {
    $('#host-table').innerHTML = table;
    return;
  }
  $('#view').innerHTML = html;
  $('#host-search').addEventListener('input', (e) => { state.filters.hosts = e.target.value; viewHosts(null, null, true); });
}

async function hostForm(host) {
  const [groups, hosts] = await Promise.all([api('GET', '/api/hostgroups'), api('GET', '/api/hosts')]);
  const h = host || { name: '', address: '', description: '', os_type: '', monitoring: 'passive', enabled: true, groups: [], parents: [] };
  const inGroup = new Set(h.groups.map((g) => g.id));
  const isParent = new Set(h.parents.map((p) => p.id));
  // Hosts that depend on this one cannot become its parents.
  const below = new Set();
  if (host) {
    const kids = new Map(hosts.map((x) => [x.id, x.children.map((c) => c.id)]));
    const stack = [host.id];
    while (stack.length) { const id = stack.pop(); if (!below.has(id)) { below.add(id); stack.push(...(kids.get(id) || [])); } }
  }
  const candidates = hosts.filter((x) => !below.has(x.id));
  openModal({
    title: host ? `Edit host ${host.name}` : 'Add host',
    submitLabel: host ? 'Save' : 'Create host',
    body: `
      <div class="form-row">
        ${field('Name', textInput('name', h.name, 'required maxlength="128" placeholder="web01"'), '', true)}
        ${field('Address', textInput('address', h.address, 'required placeholder="192.0.2.10, 2001:db8::10 or host.example.com"'), 'IPv4, IPv6 or DNS name', true)}
      </div>
      <div class="form-row">
        ${field('Description', textInput('description', h.description, 'placeholder="Optional"'))}
        <div class="field"><label>Operating system</label>
          <div class="os-select"><span class="os-preview">${osIcon(h.os_type, 28)}</span>
          ${selectInput('os_type', [['', 'Not set'], ...state.osTypes.map((o) => [o.id, o.name])], h.os_type)}</div></div>
      </div>
      <div class="field"><span class="label">Monitoring mode</span>
        <div class="choice-cards">
          <label class="choice"><input type="radio" name="monitoring" value="passive" ${h.monitoring === 'passive' ? 'checked' : ''}>
            <div><div class="t">Passive</div><div class="d">The server polls the host using check plugins (ICMP, DNS, NTP, Web, SSL, …).</div></div></label>
          <label class="choice"><input type="radio" name="monitoring" value="active" ${h.monitoring === 'active' ? 'checked' : ''}>
            <div><div class="t">Active</div><div class="d">The Monrustic agent on the host reports metrics and plugin results. The host name must match the agent.
            ${host && host.agent_public_key ? '' : 'The keys for the agent configuration are generated when you save.'}</div></div></label>
        </div>
      </div>
      <div class="form-row">
        <div class="field"><span class="label">Host groups</span>
          ${groups.length ? `<div class="check-list">${groups.map((g) => checkbox('groups', esc(g.name), inGroup.has(g.id), g.id)).join('')}</div>` : '<div class="help">No host groups defined yet.</div>'}
        </div>
        <div class="field"><span class="label">Parents</span>
          ${candidates.length ? `<div class="check-list">${candidates.map((x) => checkbox('parents', `${esc(x.name)}<span class="sub">${esc(x.address)}</span>`, isParent.has(x.id), x.id)).join('')}</div>` : '<div class="help">No other hosts yet.</div>'}
          <div class="help">Hosts this one is reached through (e.g. its router, switch or hypervisor).</div>
        </div>
      </div>
      ${checkbox('enabled', 'Monitoring enabled', h.enabled)}`,
    onSubmit: async (f) => {
      const body = {
        name: f.name.value,
        address: f.address.value,
        description: f.description.value,
        os_type: f.os_type.value,
        monitoring: f.monitoring.value,
        enabled: f.enabled.checked,
        groups: checkedIds(f, 'groups'),
        parents: checkedIds(f, 'parents'),
      };
      const saved = host ? await api('PUT', `/api/hosts/${host.id}`, body) : await api('POST', '/api/hosts', body);
      toast(host ? 'Host saved' : 'Host created', 'ok');
      // A new active host (or one switched to active without key) comes with its agent configuration.
      if (saved.agent_key) state.pendingAgentKey = { hostId: saved.id, key: saved.agent_key };
      if (!host) location.hash = `#/hosts/${saved.id}`;
      else if (saved.agent_key) setTimeout(() => { state.pendingAgentKey = null; showAgentKey(saved.agent_key); render(true); }, 0);
      else render(true);
    },
    onMount: (f) => {
      f.os_type.addEventListener('change', () => { $('.os-preview', f).innerHTML = osIcon(f.os_type.value, 28); });
    },
  });
}

function servicesTable(services, showHost) {
  if (!services.length) return emptyState('No services');
  return `<div class="table-wrap"><table class="tbl"><thead><tr>
      <th>State</th>${showHost ? '<th>Host</th>' : ''}<th>Service</th><th class="hide-sm">Check</th><th>Message</th>
      <th class="hide-sm">Last check</th><th class="hide-sm">Interval</th><th></th></tr></thead><tbody>
    ${services.map((s) => {
      const plugin = state.plugins.find((p) => p.id === s.check_type);
      const passive = s.host_monitoring === 'passive';
      return `<tr class="${s.enabled ? '' : 'disabled'} ${s.handled && isProblem(s.status) ? 'handled' : ''}">
        <td class="nowrap">${badge(s.status)}${handledMarks(s)}</td>
        ${showHost ? `<td class="nowrap"><a href="#/hosts/${s.host_id}">${esc(s.host_name)}</a></td>` : ''}
        <td class="nowrap"><a href="#/services/${s.id}"><b>${esc(s.name)}</b></a></td>
        <td class="hide-sm nowrap"><span class="tag">${esc(plugin ? plugin.name : s.check_type)}</span></td>
        <td class="msg msg-fill" title="${esc(s.message)}">${esc(s.message)}</td>
        <td class="nowrap muted hide-sm" title="${fmtTime(s.last_check)}">${ago(s.last_check)}</td>
        <td class="nowrap muted hide-sm">${dur(s.interval_s)}</td>
        <td><div class="row-actions">
          ${canEdit() && isProblem(s.status) && !s.ack ? iconBtn('service-ack', 'ack', 'Acknowledge', `data-id="${s.id}" data-name="${esc(s.host_name)} / ${esc(s.name)}"`) : ''}
          ${canEdit() && passive && s.enabled && s.check_type !== 'agent' ? iconBtn('service-run', 'refresh', 'Run check now', `data-id="${s.id}"`) : ''}
          ${canEdit() ? iconBtn('service-edit', 'edit', 'Edit', `data-id="${s.id}"`) + iconBtn('service-delete', 'trash', 'Delete', `data-id="${s.id}" data-name="${esc(s.name)}"`, 'btn-danger') : ''}
        </div></td></tr>`;
    }).join('')}
    </tbody></table></div>`;
}

async function viewHost([id]) {
  const [h, services] = await Promise.all([api('GET', `/api/hosts/${id}`), api('GET', `/api/services?host_id=${id}`)]);
  setCrumbs([['Hosts', '#/hosts'], [h.name]]);
  const active = h.monitoring === 'active';
  const a = h.agent;
  const agentBox = active ? `
    <div class="info-box section-gap">
      <h3>Active monitoring</h3>
      <div>The Monrustic agent on this host reports CPU, memory, disk and load as well as the results of its plugins.
      Services are created automatically from what the agent reports. The server does not poll this host.</div>
      ${state.me.agents_enabled ? '' : `<div class="form-error section-gap">Agent connections are currently denied in ${isAdmin() ? '<a href="#/settings">Settings</a>' : 'Settings'}.</div>`}
      <dl class="kv section-gap">
        <dt>Agent</dt><dd>${a ? `${badge('OK')} connected from <span class="mono">${esc(a.peer)}</span> since ${fmtTime(a.connected_since)}
          <div class="muted small">Version ${esc(a.version)}${a.os ? ` · ${esc(a.os)}` : ''} · last message ${ago(a.last_seen)}</div>` : '<span class="muted">not connected</span>'}</dd>
        <dt>Public key</dt><dd>${h.agent_public_key ? `<span class="mono small">${esc(h.agent_public_key)}</span>` : '<span class="muted">none - generate a key to connect an agent</span>'}</dd>
      </dl>
      ${canEdit() ? `<div class="actions section-gap">
        ${btn('agent-key-generate', h.agent_public_key ? 'New key pair' : 'Generate key pair', 'refresh', h.agent_public_key ? 'btn-sm' : 'btn-primary btn-sm', `data-id="${h.id}" ${h.agent_public_key ? 'data-has="1"' : ''}`)}
        ${btn('agent-key-set', 'Use agent\'s public key', 'edit', 'btn-sm', `data-id="${h.id}"`)}
        ${h.agent_public_key ? btn('agent-key-delete', 'Remove key', 'trash', 'btn-sm btn-danger', `data-id="${h.id}"`) : ''}</div>` : ''}
    </div>` : '';

  $('#view').innerHTML = `
    <div class="page-head">
      <div class="detail-head"><div class="title">${dot(h.status)}${osIcon(h.os_type, 30)}<h1>${esc(h.name)}</h1></div>${hostStateTag(h.host_state)}${modeTag(h.monitoring)}${h.enabled ? '' : '<span class="tag">disabled</span>'}</div>
      <div class="actions">
        ${canEdit() && ['DOWN', 'UNREACHABLE'].includes(h.host_state) && !h.ack ? btn('host-ack', 'Acknowledge', 'ack', '', `data-id="${h.id}" data-name="${esc(h.name)}"`) : ''}
        ${canEdit() ? btn('downtime-add', 'Downtime', 'clock', '', `data-host="${h.id}" data-name="${esc(h.name)}"`) : ''}
        ${canEdit() ? btn('host-edit', 'Edit', 'edit', '', `data-id="${h.id}"`) + btn('host-delete', 'Delete', 'trash', 'btn-danger', `data-id="${h.id}" data-name="${esc(h.name)}"`) : ''}</div>
    </div>
    ${handledBoxes(h, 'host')}
    <div class="grid grid-2">
      <div class="card"><div class="card-body">
        <dl class="kv">
          <dt>Address</dt><dd class="mono">${esc(h.address)}</dd>
          <dt>Operating system</dt><dd>${osType(h.os_type) ? `<span class="os-name">${osIcon(h.os_type, 18)}${esc(osType(h.os_type).name)}</span>` : '<span class="muted">—</span>'}</dd>
          <dt>Description</dt><dd>${esc(h.description) || '<span class="muted">—</span>'}</dd>
          <dt>Groups</dt><dd>${h.groups.map((g) => `<a class="tag" href="#/hostgroups/${g.id}">${esc(g.name)}</a>`).join('') || '<span class="muted">—</span>'}</dd>
          <dt>Parents</dt><dd>${h.parents.map((p) => `<a class="tag" href="#/hosts/${p.id}">${esc(p.name)}</a>`).join('') || '<span class="muted">—</span>'}</dd>
          <dt>Children</dt><dd>${h.children.map((c) => `<a class="tag" href="#/hosts/${c.id}">${esc(c.name)}</a>`).join('') || '<span class="muted">—</span>'}</dd>
          <dt>Created</dt><dd>${fmtTime(h.created_at)}</dd>
        </dl>
      </div></div>
      <div class="card"><div class="card-body">
        <div class="muted small">Service states</div>
        <div class="section-gap">${statebar(h.counts)}</div>
        <div class="counts section-gap">${STATES.map((st) => `<span class="badge st-${st}">${st} · ${h.counts[st] || 0}</span>`).join(' ')}</div>
      </div></div>
    </div>
    ${agentBox}
    <div class="card section-gap">
      <div class="card-head"><h2>Services</h2><span class="muted">${services.length}</span>
        <div class="actions">${canEdit() ? btn('service-add', 'Add service', 'plus', 'btn-primary btn-sm', `data-host="${h.id}"`) : ''}</div></div>
      ${services.length ? servicesTable(services, false) : emptyState(active ? 'No services yet. They are created automatically when the agent reports.' : 'No services yet - add a check such as ICMPv4 to start monitoring.')}
    </div>`;
  const pending = state.pendingAgentKey;
  if (pending && pending.hostId === h.id) {
    state.pendingAgentKey = null;
    showAgentKey(pending.key);
  }
}

/* ======================================================================
 * Map
 * ==================================================================== */

const MAP_NODE = { w: 220, h: 66, gx: 36, gy: 96 };
const HOST_STATES = ['UP', 'DOWN', 'UNREACHABLE', 'PENDING'];

/** Layered layout: parents above their children, hosts without dependencies in a grid below. */
function mapLayout(hosts) {
  const byId = new Map(hosts.map((h) => [h.id, h]));
  const linked = hosts.filter((h) => h.parents.length || h.children.length);
  const isolated = hosts.filter((h) => !h.parents.length && !h.children.length);
  // Layer = longest path from a root, so every host sits below all of its parents.
  const layer = new Map();
  const depth = (h, seen = new Set()) => {
    if (layer.has(h.id)) return layer.get(h.id);
    if (seen.has(h.id)) return 0;
    seen.add(h.id);
    const d = h.parents.length ? 1 + Math.max(...h.parents.map((p) => (byId.has(p.id) ? depth(byId.get(p.id), seen) : -1))) : 0;
    layer.set(h.id, d);
    return d;
  };
  linked.forEach((h) => depth(h));
  const layers = [];
  linked.forEach((h) => { (layers[layer.get(h.id)] ||= []).push(h); });
  layers.forEach((l) => l.sort((a, b) => a.name.localeCompare(b.name)));
  // Reduce edge crossings: order each layer by the average position of its neighbours.
  const pos = new Map();
  const index = () => layers.forEach((l) => l.forEach((h, i) => pos.set(h.id, i - l.length / 2)));
  index();
  const bary = (h, rel) => {
    const xs = h[rel].map((r) => pos.get(r.id)).filter((x) => x !== undefined);
    return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : pos.get(h.id);
  };
  for (let it = 0; it < 6; it++) {
    const down = it % 2 === 0;
    const order = down ? layers.slice(1) : layers.slice(0, -1).reverse();
    order.forEach((l) => {
      const key = new Map(l.map((h) => [h.id, bary(h, down ? 'parents' : 'children')]));
      l.sort((a, b) => key.get(a.id) - key.get(b.id));
    });
    index();
  }
  const { w, h: nh, gx, gy } = MAP_NODE;
  const nodes = new Map();
  const width = Math.max(0, ...layers.map((l) => l.length * (w + gx) - gx));
  layers.forEach((l, li) => {
    const off = (width - (l.length * (w + gx) - gx)) / 2;
    l.forEach((h, i) => nodes.set(h.id, { x: off + i * (w + gx), y: li * (nh + gy), host: h }));
  });
  let top = layers.length ? layers.length * (nh + gy) : 0;
  let isoLabel = null;
  if (isolated.length) {
    const cols = Math.max(4, Math.floor((width + gx) / (w + gx)));
    const rowW = Math.min(isolated.length, cols) * (w + gx) - gx;
    const off = Math.max(0, (width - rowW) / 2);
    if (layers.length) {
      isoLabel = { x: off, y: top };
      top += 30;
    }
    isolated.sort((a, b) => a.name.localeCompare(b.name)).forEach((h, i) => {
      nodes.set(h.id, { x: off + (i % cols) * (w + gx), y: top + Math.floor(i / cols) * (nh + 24), host: h });
    });
  }
  const edges = [];
  linked.forEach((h) => h.parents.forEach((p) => { if (nodes.has(p.id)) edges.push([p.id, h.id]); }));
  return { nodes, edges, isoLabel };
}

/** One-line service health of a host: all OK, or how many are not. */
function serviceSummary(h) {
  const c = h.counts || {};
  const total = h.service_count || 0;
  const problems = (c.WARNING || 0) + (c.CRITICAL || 0) + (c.UNKNOWN || 0);
  if (!total) return { text: 'no services', cls: 'PENDING' };
  if (problems) return { text: `${problems} of ${total} not OK`, cls: h.status };
  if (c.PENDING === total) return { text: `${total} pending`, cls: 'PENDING' };
  return { text: `all ${total} OK`, cls: 'OK' };
}

/** Shortens SVG texts that would overlap the state label or leave the node box. */
function mapFitText() {
  const shorten = (el, max) => {
    if (!el || el.getComputedTextLength() <= max) return;
    const full = el.textContent;
    let n = full.length;
    while (n > 1 && el.getComputedTextLength() > max) el.textContent = `${full.slice(0, --n)}…`;
  };
  $$('#map-g .map-node').forEach((node) => {
    const name = $('.name', node), addr = $('.addr', node), st = $('.state', node);
    const x = Number(name.getAttribute('x'));
    shorten(name, MAP_NODE.w - 12 - st.getComputedTextLength() - 10 - x);
    shorten(addr, MAP_NODE.w - 12 - x);
  });
}

function mapSvg(hosts) {
  const { nodes, edges, isoLabel } = mapLayout(hosts);
  const { w, h: nh } = MAP_NODE;
  const edgeSvg = edges.map(([p, c]) => {
    const a = nodes.get(p), b = nodes.get(c);
    const x1 = a.x + w / 2, y1 = a.y + nh, x2 = b.x + w / 2, y2 = b.y, my = (y1 + y2) / 2;
    const broken = ['DOWN', 'UNREACHABLE'].includes(a.host.host_state);
    return `<path class="map-edge${broken ? ' broken' : ''}" d="M${x1} ${y1} C${x1} ${my} ${x2} ${my} ${x2} ${y2}"/>`;
  }).join('');
  const nodeSvg = [...nodes.values()].map(({ x, y, host: h }) => {
    const sum = serviceSummary(h);
    const os = osType(h.os_type);
    const icon = os && os.icon ? `<image href="${esc(os.icon)}" x="16" y="17" width="32" height="32"/>` : '';
    const tx = icon ? 58 : 18;
    return `<a href="#/hosts/${h.id}" class="map-node hs-${esc(h.host_state)}${h.enabled ? '' : ' disabled'}" transform="translate(${x} ${y})">
      <title>${esc(h.name)} (${esc(h.address)}): host ${esc(h.host_state)}, services ${esc(sum.text)}</title>
      <rect class="box" width="${w}" height="${nh}" rx="10"/>
      <rect class="bar" width="4" height="${nh - 20}" x="0" y="10" rx="2"/>
      ${icon}
      <text class="name" x="${tx}" y="24">${esc(h.name)}</text>
      <text class="addr" x="${tx}" y="40">${esc(h.address)}</text>
      <circle class="svc st-${esc(sum.cls)}" cx="${tx + 4}" cy="52.5" r="3.5"/>
      <text class="svc-text" x="${tx + 13}" y="56">${esc(sum.text)}</text>
      <text class="state" x="${w - 12}" y="24" text-anchor="end">${esc(h.host_state)}</text>
    </a>`;
  }).join('');
  const label = isoLabel ? `<text class="map-label" x="${isoLabel.x}" y="${isoLabel.y + 12}">Hosts without dependencies</text>` : '';
  return edgeSvg + label + nodeSvg;
}

async function viewMap(_p, _q, refresh) {
  const hosts = await api('GET', '/api/hosts');
  setCrumbs([['Map']]);
  const counts = Object.fromEntries(HOST_STATES.map((st) => [st, hosts.filter((h) => h.host_state === st).length]));
  const legend = HOST_STATES.map((st) => `<span class="legend-item"><span class="legend-dot hs-${st}"></span>${st} · ${counts[st]}</span>`).join('');
  if (refresh && $('#map-g')) {
    if (state.map.dragging) return;
    $('#map-g').innerHTML = mapSvg(hosts);
    mapFitText();
    $('#map-legend').innerHTML = legend;
    return;
  }
  $('#view').innerHTML = `
    ${pageHead('Map', 'Host dependencies, host state and service health')}
    <div class="card">
      <div class="card-head"><div class="legend" id="map-legend">${legend}</div>
        <div class="actions">${iconBtn('map-zoom-out', 'minus', 'Zoom out')}${iconBtn('map-zoom-in', 'plus', 'Zoom in')}${iconBtn('map-fit', 'fit', 'Fit to screen')}</div>
      </div>
      ${hosts.length
        ? `<div class="map-wrap" id="map-wrap"><svg xmlns="http://www.w3.org/2000/svg"><g id="map-g">${mapSvg(hosts)}</g></svg></div>
           <div class="map-help">Drag to move, scroll to zoom, click a host to open it. Dependencies come from the parents set on each host.</div>`
        : emptyState('No hosts yet')}
    </div>`;
  if (!hosts.length) return;
  mapFitText();
  mapInteractions();
  if (state.map.k) {
    mapApply();
  } else {
    // Open one zoom step further out than "fit", so more hosts fit at their usual size.
    mapFit();
    mapZoom(0.8);
  }
}

function mapApply() {
  const m = state.map;
  $('#map-g')?.setAttribute('transform', `translate(${m.x} ${m.y}) scale(${m.k})`);
}

function mapFit() {
  const g = $('#map-g'), wrap = $('#map-wrap');
  if (!g || !wrap) return;
  const bb = g.getBBox();
  const W = wrap.clientWidth, H = wrap.clientHeight, pad = 30;
  const k = Math.min(1.2, (W - 2 * pad) / Math.max(bb.width, 1), (H - 2 * pad) / Math.max(bb.height, 1));
  Object.assign(state.map, { k, x: (W - bb.width * k) / 2 - bb.x * k, y: (H - bb.height * k) / 2 - bb.y * k });
  mapApply();
}

function mapZoom(factor, cx, cy) {
  const m = state.map, wrap = $('#map-wrap');
  if (!wrap) return;
  if (cx === undefined) { cx = wrap.clientWidth / 2; cy = wrap.clientHeight / 2; }
  const k = Math.min(3, Math.max(0.15, m.k * factor));
  m.x = cx - ((cx - m.x) * k) / m.k;
  m.y = cy - ((cy - m.y) * k) / m.k;
  m.k = k;
  mapApply();
}

function mapInteractions() {
  const wrap = $('#map-wrap'), m = state.map;
  let start = null;
  wrap.addEventListener('wheel', (e) => {
    e.preventDefault();
    const r = wrap.getBoundingClientRect();
    mapZoom(Math.exp(-e.deltaY * 0.0015), e.clientX - r.left, e.clientY - r.top);
  }, { passive: false });
  wrap.addEventListener('pointerdown', (e) => {
    if (e.button === 0) start = { px: e.clientX, py: e.clientY, x: m.x, y: m.y, moved: false };
  });
  wrap.addEventListener('pointermove', (e) => {
    if (!start) return;
    const dx = e.clientX - start.px, dy = e.clientY - start.py;
    if (!start.moved && Math.hypot(dx, dy) < 4) return;
    if (!start.moved) {
      start.moved = true;
      m.dragging = true;
      wrap.setPointerCapture(e.pointerId);
      wrap.classList.add('dragging');
    }
    m.x = start.x + dx;
    m.y = start.y + dy;
    mapApply();
  });
  const end = () => {
    // Swallow the click that ends a drag so it does not open a host.
    if (start && start.moved) wrap.addEventListener('click', (ev) => { ev.preventDefault(); ev.stopPropagation(); }, { capture: true, once: true });
    start = null;
    m.dragging = false;
    wrap.classList.remove('dragging');
  };
  wrap.addEventListener('pointerup', end);
  wrap.addEventListener('pointercancel', end);
}

/* ======================================================================
 * Settings
 * ==================================================================== */

const LISTEN_MODES = [
  ['all', 'All IPv4 and IPv6 addresses', ['0.0.0.0', '::']],
  ['ipv4', 'All IPv4 addresses', ['0.0.0.0']],
  ['ipv6', 'All IPv6 addresses', ['::']],
  ['custom', 'Specific addresses', null],
];

function listenMode(addrs) {
  const key = [...addrs].sort().join(',');
  const m = LISTEN_MODES.find(([, , a]) => a && [...a].sort().join(',') === key);
  return m ? m[0] : 'custom';
}

/** URLs the interface can be reached at after a change, based on the current hostname. */
function reachableUrl(settings) {
  const host = location.hostname.replace(/^\[|\]$/g, '');
  const isV4 = /^\d+\.\d+\.\d+\.\d+$/.test(host), isV6 = host.includes(':');
  const a = settings.listen_addresses;
  const covered = isV4 ? a.includes('0.0.0.0') || a.includes(host)
    : isV6 ? a.includes('::') || a.includes(host)
    : true; // a DNS name may resolve to any of the addresses
  const shownHost = isV6 ? `[${host}]` : host;
  return { covered, url: `${location.protocol}//${shownHost}:${settings.port}/${location.hash}` };
}

function settingsForm(s) {
  const agentServer = state.agentServer || { public_key: '', ports: [] };
  const mode = listenMode(s.listen_addresses);
  return `
    <div class="card-body">
      <div id="settings-error"></div>
      <h3 class="form-section">Web interface</h3>
      <div class="form-row">
        ${field('TCP port', `<input class="input" type="number" name="port" min="1" max="65535" required value="${esc(s.port)}">`, 'Port of the web interface and the API.', true)}
        ${field('Listen on', selectInput('listen_mode', LISTEN_MODES.map(([v, l]) => [v, l]), mode))}
      </div>
      <div class="field ${mode === 'custom' ? '' : 'hidden'}" id="custom-listen">
        <label>Addresses</label>
        <textarea class="input mono" name="listen_addresses" rows="3" placeholder="192.0.2.10&#10;2001:db8::10">${esc(mode === 'custom' ? s.listen_addresses.join('\n') : '')}</textarea>
        <div class="help">One IPv4 or IPv6 address per line. The addresses must exist on this server.</div>
      </div>
      <h3 class="form-section">Agents</h3>
      <div class="field">${checkbox('agents_enabled', 'Allow Monrustic agents to connect', s.agents_enabled)}
        <div class="help">Agents report the results of hosts using active monitoring. When not allowed, every agent request is denied.
        Existing connections are closed with their next report.</div></div>
      ${field('Agent address', textInput('agent_address', s.agent_address || '', `maxlength="260" placeholder="${esc(agentAddress({ ports: agentServer.ports }))}"`),
        'Host name and port agents use to reach this server, written into the configurations generated for agents. Set it when agents connect under another name than the web interface, e.g. behind a reverse proxy. Empty: the host name in the browser and the agent port.')}
      <div class="field"><span class="label">Server public key</span>
        <div class="token-box"><span class="grow mono small">${esc(agentServer.public_key)}</span>${iconBtn('copy', 'copy', 'Copy', `data-value="${esc(agentServer.public_key)}"`)}</div>
        <div class="help">Agents connect to TCP port ${esc(agentServer.ports.join(', '))} (set in the config file) and authenticate with the
        Noise protocol (Curve25519, ChaCha20-Poly1305, BLAKE2s). Keys for the agents are generated on each host's page.</div></div>
      <h3 class="form-section">Users</h3>
      <div class="field">${checkbox('gravatar_enabled', 'Allow Gravatar profile pictures', s.gravatar_enabled)}
        <div class="help">Users without an uploaded picture get the Gravatar of their email address. Monrustic fetches the pictures
        itself, so browsers do not contact Gravatar, but the server sends a hash of each email address to gravatar.com.
        Users can always upload their own picture.</div></div>
      <h3 class="form-section">History</h3>
      ${field('Keep history (days)', `<input class="input" type="number" name="history_retention_days" min="1" max="3650" required value="${esc(s.history_retention_days)}">`,
        'Check results with their states, messages and metrics older than this are deleted to save space. Shortening it cleans up right away.', true)}
    </div>
    <div class="card-foot">
      ${btn('settings-defaults', 'Load config file defaults', 'refresh', 'btn-ghost')}
      <div class="grow"></div>
      <button class="btn btn-primary" type="submit">${ICON.check}<span>Save settings</span></button>
    </div>`;
}

/* ---------- Authentication realms (Settings) ---------- */

const LDAP_PRESETS = {
  ad: { label: 'Active Directory', user_filter: '(&(objectClass=user)(sAMAccountName={username}))', display_name_attribute: 'displayName', email_attribute: 'mail', group_attribute: 'memberOf', group_base_dn: '', group_filter: '' },
  openldap: { label: 'OpenLDAP / 389 DS (memberOf)', user_filter: '(&(objectClass=inetOrgPerson)(uid={username}))', display_name_attribute: 'displayName', email_attribute: 'mail', group_attribute: 'memberOf', group_base_dn: '', group_filter: '' },
  groups: { label: 'OpenLDAP (group search)', user_filter: '(&(objectClass=inetOrgPerson)(uid={username}))', display_name_attribute: 'cn', email_attribute: 'mail', group_attribute: '', group_base_dn: '', group_filter: '(|(&(objectClass=groupOfNames)(member={dn}))(&(objectClass=groupOfUniqueNames)(uniqueMember={dn}))(&(objectClass=posixGroup)(memberUid={username})))' },
  freeipa: { label: 'FreeIPA', user_filter: '(&(objectClass=person)(uid={username}))', display_name_attribute: 'displayName', email_attribute: 'mail', group_attribute: 'memberOf', group_base_dn: '', group_filter: '' },
};

const lines = (v) => (v || []).join('\n');
const splitLines = (v) => v.split('\n').map((x) => x.trim()).filter(Boolean);
const callbackUrl = (id) => `${location.origin}/api/auth/oidc/${id || '<id>'}/callback`;

function realmsTable(list) {
  if (!list.length) return emptyState('No external realms. Users sign in with accounts from the internal user database only.');
  return `<div class="table-wrap"><table class="tbl"><thead><tr>
      <th>Realm</th><th>Type</th><th class="hide-sm">Server</th><th>Users</th><th>Status</th><th></th></tr></thead><tbody>
    ${list.map((r) => `<tr class="${r.enabled ? '' : 'disabled'}">
      <td class="nowrap"><b>${esc(r.name)}</b><div class="addr">${esc(r.id)}</div></td>
      <td><span class="tag">${r.type === 'ldap' ? 'LDAP / AD' : 'OpenID Connect'}</span></td>
      <td class="mono small hide-sm msg">${esc(r.type === 'ldap' ? r.config.url : r.config.issuer_url)}</td>
      <td>${r.users}</td>
      <td>${r.enabled ? '<span class="tag hs-UP">enabled</span>' : '<span class="tag">disabled</span>'}</td>
      <td><div class="row-actions">
        ${iconBtn('realm-test', 'play', 'Test', `data-id="${esc(r.id)}"`)}
        ${iconBtn('realm-edit', 'edit', 'Edit', `data-id="${esc(r.id)}"`)}
        ${iconBtn('realm-delete', 'trash', 'Delete', `data-id="${esc(r.id)}" data-name="${esc(r.name)}" data-users="${r.users}"`, 'btn-danger')}
      </div></td></tr>`).join('')}
    </tbody></table></div>`;
}

async function refreshRealms() {
  state.realms = await api('GET', '/api/realms');
  if ($('#realms')) $('#realms').innerHTML = realmsTable(state.realms);
}

function realmForm(type, realm) {
  const editing = !!realm;
  const r = realm || { id: '', name: '', enabled: true, type, config: {} };
  const c = {
    ...(type === 'ldap'
      ? { url: '', starttls: false, verify_tls: true, bind_dn: '', bind_password: '', base_dn: '', ...LDAP_PRESETS.ad, timeout_s: 10 }
      : { issuer_url: '', client_id: '', client_secret: '', scopes: 'openid profile email', username_claim: 'preferred_username', email_claim: 'email', name_claim: 'name', groups_claim: 'groups', redirect_url: '' }),
    auto_create: true, default_role: 'viewer', admin_groups: [], editor_groups: [], viewer_groups: [], require_group: false,
    ...r.config,
  };
  const pw = (name, label, value, help) => field(label, `<input class="input" type="password" name="${name}" value="${esc(value)}" autocomplete="new-password">`, help);
  const ldap = `
    <h3 class="form-section">Directory</h3>
    ${editing ? '' : field('Preset', selectInput('preset', Object.entries(LDAP_PRESETS).map(([k, v]) => [k, v.label]), 'ad'), 'Fills the filter and attributes below.')}
    <div class="form-row">
      ${field('Server URL', textInput('url', c.url, 'required placeholder="ldaps://dc01.example.com:636"'), 'ldap:// or ldaps://, IPv4, IPv6 or DNS name.', true)}
      ${field('Base DN', textInput('base_dn', c.base_dn, 'required placeholder="dc=example,dc=com"'), 'Where users are searched.', true)}
    </div>
    <div class="check-row">${checkbox('starttls', 'Use StartTLS (ldap://)', c.starttls)}${checkbox('verify_tls', 'Verify TLS certificate', c.verify_tls)}</div>
    <div class="form-row">
      ${field('Bind DN', textInput('bind_dn', c.bind_dn, 'placeholder="CN=svc-monrustic,OU=Service,DC=example,DC=com"'), 'Service account for user lookups. Empty: anonymous search.')}
      ${pw('bind_password', 'Bind password', c.bind_password, editing ? 'Leave unchanged to keep the stored password.' : '')}
    </div>
    ${field('User filter', textInput('user_filter', c.user_filter, 'required class="mono"'), '{username} is replaced with the login name.', true)}
    <div class="form-row-3">
      ${field('Display name attribute', textInput('display_name_attribute', c.display_name_attribute))}
      ${field('Email attribute', textInput('email_attribute', c.email_attribute))}
      ${field('Timeout (s)', `<input class="input" type="number" name="timeout_s" min="1" max="60" value="${esc(c.timeout_s)}">`)}
    </div>
    <div class="form-row-3">
      ${field('Group attribute', textInput('group_attribute', c.group_attribute), 'On the user, e.g. memberOf.')}
      ${field('Group base DN', textInput('group_base_dn', c.group_base_dn, 'placeholder="ou=groups,dc=example,dc=com"'), 'Optional group search.')}
      ${field('Group filter', textInput('group_filter', c.group_filter, 'class="mono"'), '{dn} / {username} are replaced.')}
    </div>`;
  const oidc = `
    <h3 class="form-section">Provider</h3>
    <div class="form-row">
      ${field('Issuer URL', textInput('issuer_url', c.issuer_url, 'required placeholder="https://login.example.com/realms/main"'), 'Discovery uses /.well-known/openid-configuration.', true)}
      ${field('Scopes', textInput('scopes', c.scopes, 'required'), 'Must include openid. Add groups if your provider needs it.', true)}
    </div>
    <div class="form-row">
      ${field('Client ID', textInput('client_id', c.client_id, 'required'), '', true)}
      ${pw('client_secret', 'Client secret', c.client_secret, editing ? 'Leave unchanged to keep the stored secret.' : 'Empty for public clients (PKCE only).')}
    </div>
    ${field('Redirect URL', textInput('redirect_url', c.redirect_url, `placeholder="${esc(callbackUrl(r.id))}"`),
      'Register this callback URL at the provider. Leave empty to use the address the web interface is opened with.')}
    <div class="form-row form-row-4">
      ${field('Username claim', textInput('username_claim', c.username_claim))}
      ${field('Email claim', textInput('email_claim', c.email_claim))}
      ${field('Name claim', textInput('name_claim', c.name_claim))}
      ${field('Groups claim', textInput('groups_claim', c.groups_claim))}
    </div>`;
  openModal({
    title: editing ? `Edit realm ${r.name}` : type === 'ldap' ? 'Add LDAP / Active Directory realm' : 'Add OpenID Connect realm',
    submitLabel: editing ? 'Save' : 'Create realm',
    wide: true,
    body: `
      <div class="form-row">
        ${field('Name', textInput('name', r.name, `required maxlength="64" placeholder="${type === 'ldap' ? 'Company AD' : 'Keycloak'}"`), 'Shown on the login page.', true)}
        ${field('Realm ID', textInput('id', r.id, `required maxlength="32" pattern="[a-z0-9-]+" placeholder="${type === 'ldap' ? 'corp' : 'sso'}" ${editing ? 'disabled' : ''}`),
          'Lowercase letters, digits and -. Users are named login@id.', true)}
      </div>
      ${checkbox('enabled', 'Enabled (users can sign in through this realm)', r.enabled)}
      ${type === 'ldap' ? ldap : oidc}
      <h3 class="form-section">Users and roles</h3>
      <div class="form-row">
        ${field('Default role', selectInput('default_role', [['viewer', 'Viewer'], ['editor', 'Editor'], ['admin', 'Admin']], c.default_role), 'For users who match no group below.')}
        <div class="field"><span class="label">Accounts</span>${checkbox('auto_create', 'Create users on their first sign-in', c.auto_create)}
          ${checkbox('require_group', 'Only members of the groups below may sign in', c.require_group)}</div>
      </div>
      <div class="form-row-3">
        ${field('Admin groups', `<textarea class="input mono" name="admin_groups" rows="3">${esc(lines(c.admin_groups))}</textarea>`, 'One per line: group name or full DN.')}
        ${field('Editor groups', `<textarea class="input mono" name="editor_groups" rows="3">${esc(lines(c.editor_groups))}</textarea>`)}
        ${field('Viewer groups', `<textarea class="input mono" name="viewer_groups" rows="3">${esc(lines(c.viewer_groups))}</textarea>`)}
      </div>
      <div class="help">With group mappings, the role is updated from the groups at every sign-in (highest match wins).</div>`,
    onMount: (f) => {
      f.preset?.addEventListener('change', () => {
        const p = LDAP_PRESETS[f.preset.value];
        for (const k of ['user_filter', 'display_name_attribute', 'email_attribute', 'group_attribute', 'group_base_dn', 'group_filter']) f[k].value = p[k];
      });
      f.name.addEventListener('input', () => {
        if (!editing && !f.id.dataset.touched) f.id.value = f.name.value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32);
      });
      f.id.addEventListener('input', () => { f.id.dataset.touched = '1'; });
    },
    onSubmit: async (f) => {
      const val = (n) => f[n].value.trim();
      const config = {
        auto_create: f.auto_create.checked, default_role: val('default_role'), require_group: f.require_group.checked,
        admin_groups: splitLines(f.admin_groups.value), editor_groups: splitLines(f.editor_groups.value), viewer_groups: splitLines(f.viewer_groups.value),
      };
      if (type === 'ldap') {
        Object.assign(config, {
          url: val('url'), starttls: f.starttls.checked, verify_tls: f.verify_tls.checked, bind_dn: val('bind_dn'), bind_password: f.bind_password.value,
          base_dn: val('base_dn'), user_filter: val('user_filter'), display_name_attribute: val('display_name_attribute'), email_attribute: val('email_attribute'),
          group_attribute: val('group_attribute'), group_base_dn: val('group_base_dn'), group_filter: val('group_filter'), timeout_s: Number(val('timeout_s')) || 10,
        });
      } else {
        Object.assign(config, {
          issuer_url: val('issuer_url'), client_id: val('client_id'), client_secret: f.client_secret.value, scopes: val('scopes'),
          username_claim: val('username_claim'), email_claim: val('email_claim'), name_claim: val('name_claim'), groups_claim: val('groups_claim'), redirect_url: val('redirect_url'),
        });
      }
      const body = { id: editing ? r.id : val('id'), name: val('name'), enabled: f.enabled.checked, type, config };
      if (editing) await api('PUT', `/api/realms/${r.id}`, body); else await api('POST', '/api/realms', body);
      toast(editing ? 'Realm saved' : 'Realm created - use Test to check it', 'ok');
      await refreshRealms();
    },
  });
}

function realmTestResult(res) {
  const rows = [];
  if (res.dn) rows.push(['DN', `<span class="mono small">${esc(res.dn)}</span>`]);
  if (res.user) {
    rows.push(['Username', `<span class="mono">${esc(res.user.login)}@${esc(state.realmTesting)}</span>`]);
    rows.push(['Name', esc(res.user.display_name) || '—'], ['Email', esc(res.user.email) || '—']);
    rows.push(['Groups', res.user.groups.length ? res.user.groups.map((g) => `<span class="tag">${esc(g)}</span>`).join('') : '—']);
    rows.push(['Role', `<span class="tag role-${esc(res.role)}">${esc(res.role)}</span> <span class="muted small">(${esc(res.role_source)})</span>`]);
    if (!res.allowed) rows.push(['Sign-in', '<span class="text-crit">denied: not in a mapped group</span>']);
  }
  if (res.discovery) {
    rows.push(['Issuer', `<span class="mono small">${esc(res.discovery.issuer)}</span>`]);
    rows.push(['Authorization', `<span class="mono small">${esc(res.discovery.authorization_endpoint)}</span>`]);
    rows.push(['Callback URL', `<div class="token-box"><span class="grow mono small">${esc(res.callback_url)}</span>${iconBtn('copy', 'copy', 'Copy', `data-value="${esc(res.callback_url)}"`)}</div>`]);
  }
  return `<div class="update-state ${res.ok ? 'current' : 'unknown'}">${res.ok ? ICON.check : ICON.alert}<div><b>${res.ok ? 'Success' : 'Failed'}</b><div class="muted">${esc(res.message)}</div></div></div>
    ${rows.length ? `<dl class="kv section-gap">${rows.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>` : ''}`;
}

function realmTest(realm) {
  state.realmTesting = realm.id;
  const ldap = realm.type === 'ldap';
  openModal({
    title: `Test realm ${realm.name}`,
    submitLabel: 'Run test',
    wide: true,
    body: `${ldap ? `<div class="help">Without a username only the connection and the service account are checked. With a username the user is looked up
        and the resulting role is shown; with a password the password is checked too.</div>
      <div class="form-row section-gap">${field('Username', textInput('username', '', 'autocomplete="off"'))}
        ${field('Password', '<input class="input" type="password" name="password" autocomplete="new-password">')}</div>`
      : '<div class="help">Loads the provider configuration and shows the callback URL to register at the provider.</div>'}
      <div id="realm-test-result" class="section-gap"></div>`,
    onSubmit: async (f) => {
      $('#realm-test-result').innerHTML = '<span class="muted">Testing…</span>';
      const body = ldap ? { username: f.username.value, password: f.password.value } : {};
      $('#realm-test-result').innerHTML = realmTestResult(await api('POST', `/api/realms/${realm.id}/test`, body));
      return false;
    },
  });
}

/* ---------- Alerting (Settings) ---------- */

const WEBHOOK_KINDS = [
  ['slack', 'Slack', 'Incoming webhook URL, e.g. https://hooks.slack.com/services/…'],
  ['discord', 'Discord', 'Channel webhook URL, e.g. https://discord.com/api/webhooks/…'],
  ['teams', 'Microsoft Teams', 'Workflow ("Post to a channel when a webhook request is received") or incoming webhook URL.'],
  ['generic', 'Generic JSON', 'Receives the alert as JSON (POST). http:// is allowed for this type.'],
];
const webhookKind = (k) => WEBHOOK_KINDS.find(([v]) => v === k) || [k, k, ''];

function webhooksTable(list) {
  if (!list.length) return '<div class="muted small webhook-empty">No webhooks yet.</div>';
  return `<div class="table-wrap"><table class="tbl"><thead><tr><th>Name</th><th>Type</th><th class="hide-sm">URL</th><th>Status</th><th></th></tr></thead><tbody>
    ${list.map((w, i) => `<tr class="${w.enabled ? '' : 'disabled'}">
      <td class="nowrap"><b>${esc(w.name)}</b></td>
      <td class="nowrap"><span class="tag">${esc(webhookKind(w.kind)[1])}</span></td>
      <td class="mono small hide-sm msg">${esc(w.url)}</td>
      <td>${w.enabled ? '<span class="tag hs-UP">enabled</span>' : '<span class="tag">disabled</span>'}</td>
      <td><div class="row-actions">
        ${iconBtn('webhook-test', 'play', 'Send test message', `data-i="${i}"`)}
        ${iconBtn('webhook-edit', 'edit', 'Edit', `data-i="${i}"`)}
        ${iconBtn('webhook-delete', 'trash', 'Remove', `data-i="${i}"`, 'btn-danger')}
      </div></td></tr>`).join('')}
    </tbody></table></div>`;
}

function renderWebhooks() {
  if ($('#webhooks')) $('#webhooks').innerHTML = webhooksTable(state.webhooks);
}

function webhookForm(index) {
  const editing = index !== undefined;
  const w = editing ? state.webhooks[index] : { id: '', name: '', kind: 'slack', url: '', enabled: true };
  openModal({
    title: editing ? `Edit webhook ${w.name}` : 'Add webhook',
    submitLabel: editing ? 'Apply' : 'Add webhook',
    body: `
      <div class="form-row">
        ${field('Name', textInput('name', w.name, 'required maxlength="64" placeholder="#ops-alerts"'), '', true)}
        ${field('Type', selectInput('kind', WEBHOOK_KINDS.map(([v, l]) => [v, l]), w.kind))}
      </div>
      ${field('Webhook URL', textInput('url', w.url, 'required class="mono"'), '', true)}
      <div class="help" id="webhook-help">${esc(webhookKind(w.kind)[2])}${editing ? ' The URL is shown shortened; leave it to keep the stored one.' : ''}</div>
      <div class="section-gap">${checkbox('enabled', 'Enabled', w.enabled)}</div>`,
    onMount: (f) => f.kind.addEventListener('change', () => { $('#webhook-help').textContent = webhookKind(f.kind.value)[2]; }),
    onSubmit: async (f) => {
      if (!f.name.value.trim() || !f.url.value.trim()) throw new Error('Name and URL are required');
      const updated = { ...w, name: f.name.value.trim(), kind: f.kind.value, url: f.url.value.trim(), enabled: f.enabled.checked };
      if (editing) state.webhooks[index] = updated; else state.webhooks.push(updated);
      renderWebhooks();
      toast('Webhook changed - save the alerting settings to apply it');
    },
  });
}

function alertingForm(a, info) {
  const e = a.email, ev = a.events;
  return `
    <div class="card-body">
      <div id="alerting-error"></div>
      ${checkbox('enabled', '<b>Send alerts</b>', a.enabled)}
      <h3 class="form-section">Alert on</h3>
      <div class="check-grid">
        ${checkbox('service_problems', 'Service CRITICAL / UNKNOWN', ev.service_problems)}
        ${checkbox('service_warnings', 'Service WARNING', ev.service_warnings)}
        ${checkbox('service_recoveries', 'Service recoveries', ev.service_recoveries)}
        ${checkbox('host_down', 'Host DOWN', ev.host_down)}
        ${checkbox('host_unreachable', 'Host UNREACHABLE', ev.host_unreachable)}
        ${checkbox('host_recoveries', 'Host recoveries', ev.host_recoveries)}
      </div>
      ${checkbox('suppress_services_of_down_hosts', 'No service alerts while their host is down or unreachable', ev.suppress_services_of_down_hosts)}
      ${field('Notify after', `<input class="input" type="number" name="notify_after_checks" min="1" max="100" value="${esc(ev.notify_after_checks ?? 3)}">`, 'Consecutive failed checks required before the first notification is sent. Default: 3.')}
      ${field('Link URL', textInput('base_url', a.base_url, `placeholder="${esc(location.origin)}"`), 'Address of this web interface, used for links in alerts. Empty: no links.')}

      <h3 class="form-section">Email</h3>
      ${checkbox('email_enabled', 'Send alerts by email', e.enabled)}
      <div class="choice-cards section-gap">
        <label class="choice"><input type="radio" name="transport" value="sendmail" ${e.transport === 'sendmail' ? 'checked' : ''}>
          <div><div class="t">Local sendmail</div><div class="d">Hands alerts to the local mail server via <span class="mono">${esc(info.sendmail_path)}</span>
          ${info.sendmail_found ? '' : '<br><span class="text-crit">Not found on this server.</span>'}</div></div></label>
        <label class="choice"><input type="radio" name="transport" value="smtp" ${e.transport === 'smtp' ? 'checked' : ''}>
          <div><div class="t">SMTP relay</div><div class="d">Sends through a remote mail server, e.g. your company relay or a mail provider.</div></div></label>
      </div>
      <div id="smtp-fields" class="${e.transport === 'smtp' ? '' : 'hidden'}">
        <div class="form-row-3">
          ${field('SMTP server', textInput('smtp_host', e.smtp_host, 'placeholder="smtp.example.com"'), '', true)}
          ${field('Port', `<input class="input" type="number" name="smtp_port" min="1" max="65535" value="${esc(e.smtp_port)}">`)}
          ${field('Security', selectInput('smtp_security', [['starttls', 'STARTTLS (587)'], ['tls', 'TLS (465)'], ['none', 'None (25)']], e.smtp_security))}
        </div>
        <div class="form-row">
          ${field('Username', textInput('smtp_username', e.smtp_username, 'autocomplete="off"'), 'Empty: no authentication.')}
          ${field('Password', `<input class="input" type="password" name="smtp_password" value="${esc(e.smtp_password)}" autocomplete="new-password">`)}
        </div>
        ${checkbox('smtp_verify_tls', 'Verify the TLS certificate', e.smtp_verify_tls)}
      </div>
      <div class="form-row section-gap">
        ${field('Sender', textInput('from', e.from, 'placeholder="monrustic@example.com"'), '', true)}
        <div class="field"><label>Recipients</label><textarea class="input mono" name="recipients" rows="3" placeholder="ops@example.com">${esc(e.recipients.join('\n'))}</textarea>
          <div class="help">One address per line.</div></div>
      </div>
      <div class="email-foot">${checkbox('notify_users', 'Also send to every user with an email address', e.notify_users)}
        ${btn('alert-test-email', 'Send test email', 'play', 'btn-sm')}</div>

      <h3 class="form-section">Webhooks</h3>
      <div id="webhooks">${webhooksTable(state.webhooks)}</div>
      <div class="section-gap">${btn('webhook-add', 'Add webhook', 'plus', 'btn-sm')}</div>
    </div>
    <div class="card-foot"><div class="grow"></div><button class="btn btn-primary" type="submit">${ICON.check}<span>Save alerting</span></button></div>`;
}

function collectAlerting(f) {
  return {
    enabled: f.enabled.checked,
    base_url: f.base_url.value.trim(),
    events: {
      service_problems: f.service_problems.checked, service_warnings: f.service_warnings.checked, service_recoveries: f.service_recoveries.checked,
      host_down: f.host_down.checked, host_unreachable: f.host_unreachable.checked, host_recoveries: f.host_recoveries.checked,
      suppress_services_of_down_hosts: f.suppress_services_of_down_hosts.checked,
      notify_after_checks: Number(f.notify_after_checks.value) || 3,
    },
    email: {
      enabled: f.email_enabled.checked, transport: f.transport.value, from: f.from.value.trim(),
      recipients: f.recipients.value.split(/[\s,;]+/).filter(Boolean), notify_users: f.notify_users.checked,
      smtp_host: f.smtp_host.value.trim(), smtp_port: Number(f.smtp_port.value) || 587, smtp_security: f.smtp_security.value,
      smtp_username: f.smtp_username.value.trim(), smtp_password: f.smtp_password.value, smtp_verify_tls: f.smtp_verify_tls.checked,
    },
    webhooks: state.webhooks,
  };
}

async function alertTest(channel, label) {
  const f = $('#alerting-form');
  toast(`Sending test ${label}…`);
  const r = await api('POST', '/api/alerting/test', { settings: collectAlerting(f), channel });
  toast(r.message, r.ok ? 'ok' : 'error');
  refreshAlertLog();
}

function alertLogHtml(rows) {
  if (!rows.length) return emptyState('No alerts sent yet.');
  return `<div class="alert-log">${rows.map((r) => `<div class="alert-row">
    <span class="dot st-${r.ok ? 'OK' : 'CRITICAL'}"></span>
    <div class="grow"><div class="alert-subject">${esc(r.subject)}</div>
      <div class="muted small">${esc(r.channel)} · ${ago(r.ts)}${r.ok ? '' : ` · <span class="text-crit">${esc(r.error)}</span>`}</div></div></div>`).join('')}</div>`;
}

async function refreshAlertLog() {
  const rows = await api('GET', '/api/alerting/log');
  if ($('#alert-log')) $('#alert-log').innerHTML = alertLogHtml(rows);
}

function mountAlerting() {
  const form = $('#alerting-form');
  form.addEventListener('change', (e) => {
    if (e.target.name === 'transport') $('#smtp-fields').classList.toggle('hidden', e.target.value !== 'smtp');
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('#alerting-error');
    err.innerHTML = '';
    const submit = $('button[type=submit]', form);
    submit.disabled = true;
    try {
      const saved = await api('PUT', '/api/alerting', collectAlerting(form));
      state.alerting = saved;
      state.webhooks = saved.settings.webhooks.map((w) => ({ ...w }));
      renderWebhooks();
      toast('Alerting settings saved', 'ok');
    } catch (ex) {
      err.innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
      err.scrollIntoView({ block: 'nearest' });
    } finally {
      submit.disabled = false;
    }
  });
}

/* ======================================================================
 * Database (Settings)
 * ==================================================================== */

function databaseForm(db) {
  const isPg = db.engine === 'postgres';
  return `
    <div class="card-body">
      <div id="database-error"></div>
      <dl class="kv">
        <dt>Current engine</dt>
        <dd>${isPg
          ? '<span class="tag hs-UP">PostgreSQL</span>'
          : '<span class="tag">SQLite</span>'}</dd>
      </dl>
      <form id="database-form" novalidate class="section-gap">
        ${field('Engine', selectInput('db_engine', [['sqlite', 'SQLite (default)'], ['postgres', 'PostgreSQL']], db.engine))}
        <div id="pg-fields" class="${isPg ? '' : 'hidden'}">
          ${field('PostgreSQL connection URL',
            textInput('postgres_url', isPg ? db.postgres_url : '', 'placeholder="postgres://user:password@host:5432/dbname" autocomplete="off"'),
            'Full connection string including credentials. Example: postgres://monrustic:secret@localhost/monrustic')}
        </div>
        <div class="info-box section-gap" id="db-restart-warning">
          Saving will write the database configuration to the YAML config file and restart the
          service. The web interface will be unavailable for a few seconds.
        </div>
        <div id="database-test-result" class="section-gap"></div>
        <div class="card-foot" style="padding:0;margin-top:1rem">
          <div class="grow"></div>
          ${btn('database-test', 'Test connection', 'play', 'btn-sm btn-ghost')}
          ${btn('database-save', 'Save &amp; Restart', 'check', 'btn-sm btn-primary')}
        </div>
      </form>
    </div>`;
}

function mountDatabase() {
  const form = $('#database-form');
  if (!form) return;

  // Show / hide PostgreSQL URL field when the engine selector changes.
  form.addEventListener('change', (e) => {
    if (e.target.name === 'db_engine') {
      $('#pg-fields').classList.toggle('hidden', e.target.value !== 'postgres');
    }
  });

  // Test connection button.
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-act="database-test"]');
    if (!btn) return;
    const url = form.postgres_url?.value?.trim();
    if (!url) {
      $('#database-test-result').innerHTML = '<div class="form-error">Enter a PostgreSQL connection URL first.</div>';
      return;
    }
    btn.disabled = true;
    $('#database-test-result').innerHTML = '<span class="muted">Testing…</span>';
    try {
      const r = await api('POST', '/api/database/test', { postgres_url: url });
      $('#database-test-result').innerHTML = `<div class="update-state ${r.ok ? 'current' : 'unknown'}">${r.ok ? ICON.check : ICON.alert}<div><b>${r.ok ? 'Connection successful' : 'Connection failed'}</b><div class="muted">${esc(r.message)}</div></div></div>`;
    } catch (ex) {
      $('#database-test-result').innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
    } finally {
      btn.disabled = false;
    }
  }, { capture: false });

  // Save & Restart button.
  document.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-act="database-save"]');
    if (!btn) return;
    const engine = form.db_engine.value;
    const url = form.postgres_url?.value?.trim() || '';
    if (engine === 'postgres' && !url) {
      $('#database-error').innerHTML = '<div class="form-error">Enter a PostgreSQL connection URL.</div>';
      return;
    }
    confirmDialog(
      'Restart required',
      `Switching to <b>${esc(engine === 'postgres' ? 'PostgreSQL' : 'SQLite')}</b> will restart the service.
        The web interface will be unavailable for a few seconds. Existing monitoring data in the
        current database is <b>not</b> migrated automatically.`,
      async () => {
        btn.disabled = true;
        const err = $('#database-error');
        err.innerHTML = '';
        try {
          const r = await api('PUT', '/api/database', { engine, postgres_url: url });
          toast(r.message, 'ok');
        } catch (ex) {
          err.innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
          btn.disabled = false;
        }
      },
      'Save & Restart',
    );
  }, { capture: false });
}

async function viewSettings(_p, _q, refresh) {
  if (refresh) return;
  setCrumbs([['Settings']]);
  const [data, realmList, alerting, alertLog, agentServer, dbConfig] = await Promise.all([
    api('GET', '/api/settings'), api('GET', '/api/realms'), api('GET', '/api/alerting'), api('GET', '/api/alerting/log'),
    api('GET', '/api/agent-server'), api('GET', '/api/database'),
  ]);
  state.settingsData = data;
  state.agentServer = agentServer;
  state.realms = realmList;
  state.alerting = alerting;
  state.webhooks = alerting.settings.webhooks.map((w) => ({ ...w }));
  state.dbConfig = dbConfig;
  $('#view').innerHTML = `
    ${pageHead('Settings', 'Server settings, applied immediately without a restart')}
    <div class="grid grid-dash">
      <form class="card" id="settings-form" novalidate>
        <div class="card-head"><h2>Server</h2></div>
        <div id="settings-fields">${settingsForm(data.settings)}</div>
      </form>
      <div class="card">
        <div class="card-head"><h2>Currently listening</h2></div>
        <div class="card-body">
          <div id="active-listeners">${data.listeners.map((l) => `<div class="mono listener">${esc(l)}</div>`).join('')}</div>
          <div class="help section-gap">Settings saved here override the config file. If the web interface is no longer reachable
            after a change, run <span class="mono">monrustic-server --reset-settings</span> and restart the service to return to the config file values.</div>
        </div>
      </div>
    </div>
    <div class="card section-gap" id="database-card">
      <div class="card-head"><h2>Database</h2></div>
      ${databaseForm(dbConfig)}
    </div>
    <div class="card section-gap">
      <div class="card-head"><h2>Authentication realms</h2>
        <div class="actions">${btn('realm-add-ldap', 'Add LDAP / AD', 'plus', 'btn-sm')}${btn('realm-add-oidc', 'Add OpenID Connect', 'plus', 'btn-sm')}</div></div>
      <div class="card-body api-help muted">Let users sign in with accounts from LDAP, Active Directory or an OpenID Connect provider
        (Keycloak, Entra ID, Authentik, Google, …). The internal user database always stays available.</div>
      <div id="realms">${realmsTable(state.realms)}</div>
    </div>
    <div class="grid grid-dash section-gap">
      <form class="card" id="alerting-form" novalidate>
        <div class="card-head"><h2>Alerting</h2></div>
        ${alertingForm(alerting.settings, alerting)}
      </form>
      <div class="card">
        <div class="card-head"><h2>Recent alerts</h2><div class="actions">${iconBtn('alert-log-refresh', 'refresh', 'Refresh')}</div></div>
        <div id="alert-log">${alertLogHtml(alertLog)}</div>
      </div>
    </div>`;
  mountAlerting();
  mountDatabase();
  const form = $('#settings-form');
  form.addEventListener('change', (e) => {
    if (e.target.name === 'listen_mode') $('#custom-listen').classList.toggle('hidden', e.target.value !== 'custom');
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const err = $('#settings-error');
    err.innerHTML = '';
    const mode = LISTEN_MODES.find(([v]) => v === f.listen_mode.value);
    const body = {
      port: Number(f.port.value),
      listen_addresses: mode[2] || f.listen_addresses.value.split(/[\s,]+/).filter(Boolean),
      agents_enabled: f.agents_enabled.checked,
      agent_address: f.agent_address.value.trim(),
      history_retention_days: Number(f.history_retention_days.value),
      gravatar_enabled: f.gravatar_enabled.checked,
    };
    const before = state.settingsData.settings;
    const moved = body.port !== before.port || [...body.listen_addresses].sort().join() !== [...before.listen_addresses].sort().join();
    const save = async () => {
      const submit = $('button[type=submit]', f);
      submit.disabled = true;
      try {
        const saved = await api('PUT', '/api/settings', body);
        state.settingsData = saved;
        state.me = await api('GET', '/api/me');
        renderUserChip();
        $('#active-listeners').innerHTML = saved.listeners.map((l) => `<div class="mono listener">${esc(l)}</div>`).join('');
        toast('Settings saved', 'ok');
        if (!moved) return;
        const r = reachableUrl(saved.settings);
        const samePort = String(saved.settings.port) === (location.port || (location.protocol === 'https:' ? '443' : '80'));
        if (!r.covered) {
          err.innerHTML = `<div class="info-box"><h3>Web interface moved</h3>Monrustic no longer listens on
            <b class="mono">${esc(location.hostname)}</b>. Open it on one of the addresses listed on the right.</div>`;
        } else if (!samePort) {
          toast(`Switching to ${r.url}`, 'ok');
          setTimeout(() => { location.href = r.url; }, 1500);
        }
      } catch (ex) {
        err.innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
      } finally {
        submit.disabled = false;
      }
    };
    if (moved) {
      confirmDialog('Change listeners?', `Monrustic will listen on port <b>${esc(body.port)}</b> (${esc(mode[1])}) right away.
        Open connections on the old address keep working until they are closed.`, save, 'Apply');
    } else {
      await save();
    }
  });
}

/* ======================================================================
 * Updates
 * ==================================================================== */

const extLink = (url, label = url) => `<a class="ext-link" href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(label)} ${ICON.external}</a>`;

function updateBox(u) {
  let status;
  if (!u) status = '<span class="muted">Checking…</span>';
  else if (u.error) status = `<div class="update-state unknown">${ICON.alert}<div><b>Update status unknown</b><div class="muted">${esc(u.error)}</div></div></div>`;
  else if (u.update_available) status = `<div class="update-state available">${ICON.alert}<div><b>Version ${esc(u.latest)} is available</b><div class="muted">You are running ${esc(u.current)}. ${extLink(u.url, 'Release notes')}</div></div></div>`;
  else status = `<div class="update-state current">${ICON.check}<div><b>Monrustic is up to date</b><div class="muted">${esc(u.current)} is the latest release.</div></div></div>`;
  return `
    <dl class="kv">
      <dt>Installed version</dt><dd class="mono">${esc(state.me.version)}</dd>
      <dt>Latest release</dt><dd class="mono">${u && u.latest ? esc(u.latest) : '<span class="muted">—</span>'}${u && u.published_at ? ` <span class="muted small">(${fmtTime(Date.parse(u.published_at) / 1000)})</span>` : ''}</dd>
      <dt>Last checked</dt><dd>${u ? fmtTime(u.checked_at) : '<span class="muted">—</span>'}</dd>
    </dl>
    <div class="section-gap">${status}</div>`;
}

async function viewUpdates(_p, _q, refresh) {
  if (refresh) return;
  setCrumbs([['Updates']]);
  const about = await api('GET', '/api/about');
  $('#view').innerHTML = `
    ${pageHead('Updates', 'Version, updates and information about Monrustic')}
    <div class="grid grid-2">
      <div class="card">
        <div class="card-head"><h2>Update</h2><div class="actions">${btn('update-check', 'Check now', 'refresh', 'btn-sm')}</div></div>
        <div class="card-body"><div id="update-box">${updateBox(state.update)}</div>
          <div class="help section-gap">Releases: ${extLink(about.releases)}</div></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>About &amp; Authors</h2></div>
        <div class="card-body">
          <div class="about-head">${logo(44)}
            <div><div class="about-name">Mon<span>rustic</span> <span class="tag mono">v${esc(about.version)}</span></div><div class="muted">${esc(about.description)}</div></div></div>
          <dl class="kv section-gap">
            <dt>Author</dt><dd>${esc(about.author.name)} (${esc(about.author.handle)})<br><a href="mailto:${esc(about.author.email)}">${esc(about.author.email)}</a></dd>
            <dt>Website</dt><dd>${extLink(about.website)}</dd>
            <dt>Source</dt><dd>${extLink(about.source)}</dd>
            <dt>License</dt><dd>${esc(about.license_name)} (${esc(about.license)})<br>${extLink(about.license_url, 'Read the license')}</dd>
          </dl>
          <div class="help section-gap">Monrustic is free software: you can redistribute and modify it under the terms of the GNU Affero
          General Public License version 3. If you run a modified version as a network service, you must offer its source code
          to the users of that service. It comes without any warranty.</div>
        </div>
      </div>
    </div>`;
  if (!state.update) {
    try { state.update = await api('GET', '/api/update-check'); } catch (e) { state.update = { error: e.message, current: state.me.version }; }
    if ($('#update-box')) $('#update-box').innerHTML = updateBox(state.update);
  }
}

/* ======================================================================
 * Acknowledgements and downtimes
 * ==================================================================== */

/** Info boxes on host and service pages for an acknowledgement or a running downtime. */
function handledBoxes(x, kind) {
  let out = '';
  if (x.ack) {
    out += `<div class="handled-box ack"><span class="icon">${ICON.ack}</span><div class="grow">
      <b>Acknowledged</b> by ${esc(x.ack.author)} · ${ago(x.ack.created_at)}<div class="comment">${esc(x.ack.comment)}</div>
      <div class="muted small">Removed automatically when the state changes.</div></div>
      ${canEdit() ? btn('ack-remove', 'Remove', 'x', 'btn-sm btn-ghost', `data-kind="${kind}" data-id="${x.id}"`) : ''}</div>`;
  }
  if (x.downtime) {
    out += `<div class="handled-box dt"><span class="icon">${ICON.clock}</span><div class="grow">
      <b>In downtime${x.downtime.via === 'host' ? ' (scheduled for the host)' : ''}</b> until ${esc(fmtTime(x.downtime.end_ts))} · by ${esc(x.downtime.author)}
      <div class="comment">${esc(x.downtime.comment)}</div><div class="muted small">Checks keep running; no alerts are sent.</div></div>
      ${canEdit() ? btn('downtime-delete', 'End now', 'x', 'btn-sm btn-ghost', `data-id="${x.downtime.id}" data-name="${esc(x.name)}"`) : ''}</div>`;
  }
  return out ? `<div class="section-gap handled-boxes">${out}</div>` : '';
}

function ackForm(kind, id, name) {
  openModal({
    title: `Acknowledge ${name}`,
    submitLabel: 'Acknowledge',
    body: `
      ${field('Comment', '<textarea class="input" name="comment" rows="3" maxlength="1000" required placeholder="Looking into it, disk replacement ordered…"></textarea>', '', true)}
      <div class="help">Marks the problem as known and handled. The acknowledgement is removed automatically when the state
        changes (recovery or a different problem).${state.me.role === 'admin' ? ' Alert channels are informed if enabled under Settings → Alerting.' : ''}</div>`,
    onSubmit: async (f) => {
      await api('POST', `/api/${kind}s/${id}/acknowledge`, { comment: f.comment.value });
      toast('Problem acknowledged', 'ok');
      render(true);
    },
  });
}

/** Value for <input type="datetime-local"> in local time. */
function toLocalInput(ts) {
  const d = new Date(ts * 1000);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const DOWNTIME_DURATIONS = [[1800, '30 minutes'], [3600, '1 hour'], [7200, '2 hours'], [14400, '4 hours'], [28800, '8 hours'], [86400, '1 day'], [259200, '3 days'], [604800, '1 week'], ['custom', 'Until a date…']];

async function downtimeForm(target) {
  let picker = '';
  if (!target) {
    const [hosts, services] = await Promise.all([api('GET', '/api/hosts'), api('GET', '/api/services')]);
    picker = `
      <div class="form-row">
        ${field('For', selectInput('kind', [['host', 'A host and its services'], ['service', 'A single service']], 'host'))}
        <div class="field" id="dt-host">${'<label>Host</label>' + selectInput('host_id', hosts.map((h) => [h.id, h.name]), '')}</div>
        <div class="field hidden" id="dt-service">${'<label>Service</label>' + selectInput('service_id', services.map((x) => [x.id, `${x.host_name} / ${x.name}`]), '')}</div>
      </div>`;
  }
  const now = Math.floor(Date.now() / 1000);
  openModal({
    title: target ? `Schedule downtime for ${target.name}` : 'Schedule downtime',
    submitLabel: 'Schedule',
    body: `
      ${picker}
      ${target && target.host_id ? '<div class="help">Covers the host and all of its services.</div>' : ''}
      <div class="form-row ${target && target.host_id ? 'section-gap' : ''}">
        ${field('Start', `<input class="input" type="datetime-local" name="start" value="${toLocalInput(now)}" required>`)}
        ${field('Duration', selectInput('duration', DOWNTIME_DURATIONS, 3600))}
      </div>
      <div class="field hidden" id="dt-end"><label>End</label><input class="input" type="datetime-local" name="end" value="${toLocalInput(now + 86400)}"></div>
      ${field('Comment', '<textarea class="input" name="comment" rows="2" maxlength="1000" required placeholder="Kernel update and reboot"></textarea>', '', true)}
      <div class="help">Checks keep running during the downtime, but no alerts are sent and problems count as handled.</div>`,
    onMount: (f) => {
      f.duration.addEventListener('change', () => $('#dt-end').classList.toggle('hidden', f.duration.value !== 'custom'));
      f.kind?.addEventListener('change', () => {
        $('#dt-host').classList.toggle('hidden', f.kind.value !== 'host');
        $('#dt-service').classList.toggle('hidden', f.kind.value !== 'service');
      });
    },
    onSubmit: async (f) => {
      const start = Math.floor(new Date(f.start.value).getTime() / 1000);
      if (!start) throw new Error('Enter a valid start time');
      const end = f.duration.value === 'custom' ? Math.floor(new Date(f.end.value).getTime() / 1000) : start + Number(f.duration.value);
      if (!end) throw new Error('Enter a valid end time');
      const body = { start_ts: start, end_ts: end, comment: f.comment.value };
      if (target) Object.assign(body, target.host_id ? { host_id: target.host_id } : { service_id: target.service_id });
      else if (f.kind.value === 'host') body.host_id = Number(f.host_id.value);
      else body.service_id = Number(f.service_id.value);
      await api('POST', '/api/downtimes', body);
      toast(start > Date.now() / 1000 + 60 ? 'Downtime scheduled' : 'Downtime started', 'ok');
      render(true);
    },
  });
}

async function viewDowntimes(_p, _q, refresh) {
  const list = await api('GET', '/api/downtimes?past=true');
  setCrumbs([['Downtimes']]);
  const rank = { active: 0, scheduled: 1, ended: 2 };
  list.sort((a, b) => rank[a.status] - rank[b.status] || a.start_ts - b.start_ts);
  const table = list.length
    ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>Status</th><th>For</th><th>From</th><th>Until</th><th class="hide-sm">Comment</th><th class="hide-sm">By</th><th></th></tr></thead><tbody>
      ${list.map((d) => {
        const name = d.service_name ? `${d.host_name} / ${d.service_name}` : d.host_name;
        return `<tr class="${d.status === 'ended' ? 'disabled' : ''}">
          <td><span class="tag dt-${d.status}">${d.status}</span></td>
          <td class="nowrap">${d.service_id ? `<a href="#/services/${d.service_id}">${esc(name)}</a>` : `<a href="#/hosts/${d.host_id}">${esc(name)}</a> <span class="muted small">+ services</span>`}</td>
          <td class="nowrap muted">${fmtTime(d.start_ts)}</td>
          <td class="nowrap">${fmtTime(d.end_ts)}${d.status === 'active' ? ` <span class="muted small">(${ago(d.end_ts)})</span>` : ''}</td>
          <td class="msg hide-sm" title="${esc(d.comment)}">${esc(d.comment)}</td>
          <td class="nowrap muted hide-sm">${esc(d.author)}</td>
          <td><div class="row-actions">${canEdit() && d.status !== 'ended' ? iconBtn('downtime-delete', 'trash', d.status === 'active' ? 'End now' : 'Remove', `data-id="${d.id}" data-name="${esc(name)}"`, 'btn-danger') : ''}</div></td></tr>`;
      }).join('')}
      </tbody></table></div>`
    : emptyState('No downtimes. Schedule one before planned maintenance to avoid alerts.');
  if (refresh && $('#downtime-table')) { $('#downtime-table').innerHTML = table; return; }
  $('#view').innerHTML = `
    ${pageHead('Downtimes', 'Planned maintenance: checks keep running, alerts are paused', canEdit() ? btn('downtime-add', 'Schedule downtime', 'plus', 'btn-primary') : '')}
    <div class="card"><div id="downtime-table">${table}</div>
      <div class="map-help">Active and scheduled downtimes, and downtimes that ended in the last 7 days.</div></div>`;
}

/* ======================================================================
 * Services
 * ==================================================================== */

async function viewServices(_p, query, refresh) {
  if (!refresh && query.has('status')) state.filters.servicesStatus = query.get('status').toUpperCase();
  const all = await api('GET', '/api/services');
  setCrumbs([['Services']]);
  const st = state.filters.servicesStatus;
  const text = state.filters.services.toLowerCase();
  const counts = {};
  all.forEach((s) => { counts[s.status] = (counts[s.status] || 0) + 1; });
  const rows = all
    .filter((s) => !st || s.status === st)
    .filter((s) => !text || [s.name, s.host_name, s.check_type, s.message].join(' ').toLowerCase().includes(text))
    .sort((a, b) => SEVERITY[b.status] - SEVERITY[a.status]);
  const chips = `<div class="filters">
      <button class="chip ${st ? '' : 'active'}" data-act="status-filter" data-status="">All <span class="n">${all.length}</span></button>
      ${STATES.map((s) => `<button class="chip ${st === s ? 'active' : ''}" data-act="status-filter" data-status="${s}">${dot(s)} ${s} <span class="n">${counts[s] || 0}</span></button>`).join('')}
    </div>`;
  const table = rows.length ? servicesTable(rows, true) : emptyState(all.length ? 'No services match the filter' : 'No services yet - open a host to add services.');
  if (refresh && $('#svc-table')) {
    $('#svc-chips').innerHTML = chips;
    $('#svc-table').innerHTML = table;
    return;
  }
  $('#view').innerHTML = `
    ${pageHead('Services', 'All checks across all hosts', canEdit() ? btn('service-add', 'Add service', 'plus', 'btn-primary') : '')}
    <div class="card">
      <div class="card-head"><div id="svc-chips" class="grow">${chips}</div><input class="input search" id="svc-search" placeholder="Search…" value="${esc(state.filters.services)}"></div>
      <div id="svc-table">${table}</div>
    </div>`;
  $('#svc-search').addEventListener('input', (e) => { state.filters.services = e.target.value; viewServices(null, query, true); });
}

function paramInput(spec, value) {
  const name = `p_${spec.name}`;
  const v = value === undefined || value === null ? spec.default : value;
  switch (spec.type) {
    case 'bool':
      return `<div class="field">${checkbox(name, esc(spec.label), !!v)}${spec.help ? `<div class="help">${esc(spec.help)}</div>` : ''}</div>`;
    case 'select':
      return field(spec.label, selectInput(name, spec.options.map((o) => [o, o]), v), spec.help, spec.required);
    case 'password':
      return field(spec.label, `<input class="input" type="password" name="${name}" autocomplete="new-password" value="${esc(v ?? '')}" placeholder="${v ? '' : 'not set'}">`, spec.help || (v ? 'Leave unchanged to keep the stored secret.' : ''), spec.required);
    case 'number':
      return field(spec.label, `<input class="input" type="number" step="any" name="${name}" value="${v === null || v === undefined ? '' : esc(v)}">`, spec.help, spec.required);
    default:
      return field(spec.label, textInput(name, v ?? '', spec.required ? 'required' : ''), spec.help, spec.required);
  }
}

function readParams(form, plugin) {
  const out = {};
  for (const spec of plugin.params) {
    const el = form.elements[`p_${spec.name}`];
    if (!el) continue;
    if (spec.type === 'bool') out[spec.name] = el.checked;
    else if (spec.type === 'number') out[spec.name] = el.value === '' ? null : Number(el.value);
    else out[spec.name] = el.value;
  }
  return out;
}

async function serviceForm(svc, hostId) {
  const hosts = await api('GET', '/api/hosts');
  if (!hosts.length) { toast('Create a host first', 'error'); return; }
  const s = svc || { host_id: hostId || hosts[0].id, name: '', check_type: state.plugins[0]?.id, params: {}, interval_s: 60, timeout_s: 10, enabled: true };
  openModal({
    title: svc ? `Edit service ${svc.name}` : 'Add service',
    submitLabel: svc ? 'Save' : 'Create service',
    wide: true,
    body: `
      <div class="form-row">
        ${field('Host', selectInput('host_id', hosts.map((h) => [h.id, `${h.name} (${h.address})${h.monitoring === 'active' ? ' - active' : ''}`]), s.host_id), '', true)}
        ${field('Check type', selectInput('check_type', state.plugins.map((p) => [p.id, p.name + (p.kind === 'script' ? ' (script)' : p.kind === 'agent' ? ' (reported by the agent)' : '')]), s.check_type), '', true)}
      </div>
      <div class="help" id="plugin-desc"></div>
      <div class="form-row-3 section-gap">
        ${field('Service name', textInput('name', s.name, 'required maxlength="128"'), '', true)}
        ${field('Interval (seconds)', `<input class="input" type="number" name="interval_s" min="10" max="86400" value="${esc(s.interval_s)}">`)}
        ${field('Timeout (seconds)', `<input class="input" type="number" name="timeout_s" min="1" max="300" value="${esc(s.timeout_s)}">`)}
      </div>
      <div class="form-section">Check parameters</div>
      <div id="plugin-params" class="form-row"></div>
      ${checkbox('enabled', 'Service enabled', s.enabled)}`,
    onMount: (f) => {
      let lastAutoName = svc ? null : '';
      const renderParams = () => {
        const p = state.plugins.find((x) => x.id === f.check_type.value);
        if (!p) return;
        $('#plugin-desc', f).textContent = p.description;
        const values = p.id === s.check_type ? s.params : {};
        $('#plugin-params', f).innerHTML = p.params.map((spec) => paramInput(spec, values[spec.name])).join('') || '<div class="muted">This check has no parameters.</div>';
        if (lastAutoName !== null && (f.name.value === '' || f.name.value === lastAutoName)) {
          f.name.value = p.name;
          lastAutoName = p.name;
        }
      };
      f.check_type.addEventListener('change', renderParams);
      renderParams();
    },
    onSubmit: async (f) => {
      const plugin = state.plugins.find((x) => x.id === f.check_type.value);
      const body = {
        host_id: Number(f.host_id.value),
        name: f.name.value,
        check_type: f.check_type.value,
        params: readParams(f, plugin),
        interval_s: Number(f.interval_s.value),
        timeout_s: Number(f.timeout_s.value),
        enabled: f.enabled.checked,
      };
      if (svc) await api('PUT', `/api/services/${svc.id}`, body); else await api('POST', '/api/services', body);
      toast(svc ? 'Service saved' : 'Service created', 'ok');
      render(true);
    },
  });
}

/* ---------- Charts ---------- */

function lineChart(container, points, unit) {
  const W = Math.max(320, container.clientWidth || 800);
  const H = 200;
  const pad = { l: 48, r: 12, t: 12, b: 24 };
  if (points.length < 2) {
    container.innerHTML = emptyState('Not enough data for a chart yet');
    return;
  }
  const t0 = points[0].t;
  const t1 = points[points.length - 1].t;
  const vals = points.map((p) => p.v);
  let vmin = Math.min(0, ...vals);
  let vmax = Math.max(...vals);
  if (vmax === vmin) vmax = vmin + 1;
  vmax += (vmax - vmin) * 0.1;
  const x = (t) => pad.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - pad.l - pad.r);
  const y = (v) => pad.t + (1 - (v - vmin) / (vmax - vmin)) * (H - pad.t - pad.b);
  const line = points.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join('');
  const area = `${line}L${x(t1).toFixed(1)},${y(vmin)}L${x(t0).toFixed(1)},${y(vmin)}Z`;
  let grid = '';
  for (let i = 0; i <= 4; i++) {
    const v = vmin + ((vmax - vmin) * i) / 4;
    grid += `<line class="grid-line" x1="${pad.l}" x2="${W - pad.r}" y1="${y(v)}" y2="${y(v)}"/><text class="axis" x="${pad.l - 6}" y="${y(v) + 3}" text-anchor="end">${fmtNum(v)}</text>`;
  }
  const span = t1 - t0;
  for (let i = 0; i <= 4; i++) {
    const t = t0 + (span * i) / 4;
    const d = new Date(t * 1000);
    const label = span > 86400 * 2 ? d.toLocaleDateString([], { month: 'short', day: 'numeric' }) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    grid += `<text class="axis" x="${x(t)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === 4 ? 'end' : 'middle'}">${label}</text>`;
  }
  container.innerHTML = `
    <svg viewBox="0 0 ${W} ${H}" width="${W}" height="${H}">
      <defs><linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1"><stop class="grad-stop" offset="0" stop-opacity="0.22"/><stop class="grad-stop" offset="1" stop-opacity="0"/></linearGradient></defs>
      ${grid}<path class="area" d="${area}"/><path class="line" d="${line}"/>
      <line class="cursor hidden" y1="${pad.t}" y2="${H - pad.b}"/><circle class="cursor-dot hidden" r="4"/>
    </svg><div class="chart-tip hidden"></div>`;
  const svg = $('svg', container);
  const cur = $('.cursor', svg);
  const cdot = $('.cursor-dot', svg);
  const tip = $('.chart-tip', container);
  svg.addEventListener('mousemove', (e) => {
    const rect = svg.getBoundingClientRect();
    const mx = ((e.clientX - rect.left) / rect.width) * W;
    let best = 0;
    for (let i = 1; i < points.length; i++) if (Math.abs(x(points[i].t) - mx) < Math.abs(x(points[best].t) - mx)) best = i;
    const p = points[best];
    const px = x(p.t);
    const py = y(p.v);
    cur.setAttribute('x1', px); cur.setAttribute('x2', px);
    cdot.setAttribute('cx', px); cdot.setAttribute('cy', py);
    cur.classList.remove('hidden'); cdot.classList.remove('hidden');
    tip.classList.remove('hidden');
    tip.innerHTML = `<b>${fmtNum(p.v)} ${esc(unit)}</b><br><span class="muted">${fmtTime(p.t)}</span>`;
    const left = (px / W) * rect.width;
    tip.style.left = `${Math.min(rect.width - 170, Math.max(0, left + 12))}px`;
    tip.style.top = `${(py / H) * rect.height - 10}px`;
  });
  svg.addEventListener('mouseleave', () => { cur.classList.add('hidden'); cdot.classList.add('hidden'); tip.classList.add('hidden'); });
}

function timeline(history, hours) {
  if (!history.length) return '';
  const now = Date.now() / 1000;
  const t0 = now - hours * 3600;
  const W = 1000;
  const xs = (t) => ((Math.max(t, t0) - t0) / (now - t0)) * W;
  const rects = history.map((r, i) => {
    const next = i + 1 < history.length ? history[i + 1].ts : now;
    const x1 = xs(r.ts);
    return `<rect class="fill-${esc(r.status)}" x="${x1.toFixed(2)}" y="0" width="${Math.max(0.5, xs(next) - x1).toFixed(2)}" height="18"><title>${esc(r.status)} · ${fmtTime(r.ts)}</title></rect>`;
  }).join('');
  return `<div class="timeline"><svg viewBox="0 0 ${W} 18" preserveAspectRatio="none"><rect class="fill-PENDING" x="0" y="0" width="${W}" height="18" opacity="0.25"/>${rects}</svg></div>`;
}

async function viewService([id]) {
  const hours = state.historyHours;
  const [s, history] = await Promise.all([api('GET', `/api/services/${id}`), api('GET', `/api/services/${id}/history?hours=${hours}`)]);
  setCrumbs([['Hosts', '#/hosts'], [s.host_name, `#/hosts/${s.host_id}`], [s.name]]);
  const plugin = state.plugins.find((p) => p.id === s.check_type);
  const metricNames = [...new Set(history.flatMap((h) => h.metrics.map((m) => m.label)))];
  if (!metricNames.includes(state.metric)) state.metric = metricNames[0] || null;
  const passive = s.host_monitoring === 'passive';
  const params = Object.entries(s.params).filter(([, v]) => v !== '' && v !== null);

  $('#view').innerHTML = `
    <div class="page-head">
      <div><div class="detail-head"><div class="title"><h1>${esc(s.name)}</h1></div>${badge(s.status)}${handledMarks(s)}</div>
        <div class="sub muted">on <a href="#/hosts/${s.host_id}">${esc(s.host_name)}</a> · ${esc(plugin ? plugin.name : s.check_type)}</div></div>
      <div class="actions">
        ${canEdit() && isProblem(s.status) && !s.ack ? btn('service-ack', 'Acknowledge', 'ack', '', `data-id="${s.id}" data-name="${esc(s.host_name)} / ${esc(s.name)}"`) : ''}
        ${canEdit() ? btn('downtime-add', 'Downtime', 'clock', '', `data-service="${s.id}" data-name="${esc(s.host_name)} / ${esc(s.name)}"`) : ''}
        ${canEdit() && passive && s.enabled && s.check_type !== 'agent' ? btn('service-run', 'Run now', 'refresh', 'btn-primary', `data-id="${s.id}"`) : ''}
        ${canEdit() ? btn('service-edit', 'Edit', 'edit', '', `data-id="${s.id}"`) + btn('service-delete', 'Delete', 'trash', 'btn-danger', `data-id="${s.id}" data-name="${esc(s.name)}"`) : ''}
      </div>
    </div>
    ${handledBoxes(s, 'service')}
    <div class="grid grid-2">
      <div class="card"><div class="card-head"><h2>Status</h2></div><div class="card-body">
        <dl class="kv">
          <dt>Message</dt><dd class="pre">${esc(s.message) || '—'}</dd>
          <dt>Metrics</dt><dd>${s.metrics.map((m) => `<span class="tag">${esc(m.label)}: ${fmtNum(m.value)} ${esc(m.unit)}</span>`).join('') || '—'}</dd>
          <dt>Last check</dt><dd>${fmtTime(s.last_check)} <span class="muted">(${ago(s.last_check)})</span></dd>
          <dt>State since</dt><dd>${fmtTime(s.last_change)} <span class="muted">(${ago(s.last_change)})</span></dd>
          <dt>Next check</dt><dd>${passive && s.enabled ? `${fmtTime(s.next_check)} <span class="muted">(${ago(s.next_check)})</span>` : '<span class="muted">not scheduled by server</span>'}</dd>
        </dl>
      </div></div>
      <div class="card"><div class="card-head"><h2>Configuration</h2></div><div class="card-body">
        <dl class="kv">
          <dt>Check type</dt><dd>${esc(plugin ? plugin.name : s.check_type)} <span class="muted mono">${esc(s.check_type)}</span></dd>
          <dt>Interval</dt><dd>${dur(s.interval_s)}</dd>
          <dt>Timeout</dt><dd>${dur(s.timeout_s)}</dd>
          <dt>Enabled</dt><dd>${s.enabled ? 'yes' : 'no'}</dd>
          ${params.map(([k, v]) => {
            const spec = plugin && plugin.params.find((p) => p.name === k);
            return `<dt>${esc(spec ? spec.label : k)}</dt><dd class="mono">${esc(typeof v === 'boolean' ? (v ? 'yes' : 'no') : v)}</dd>`;
          }).join('')}
        </dl>
      </div></div>
    </div>
    <div class="card section-gap">
      <div class="card-head"><h2>History</h2>
        <div class="metric-tabs">${metricNames.map((m) => `<button class="chip ${m === state.metric ? 'active' : ''}" data-act="metric-select" data-metric="${esc(m)}">${esc(m)}</button>`).join('')}</div>
        <div class="actions filters">${[[1, '1h'], [6, '6h'], [24, '24h'], [168, '7d']].map(([h, l]) => `<button class="chip ${h === hours ? 'active' : ''}" data-act="history-hours" data-hours="${h}">${l}</button>`).join('')}</div>
      </div>
      <div class="card-body">
        ${timeline(history, hours)}
        <div class="chart section-gap" id="chart"></div>
      </div>
    </div>
    <div class="card section-gap">
      <div class="card-head"><h2>Recent results</h2><span class="muted">${history.length}</span></div>
      ${history.length ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>Time</th><th>State</th><th>Message</th><th class="hide-sm right">Duration</th></tr></thead><tbody>
        ${history.slice(-50).reverse().map((r) => `<tr><td class="nowrap muted">${fmtTime(r.ts)}</td><td>${badge(r.status)}</td><td class="msg" title="${esc(r.message)}">${esc(r.message)}</td><td class="nowrap muted hide-sm right">${fmtNum(r.duration_ms)} ms</td></tr>`).join('')}
      </tbody></table></div>` : emptyState(passive ? 'No results yet' : 'No results yet - waiting for the agent')}
    </div>`;

  if (state.metric) {
    let unit = '';
    const points = history.flatMap((h) => h.metrics.filter((m) => m.label === state.metric).map((m) => { unit = m.unit; return { t: h.ts, v: m.value }; }));
    lineChart($('#chart'), points, unit);
  } else {
    $('#chart').innerHTML = emptyState('No metrics recorded');
  }
}

/* ======================================================================
 * Host groups
 * ==================================================================== */

async function viewHostGroups() {
  const groups = await api('GET', '/api/hostgroups');
  setCrumbs([['Host Groups']]);
  $('#view').innerHTML = `
    ${pageHead('Host Groups', 'Organize hosts into logical groups', canEdit() ? btn('group-add', 'Add group', 'plus', 'btn-primary') : '')}
    ${groups.length ? `<div class="grid grid-groups">${groups.map((g) => `
      <div class="card group-card">
        <div class="name">${dot(g.status)}<a href="#/hostgroups/${g.id}">${esc(g.name)}</a>
          <span class="grow"></span>
          ${canEdit() ? iconBtn('group-edit', 'edit', 'Edit', `data-id="${g.id}"`) + iconBtn('group-delete', 'trash', 'Delete', `data-id="${g.id}" data-name="${esc(g.name)}"`, 'btn-danger') : ''}
        </div>
        <div class="meta">${esc(g.description) || '&nbsp;'}</div>
        <div class="meta">${g.hosts.length} host${g.hosts.length === 1 ? '' : 's'} ${countsChips(g.counts)}</div>
        ${statebar(g.counts)}
      </div>`).join('')}</div>` : `<div class="card">${emptyState('No host groups yet')}</div>`}`;
}

async function viewHostGroup([id]) {
  const g = await api('GET', `/api/hostgroups/${id}`);
  setCrumbs([['Host Groups', '#/hostgroups'], [g.name]]);
  $('#view').innerHTML = `
    <div class="page-head">
      <div><div class="detail-head"><div class="title">${dot(g.status)}<h1>${esc(g.name)}</h1></div></div>
        <div class="sub muted">${esc(g.description)}</div></div>
      <div class="actions">${canEdit() ? btn('group-edit', 'Edit', 'edit', '', `data-id="${g.id}"`) + btn('group-delete', 'Delete', 'trash', 'btn-danger', `data-id="${g.id}" data-name="${esc(g.name)}"`) : ''}</div>
    </div>
    <div class="card">
      <div class="card-head"><h2>Hosts</h2><span class="muted">${g.hosts.length}</span></div>
      ${g.hosts.length ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>Host</th><th>Mode</th><th>State</th></tr></thead><tbody>
        ${g.hosts.map((h) => `<tr><td><div class="name-cell">${dot(h.status)}<div><a href="#/hosts/${h.id}">${esc(h.name)}</a><div class="addr">${esc(h.address)}</div></div></div></td><td>${modeTag(h.monitoring)}</td><td>${badge(h.status)}</td></tr>`).join('')}
      </tbody></table></div>` : emptyState('This group has no hosts')}
    </div>`;
}

async function hostGroupForm(group) {
  const hosts = await api('GET', '/api/hosts');
  const g = group || { name: '', description: '', hosts: [] };
  const members = new Set(g.hosts.map((h) => h.id));
  openModal({
    title: group ? `Edit group ${group.name}` : 'Add host group',
    submitLabel: group ? 'Save' : 'Create group',
    body: `
      ${field('Name', textInput('name', g.name, 'required maxlength="128"'), '', true)}
      ${field('Description', textInput('description', g.description))}
      <div class="field"><span class="label">Hosts</span>
        ${hosts.length ? `<div class="check-list">${hosts.map((h) => `<label class="check"><input type="checkbox" name="hosts" value="${h.id}" ${members.has(h.id) ? 'checked' : ''}> ${esc(h.name)}<span class="sub">${esc(h.address)}</span></label>`).join('')}</div>` : '<div class="help">No hosts defined yet.</div>'}
      </div>`,
    onSubmit: async (f) => {
      const body = { name: f.name.value, description: f.description.value, hosts: checkedIds(f, 'hosts') };
      if (group) await api('PUT', `/api/hostgroups/${group.id}`, body); else await api('POST', '/api/hostgroups', body);
      toast(group ? 'Group saved' : 'Group created', 'ok');
      render(true);
    },
  });
}

/* ======================================================================
 * Plugins
 * ==================================================================== */

async function viewPlugins() {
  state.plugins = await api('GET', '/api/check-types');
  setCrumbs([['Check Plugins']]);
  $('#view').innerHTML = `
    ${pageHead('Check Plugins', 'Passive check types available for services', isAdmin() ? btn('plugins-reload', 'Reload plugins', 'refresh') : '')}
    <div class="info-box">
      <h3>Custom checks</h3>
      Additional passive checks can be added without recompiling: place a YAML definition (and its script) in the plugin
      directory configured in <code>monrustic.yaml</code> and click <b>Reload plugins</b>. Scripts follow the Nagios
      exit code convention (0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN).
    </div>
    <div class="grid grid-2 section-gap">
      ${state.plugins.map((p) => `
        <div class="card plugin-card">
          <div class="card-head"><h2>${esc(p.name)}</h2><span class="tag kind-${esc(p.kind)}">${esc(p.kind)}</span><span class="muted mono small">${esc(p.id)}</span></div>
          <div class="card-body">
            <div class="muted">${esc(p.description)}</div>
            ${p.params.length ? `<div class="param-list section-gap">${p.params.map((s) => `<span class="pname">${esc(s.name)}</span><span class="muted">${esc(s.type)}</span><span>${esc(s.label)}${s.default !== '' && s.default !== null ? ` <span class="muted">(default: ${esc(s.default)})</span>` : ''}</span>`).join('')}</div>` : ''}
          </div>
        </div>`).join('')}
    </div>`;
}

/* ======================================================================
 * Users & user groups
 * ==================================================================== */

const ROLE_HELP = 'Viewer: read only · Editor: manage hosts, groups and services · Admin: everything including users';

async function viewUsers() {
  if (!isAdmin()) { $('#view').innerHTML = emptyState('Administrator permissions required'); return; }
  const [users, groups] = await Promise.all([api('GET', '/api/users'), api('GET', '/api/usergroups')]);
  setCrumbs([['Users']]);
  const gname = Object.fromEntries(groups.map((g) => [g.id, g.name]));
  $('#view').innerHTML = `
    ${pageHead('Users', 'Accounts of the internal user database', btn('user-add', 'Add user', 'plus', 'btn-primary'))}
    <div class="card"><div class="table-wrap"><table class="tbl"><thead><tr>
      <th>User</th><th class="hide-sm">E-mail</th><th>Role</th><th class="hide-sm">Groups</th><th class="hide-sm">Last login</th><th></th></tr></thead><tbody>
      ${users.map((u) => `<tr class="${u.enabled ? '' : 'disabled'}">
        <td><div class="name-cell">${avatar(u)}<div>${esc(u.username)}${u.realm && u.realm !== 'local' ? ` <span class="tag">${esc(u.realm)}</span>` : ''}<div class="addr">${esc(u.display_name)}</div></div></div></td>
        <td class="hide-sm">${esc(u.email) || '<span class="muted">—</span>'}</td>
        <td><span class="tag role-${esc(u.role)}">${esc(u.role)}</span>${u.enabled ? '' : '<span class="tag">disabled</span>'}</td>
        <td class="hide-sm">${u.groups.map((g) => `<span class="tag">${esc(gname[g] || g)}</span>`).join('') || '<span class="muted">—</span>'}</td>
        <td class="muted hide-sm" title="${fmtTime(u.last_login)}">${ago(u.last_login)}</td>
        <td><div class="row-actions">${iconBtn('user-edit', 'edit', 'Edit', `data-id="${u.id}"`)}${u.id !== state.me.id ? iconBtn('user-delete', 'trash', 'Delete', `data-id="${u.id}" data-name="${esc(u.username)}"`, 'btn-danger') : ''}</div></td>
      </tr>`).join('')}
    </tbody></table></div></div>`;
}

async function userForm(user) {
  const groups = await api('GET', '/api/usergroups');
  const u = user || { username: '', display_name: '', email: '', role: 'viewer', enabled: true, groups: [] };
  const member = new Set(u.groups);
  openModal({
    title: user ? `Edit user ${user.username}` : 'Add user',
    submitLabel: user ? 'Save' : 'Create user',
    body: `
      <div class="form-row">
        ${field('Username', textInput('username', u.username, 'required maxlength="64" autocomplete="off"'), '', true)}
        ${field('Display name', textInput('display_name', u.display_name))}
      </div>
      <div class="form-row">
        ${field('E-mail', textInput('email', u.email, 'type="email"'))}
        ${user && user.realm && user.realm !== 'local'
          ? `<div class="field"><span class="label">Password</span><div class="help">Signs in through the <b>${esc(user.realm)}</b> realm; there is no local password.</div><input type="hidden" name="password" value=""></div>`
          : field(user ? 'New password' : 'Password', '<input class="input" type="password" name="password" autocomplete="new-password">', user ? 'Leave empty to keep the current password' : 'At least 8 characters', !user)}
      </div>
      ${field('Role', selectInput('role', [['viewer', 'Viewer'], ['editor', 'Editor'], ['admin', 'Administrator']], u.role), ROLE_HELP)}
      <div class="field"><span class="label">User groups</span>
        ${groups.length ? `<div class="check-list">${groups.map((g) => `<label class="check"><input type="checkbox" name="groups" value="${g.id}" ${member.has(g.id) ? 'checked' : ''}> ${esc(g.name)}<span class="sub">${esc(g.role)}</span></label>`).join('')}</div>` : '<div class="help">No user groups defined yet.</div>'}
        <div class="help">The effective role is the highest of the user's role and the roles of its groups.</div>
      </div>
      ${checkbox('enabled', 'Account enabled', u.enabled)}`,
    onSubmit: async (f) => {
      const body = {
        username: f.username.value,
        display_name: f.display_name.value,
        email: f.email.value,
        password: f.password.value,
        role: f.role.value,
        enabled: f.enabled.checked,
        groups: checkedIds(f, 'groups'),
      };
      if (user) await api('PUT', `/api/users/${user.id}`, body); else await api('POST', '/api/users', body);
      toast(user ? 'User saved' : 'User created', 'ok');
      if (user && user.id === state.me.id) state.me = await api('GET', '/api/me');
      render(true);
    },
  });
}

async function viewUserGroups() {
  if (!isAdmin()) { $('#view').innerHTML = emptyState('Administrator permissions required'); return; }
  const [groups, users] = await Promise.all([api('GET', '/api/usergroups'), api('GET', '/api/users')]);
  setCrumbs([['User Groups']]);
  const uname = Object.fromEntries(users.map((u) => [u.id, u.username]));
  $('#view').innerHTML = `
    ${pageHead('User Groups', 'Grant roles to several users at once', btn('ugroup-add', 'Add user group', 'plus', 'btn-primary'))}
    <div class="card">${groups.length ? `<div class="table-wrap"><table class="tbl"><thead><tr><th>Group</th><th>Role</th><th>Members</th><th></th></tr></thead><tbody>
      ${groups.map((g) => `<tr>
        <td><b>${esc(g.name)}</b><div class="muted small">${esc(g.description)}</div></td>
        <td><span class="tag role-${esc(g.role)}">${esc(g.role)}</span></td>
        <td>${g.members.map((m) => `<span class="tag">${esc(uname[m] || m)}</span>`).join('') || '<span class="muted">—</span>'}</td>
        <td><div class="row-actions">${iconBtn('ugroup-edit', 'edit', 'Edit', `data-id="${g.id}"`)}${iconBtn('ugroup-delete', 'trash', 'Delete', `data-id="${g.id}" data-name="${esc(g.name)}"`, 'btn-danger')}</div></td>
      </tr>`).join('')}
    </tbody></table></div>` : emptyState('No user groups yet')}</div>`;
}

async function userGroupForm(group) {
  const users = await api('GET', '/api/users');
  const g = group || { name: '', description: '', role: 'viewer', members: [] };
  const member = new Set(g.members);
  openModal({
    title: group ? `Edit user group ${group.name}` : 'Add user group',
    submitLabel: group ? 'Save' : 'Create group',
    body: `
      ${field('Name', textInput('name', g.name, 'required maxlength="128"'), '', true)}
      ${field('Description', textInput('description', g.description))}
      ${field('Role', selectInput('role', [['viewer', 'Viewer'], ['editor', 'Editor'], ['admin', 'Administrator']], g.role), ROLE_HELP)}
      <div class="field"><span class="label">Members</span>
        <div class="check-list">${users.map((u) => `<label class="check"><input type="checkbox" name="members" value="${u.id}" ${member.has(u.id) ? 'checked' : ''}> ${esc(u.username)}<span class="sub">${esc(u.display_name)}</span></label>`).join('')}</div>
      </div>`,
    onSubmit: async (f) => {
      const body = { name: f.name.value, description: f.description.value, role: f.role.value, members: checkedIds(f, 'members') };
      if (group) await api('PUT', `/api/usergroups/${group.id}`, body); else await api('POST', '/api/usergroups', body);
      toast(group ? 'User group saved' : 'User group created', 'ok');
      render(true);
    },
  });
}

/* ======================================================================
 * Account
 * ==================================================================== */

const KEY_ACCESS = [
  ['viewer', 'Read only'],
  ['editor', 'Read & write'],
  ['admin', 'Full admin access'],
];
const ROLE_RANK = { viewer: 0, editor: 1, admin: 2 };

function apiKeysTable(keys) {
  if (!keys.length) return emptyState('No API keys yet. Create one to use the Monrustic API from tools like Ansible or scripts.');
  return `<div class="table-wrap"><table class="tbl"><thead><tr>
      <th>Name</th><th>Key</th><th>Access</th><th class="hide-sm">Created</th><th class="hide-sm">Last used</th><th>Expires</th><th></th></tr></thead><tbody>
    ${keys.map((k) => `<tr class="${k.expired ? 'disabled' : ''}">
      <td class="nowrap"><b>${esc(k.name)}</b></td>
      <td class="mono nowrap">${esc(k.prefix)}…</td>
      <td><span class="tag role-${esc(k.role)}">${esc((KEY_ACCESS.find(([r]) => r === k.role) || [, k.role])[1])}</span></td>
      <td class="nowrap muted hide-sm">${fmtTime(k.created_at)}</td>
      <td class="nowrap muted hide-sm">${k.last_used ? ago(k.last_used) : 'never'}</td>
      <td class="nowrap ${k.expired ? 'text-crit' : 'muted'}">${k.expired ? 'expired' : k.expires_at ? fmtTime(k.expires_at) : 'never'}</td>
      <td><div class="row-actions">${iconBtn('apikey-delete', 'trash', 'Revoke', `data-id="${k.id}" data-name="${esc(k.name)}"`, 'btn-danger')}</div></td>
    </tr>`).join('')}
    </tbody></table></div>`;
}

async function refreshApiKeys() {
  const keys = await api('GET', '/api/me/api-keys');
  if ($('#api-keys')) $('#api-keys').innerHTML = apiKeysTable(keys);
  if ($('#api-key-count')) $('#api-key-count').textContent = keys.length;
}

function apiKeyForm() {
  const allowed = KEY_ACCESS.filter(([r]) => ROLE_RANK[r] <= ROLE_RANK[state.me.role]);
  openModal({
    title: 'Create API key',
    submitLabel: 'Create key',
    body: `
      ${field('Name', textInput('name', '', 'required maxlength="64" placeholder="ansible-prod"'), 'What the key is used for.', true)}
      <div class="form-row">
        ${field('Access', selectInput('role', allowed, 'viewer'), 'Never more than your own role allows.')}
        ${field('Expires', selectInput('expires_days', [[30, 'in 30 days'], [90, 'in 90 days'], [365, 'in 1 year'], [0, 'never']], 90))}
      </div>`,
    onSubmit: async (f) => {
      const k = await api('POST', '/api/me/api-keys', { name: f.name.value, role: f.role.value, expires_days: Number(f.expires_days.value) });
      await refreshApiKeys();
      setTimeout(() => showNewApiKey(k), 0);
    },
  });
}

/** Address agents connect to: the configured one, or the browser's host name and the first agent port. */
function agentAddress(server) {
  if (server.address) return server.address;
  const port = server.ports[0] || 7071;
  const host = location.hostname.includes(':') && !location.hostname.startsWith('[') ? `[${location.hostname}]` : location.hostname;
  return `${host}:${port}`;
}

function showAgentKey(k) {
  const config = `server: "${agentAddress(k.server)}"
server_public_key: "${k.server.public_key}"
hostname: "${k.hostname}"
private_key: "${k.private_key}"`;
  openModal({
    title: `Agent key for ${k.hostname}`,
    submitLabel: 'Done',
    wide: true,
    body: `
      <div class="info-box"><h3>Copy the configuration now</h3>The private key is shown only this once; Monrustic stores only the
      public key. Put this into <span class="mono">/etc/monrustic/agent.yaml</span> (FreeBSD: <span class="mono">/usr/local/etc/monrustic/agent.yaml</span>,
      Windows: <span class="mono">agent.yaml</span> in the installation directory) and restart the agent.</div>
      <div class="field section-gap"><span class="label">Agent configuration</span>
        <div class="token-box"><pre class="grow mono small pre">${esc(config)}</pre>${iconBtn('copy', 'copy', 'Copy', `data-value="${esc(config)}"`)}</div>
        <div class="help">${k.server.address
          ? 'The server address is set under Settings &rarr; Agents.'
          : 'Adjust the server address if agents reach Monrustic under another name than this browser, or set it once under Settings &rarr; Agents.'}</div></div>`,
    onSubmit: async () => {},
  });
}

function showNewApiKey(k) {
  const example = `curl -H "Authorization: Bearer ${k.key}" ${location.origin}/api/hosts`;
  openModal({
    title: `API key "${k.name}" created`,
    submitLabel: 'Done',
    wide: true,
    body: `
      <div class="info-box"><h3>Copy the key now</h3>It is shown only this once. Monrustic stores only a hash of it; if you lose it, create a new key.</div>
      <div class="field section-gap"><span class="label">API key</span>
        <div class="token-box"><span class="grow mono">${esc(k.key)}</span>${iconBtn('copy', 'copy', 'Copy', `data-value="${esc(k.key)}"`)}</div></div>
      <div class="field"><span class="label">Example</span>
        <div class="token-box"><span class="grow mono small">${esc(example)}</span>${iconBtn('copy', 'copy', 'Copy', `data-value="${esc(example)}"`)}</div></div>`,
    onSubmit: async () => {},
  });
}

function renderAvatarBox() {
  const box = $('#avatar-box');
  if (!box) return;
  const me = state.me;
  let text;
  if (me.avatar_source === 'upload') text = 'Your uploaded picture.';
  else if (me.avatar_source === 'gravatar') text = `Gravatar of <b>${esc(me.email)}</b> (shows your initial if there is none). Upload a picture to use your own instead.`;
  else if (me.gravatar_enabled) text = 'Upload a picture, or add an email address that has a Gravatar.';
  else text = 'Upload a picture; otherwise your initial is shown.';
  box.innerHTML = `${avatar(me, 'avatar-lg')}
    <div class="grow"><div class="avatar-text muted">${text}</div>
      <div class="avatar-actions">${btn('avatar-upload', 'Upload picture', 'plus', 'btn-sm')}
      ${me.avatar_source === 'upload' ? btn('avatar-remove', 'Remove', 'trash', 'btn-sm btn-ghost') : ''}</div></div>`;
}

/** Crops the picture to a centred square, scales it to 256x256 and uploads it as PNG. */
async function uploadAvatar(file) {
  if (!/^image\/(png|jpeg|webp|gif)$/.test(file.type)) throw new Error('Choose a PNG, JPEG, WebP or GIF picture');
  if (file.size > 15 * 1024 * 1024) throw new Error('The picture is too large');
  const dataUrl = await new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result);
    r.onerror = () => reject(new Error('Cannot read the picture'));
    r.readAsDataURL(file);
  });
  const img = new Image();
  img.src = dataUrl;
  await img.decode().catch(() => { throw new Error('This file is not a picture the browser can read'); });
  const side = Math.min(img.naturalWidth, img.naturalHeight);
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = 256;
  canvas.getContext('2d').drawImage(img, (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side, 0, 0, 256, 256);
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
  const res = await fetch('/api/me/avatar', { method: 'PUT', headers: { 'Content-Type': 'image/png' }, body: blob, credentials: 'same-origin' });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Upload failed (HTTP ${res.status})`);
  return data;
}

async function viewAccount(_p, _q, refresh) {
  if (refresh) return;
  setCrumbs([['My account']]);
  const me = state.me;
  const keys = await api('GET', '/api/me/api-keys');
  $('#view').innerHTML = `
    ${pageHead('My account', 'Your profile, password and API keys')}
    <div class="grid grid-2">
      <form class="card" id="profile-form" novalidate><div class="card-head"><h2>Profile</h2><span class="tag role-${esc(me.role)}">${esc(me.role)}</span></div><div class="card-body">
        <div id="profile-error"></div>
        <div class="avatar-box" id="avatar-box"></div>
        <input type="file" id="avatar-file" class="hidden" accept="image/png,image/jpeg,image/webp,image/gif">
        ${field('Username', textInput('username', me.username, 'disabled'), 'Only an administrator can change the username.')}
        ${field('Display name', textInput('display_name', me.display_name, 'maxlength="128" autocomplete="name"'))}
        ${field('Email', `<input class="input" type="email" name="email" value="${esc(me.email || '')}" maxlength="254" autocomplete="email" placeholder="you@example.com">`,
          me.realm && me.realm !== 'local' ? `Name and email are updated from ${me.realm} at every sign-in.` : 'Used for notifications in the future.')}
        <button class="btn btn-primary" type="submit">${ICON.check}<span>Save profile</span></button>
      </div></form>
      ${me.realm && me.realm !== 'local' ? `<div class="card"><div class="card-head"><h2>Password</h2></div><div class="card-body">
        <div class="info-box"><h3>Managed by ${esc(me.realm)}</h3>You sign in through the <b>${esc(me.realm)}</b> realm. Change your password there.</div>
      </div></div>` : `<form class="card" id="pw-form" novalidate><div class="card-head"><h2>Change password</h2></div><div class="card-body">
        <div id="pw-error"></div>
        ${field('Current password', '<input class="input" type="password" name="current" autocomplete="current-password" required>')}
        ${field('New password', '<input class="input" type="password" name="new1" autocomplete="new-password" required>', 'At least 8 characters. Your other sessions are signed out.')}
        ${field('Repeat new password', '<input class="input" type="password" name="new2" autocomplete="new-password" required>')}
        <button class="btn btn-primary" type="submit">${ICON.key}<span>Change password</span></button>
      </div></form>`}
    </div>
    <div class="card section-gap">
      <div class="card-head"><h2>API keys</h2><span class="muted" id="api-key-count">${keys.length}</span>
        <div class="actions">${btn('apikey-add', 'Create API key', 'plus', 'btn-primary btn-sm')}</div></div>
      <div class="card-body api-help muted">Use API keys to access the <span class="mono">/api</span> endpoints from external tools such as Ansible:
        send <span class="mono">Authorization: Bearer &lt;key&gt;</span>. A key acts as you, limited to its access level.
        Keys cannot change your password, profile or API keys.</div>
      <div id="api-keys">${apiKeysTable(keys)}</div>
    </div>`;

  renderAvatarBox();
  $('#avatar-file').addEventListener('change', async (e) => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    try {
      const saved = await uploadAvatar(file);
      Object.assign(state.me, saved);
      renderUserChip();
      renderAvatarBox();
      toast('Profile picture updated', 'ok');
    } catch (ex) {
      toast(ex.message, 'error');
    }
  });
  $('#profile-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    $('#profile-error').innerHTML = '';
    try {
      const saved = await api('PUT', '/api/me/profile', { display_name: f.display_name.value, email: f.email.value });
      Object.assign(state.me, saved);
      renderUserChip();
      renderAvatarBox();
      toast('Profile saved', 'ok');
    } catch (ex) {
      $('#profile-error').innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
    }
  });
  $('#pw-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const f = e.target;
    const err = $('#pw-error');
    err.innerHTML = '';
    if (f.new1.value !== f.new2.value) { err.innerHTML = '<div class="form-error">The new passwords do not match</div>'; return; }
    try {
      await api('POST', '/api/me/password', { current_password: f.current.value, new_password: f.new1.value });
      f.reset();
      state.me = await api('GET', '/api/me');
      renderBanner();
      toast('Password changed', 'ok');
    } catch (ex) {
      err.innerHTML = `<div class="form-error">${esc(ex.message)}</div>`;
    }
  });
}

boot();

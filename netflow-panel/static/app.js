'use strict';
/* NetFlow Panel frontend — AJAX only, no reloads, no external assets.
   Backend contract (same origin):
     POST /api/auth/login {username,password}   POST /api/auth/logout
     GET  /api/me                               GET  /api/health
     GET  /api/interfaces
     GET  /api/series?interface=&from=&to=&step= -> {points:[{ts,in_bytes,out_bytes,in_packets,out_packets,flows}]}
     GET  /api/daily?from=&to=                  -> {rows:[{date,interface,in_bytes,out_bytes,total_bytes}]}
     GET/POST /api/dashboards, PUT/DELETE /api/dashboards/{id}
          {name,panels:[{id,type:timeseries|stat|gauge|table|top,title,interface,x,y,w,h}]}
     GET/POST /api/users, PUT/DELETE /api/users/{id}
     GET/POST /api/keys,  PUT/DELETE /api/keys/{id}   (create returns {key} once)
     GET  /api/alerts
     GET  /api/top?stat=srcip|dstip|srcport|dstport|proto|srcas|dstas&limit=50
          -> {rows:[{key,bytes,packets,flows}],summary}
     GET  /api/flows?filter=&limit=100
          -> {rows:[{ts,src,dst,srcport,dstport,proto,bytes,packets}],summary}
     GET  /api/conversations?limit=50 -> {rows:[{src,dst,bytes,packets,flows}],summary}
     GET/POST /api/filters, PUT/DELETE /api/filters/{id}       {name,expression}
     GET/POST /api/alert-rules, PUT/DELETE /api/alert-rules/{id}
          {name,metric,threshold,cooldown_min,active}
     GET  /api/sources  -> {sources:[{name,files,newest_age_seconds,disk_percent}]}
     GET  /api/settings -> {collector_interval_seconds,bucket_retention_days,...}
   The /api/top, /api/flows and /api/conversations scans read capture files on
   the server (nfdump), so those pages show a cost note and only run on demand.
   Demo mode: with ?demo=1, any failed fetch falls back to seeded in-memory data. */

const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
const DEMO = new URLSearchParams(location.search).get('demo') === '1';

const state = {
  user: null,
  route: 'dashboards',
  routeParam: null,
  interfaces: [],
  dashboards: [],
  dashboard: null,          // currently open dashboard object
  range: '1h',              // preset key or 'custom'
  customFrom: null,
  customTo: null,
  autoRefresh: 30,          // live update like nfsen-ng, seconds
  livePaused: false,
  lastUpdated: null,
  refreshTimer: null,
  healthTimer: null,
  health: null,
  exploreInterface: '',
  exploreMetric: 'bytes',   // bytes | packets | flows
  dailyFrom: '', dailyGran: 'day',
  dailyTo: '',
  topStat: 'srcip', topLimit: 25, topResult: null, topSort: { key: 'bytes', dir: -1 },
  flowsFilter: '', flowsLimit: 50, flowsResult: null, flowsSort: { key: 'bytes', dir: -1 },
  savedFilters: [],
  convLimit: 25, convView: 'flow', convResult: null,
  demoActive: false,
  chartSeq: 0,
  charts: new Map(),        // canvas id -> chart instance
  saveTimer: null,
  renderSeq: 0,             // guards against out-of-order async renders
};

/* ============================== utilities ============================== */
function esc(v) {
  return String(v == null ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function uid(prefix) {
  return (prefix || 'id') + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}
function num(v, fallback) {
  const n = Number(v);
  return Number.isFinite(n) ? n : (fallback || 0);
}
const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
function fmtBytes(bytes) {
  let v = Math.abs(num(bytes));
  let i = 0;
  while (v >= 1000 && i < UNITS.length - 1) { v /= 1000; i++; }
  const s = v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  return (num(bytes) < 0 ? '-' : '') + s.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '') + ' ' + UNITS[i];
}
const BITS = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
function fmtBps(bits) {
  let v = Math.abs(num(bits));
  let i = 0;
  while (v >= 1000 && i < BITS.length - 1) { v /= 1000; i++; }
  const s = v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  return (num(bits) < 0 ? '-' : '') + s.replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, '') + ' ' + BITS[i];
}
function fmtCount(v) {
  v = num(v);
  if (Math.abs(v) >= 1e9) return (v / 1e9).toFixed(2) + ' B';
  if (Math.abs(v) >= 1e6) return (v / 1e6).toFixed(2) + ' M';
  if (Math.abs(v) >= 1e3) return (v / 1e3).toFixed(1) + ' K';
  return String(Math.round(v));
}
function fmtInt(v) { return Math.round(num(v)).toLocaleString('en-US'); }
function parseTs(ts) {
  if (ts == null) return NaN;
  if (typeof ts === 'number') return ts < 1e12 ? ts * 1000 : ts; // seconds or ms
  const t = Date.parse(ts);
  return Number.isNaN(t) ? NaN : t;
}
function fmtTime(ms) {
  const d = new Date(ms);
  return d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
}
function fmtDateTime(ms) {
  const d = new Date(ms);
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' }) + ' ' +
    d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
}
function fmtDateTimeFull(v) {
  const ms = parseTs(v);
  if (Number.isNaN(ms)) return v ? String(v) : '—';
  return new Date(ms).toLocaleString('en-GB', {
    year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit',
  });
}
function fmtAgo(ms) {
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 5) return 'just now';
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm ago';
  return Math.floor(s / 86400) + 'd ago';
}
function debounce(fn, ms) {
  let t = null;
  return function () { clearTimeout(t); const a = arguments, c = this; t = setTimeout(() => fn.apply(c, a), ms); };
}
function cssVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
function seriesColors() {
  return { in: cssVar('--green') || '#73bf69', out: cssVar('--blue') || '#5794f2', down: cssVar('--green') || '#73bf69', up: cssVar('--blue') || '#5794f2',
           packets: cssVar('--purple') || '#b877d9', flows: cssVar('--yellow') || '#fade2a' };
}

/* Unwrap the many shapes a list endpoint may return. */
function asList(data, keys) {
  if (Array.isArray(data)) return data;
  if (data && typeof data === 'object') {
    for (const k of keys) if (Array.isArray(data[k])) return data[k];
    if (Array.isArray(data.items)) return data.items;
    if (Array.isArray(data.data)) return data.data;
  }
  return [];
}
function ifaceName(iface) {
  if (!iface) return '';
  if (typeof iface === 'string') return iface;
  return String(iface.interface_name || iface.name || iface.interface || (iface.ifindex!=null?'if'+iface.ifindex:'') || iface.id || '');
}
function ifaceSpeedBps(iface) {
  if (!iface || typeof iface === 'string') return 0;
  if (iface.speed_bps) return num(iface.speed_bps);
  if (iface.link_speed_bps) return num(iface.link_speed_bps);
  if (iface.speed_mbps) return num(iface.speed_mbps) * 1e6;
  if (iface.speed) { // "1 Gbps" / "1000" / 1000000000
    const m = String(iface.speed).match(/([\d.]+)\s*([KMGT]?)/i);
    if (m) {
      const mult = { '': 1, K: 1e3, M: 1e6, G: 1e9, T: 1e12 }[m[2].toUpperCase()] || 1;
      const v = parseFloat(m[1]) * mult;
      return v > 0 && v < 1e6 ? v * 1e6 : v; // bare small number = Mbps
    }
  }
  return 0;
}
function findInterface(name) {
  return state.interfaces.find((i) => ifaceName(i) === name) || null;
}

/* ============================== toast / modal ============================== */
function toast(message, kind) {
  const el = document.createElement('div');
  el.className = 'toast' + (kind ? ' toast-' + kind : '');
  el.textContent = message;
  $('#toast-root').appendChild(el);
  setTimeout(() => { el.remove(); }, kind === 'err' ? 7000 : 4200);
}

/* Generic modal. fields: [{name,label,type,value,options,hint,required,placeholder,min,max,step}]
   Resolves with {name:value,...} or null when cancelled. extraHtml renders above the form. */
function openModal(opts) {
  return new Promise((resolve) => {
    const root = $('#modal-root');
    const fields = opts.fields || [];
    const fieldHtml = fields.map((f) => {
      const id = 'mf-' + f.name;
      let control;
      if (f.type === 'select') {
        control = '<select id="' + id + '" name="' + esc(f.name) + '">' +
          (f.options || []).map((o) => {
            const val = typeof o === 'object' ? o.value : o;
            const lab = typeof o === 'object' ? o.label : o;
            return '<option value="' + esc(val) + '"' + (String(val) === String(f.value) ? ' selected' : '') + '>' + esc(lab) + '</option>';
          }).join('') + '</select>';
      } else if (f.type === 'checkbox') {
        control = '<input id="' + id + '" name="' + esc(f.name) + '" type="checkbox"' + (f.value ? ' checked' : '') + ' style="width:auto;min-height:auto">';
      } else if (f.type === 'textarea') {
        control = '<textarea id="' + id + '" name="' + esc(f.name) + '" rows="3" placeholder="' + esc(f.placeholder || '') + '">' + esc(f.value || '') + '</textarea>';
      } else {
        control = '<input id="' + id + '" name="' + esc(f.name) + '" type="' + esc(f.type || 'text') + '"' +
          ' value="' + esc(f.value == null ? '' : f.value) + '" placeholder="' + esc(f.placeholder || '') + '"' +
          (f.min != null ? ' min="' + f.min + '"' : '') + (f.max != null ? ' max="' + f.max + '"' : '') +
          (f.step != null ? ' step="' + f.step + '"' : '') +
          (f.autocomplete ? ' autocomplete="' + esc(f.autocomplete) + '"' : '') + '>';
      }
      return '<label class="field"><span>' + esc(f.label) + (f.required ? ' *' : '') + '</span>' + control +
        (f.hint ? '<small>' + esc(f.hint) + '</small>' : '') + '</label>';
    }).join('');

    root.innerHTML =
      '<div class="modal-backdrop"><div class="modal' + (opts.wide ? ' modal-wide' : '') + '" role="dialog" aria-modal="true" aria-label="' + esc(opts.title) + '">' +
      '<h2>' + esc(opts.title) + '</h2>' +
      (opts.sub ? '<p class="modal-sub">' + esc(opts.sub) + '</p>' : '') +
      (opts.extraHtml || '') +
      '<form id="modal-form" novalidate>' +
      (opts.twoCol ? '<div class="form-row">' + fieldHtml + '</div>' : fieldHtml) +
      '<p class="form-error" id="modal-error" hidden></p>' +
      '<div class="modal-actions">' +
      '<button type="button" class="btn btn-ghost" data-act="cancel">Cancel</button>' +
      '<button type="submit" class="btn ' + (opts.danger ? 'btn-danger' : 'btn-primary') + '">' + esc(opts.submitLabel || 'Save') + '</button>' +
      '</div></form></div></div>';

    const backdrop = $('.modal-backdrop', root);
    const form = $('#modal-form', root);
    const first = $('input,select,textarea', form);
    if (first) setTimeout(() => first.focus(), 30);

    function close(result) {
      document.removeEventListener('keydown', onKey);
      root.innerHTML = '';
      resolve(result);
    }
    function onKey(e) { if (e.key === 'Escape') close(null); }
    document.addEventListener('keydown', onKey);
    backdrop.addEventListener('pointerdown', (e) => { if (e.target === backdrop) close(null); });
    $('[data-act="cancel"]', root).addEventListener('click', () => close(null));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const values = {};
      for (const f of fields) {
        const el = form.elements[f.name];
        if (!el) continue;
        values[f.name] = f.type === 'checkbox' ? el.checked : el.value.trim ? el.value.trim() : el.value;
      }
      for (const f of fields) {
        if (f.required && !String(values[f.name] == null ? '' : values[f.name]).trim()) {
          const err = $('#modal-error', root);
          err.textContent = f.label + ' is required.';
          err.hidden = false;
          return;
        }
      }
      close(values);
    });
    if (opts.onOpen) opts.onOpen(root);
  });
}
function confirmModal(title, message, confirmLabel) {
  return openModal({ title, sub: message, submitLabel: confirmLabel || 'Delete', danger: true })
    .then((v) => v !== null);
}

/* ============================== demo seed data ============================== */
const demo = (() => {
  let seq = 100;
  const interfaces = [
    { name: 'eth0', ifindex: 58, router_name: 'Cisco7606', in_bps: 337000000.0, out_bps: 69000000.0, description: 'WAN uplink', status: 'up', speed_bps: 1e9, mac: '52:54:00:12:34:56', ip: '203.0.113.10', in_bytes: 8.42e11, out_bytes: 3.17e11, last_seen: new Date().toISOString() },
    { name: 'eth1', ifindex: 60, router_name: 'Cisco7606', in_bps: 4410000000.0, out_bps: 2380000000.0, description: 'LAN trunk', status: 'up', speed_bps: 10e9, mac: '52:54:00:12:34:57', ip: '10.0.0.1', in_bytes: 2.96e12, out_bytes: 3.41e12, last_seen: new Date().toISOString() },
    { name: 'bond0', ifindex: 40, router_name: 'Cisco7606', in_bps: 1200000000.0, out_bps: 900000000.0, description: 'Storage bond', status: 'up', speed_bps: 20e9, mac: '52:54:00:12:34:58', ip: '172.16.0.5', in_bytes: 5.1e11, out_bytes: 4.8e11, last_seen: new Date().toISOString() },
    { name: 'wg0', ifindex: 25, router_name: 'Cisco7606', in_bps: 80000000.0, out_bps: 60000000.0, description: 'WireGuard tunnel', status: 'up', speed_bps: 1e9, mac: '', ip: '10.8.0.1', in_bytes: 6.3e10, out_bytes: 5.9e10, last_seen: new Date().toISOString() },
    { name: 'eth2', ifindex: 16, router_name: 'Cisco7606', in_bps: 0, out_bps: 0, description: 'Spare / backup', status: 'down', speed_bps: 1e9, mac: '52:54:00:12:34:59', ip: '', in_bytes: 1.2e9, out_bytes: 8.4e8, last_seen: new Date(Date.now() - 86400e3).toISOString() },
  ];
  const profile = { eth0: [0.42, 0.18], eth1: [0.55, 0.62], bond0: [0.3, 0.28], wg0: [0.12, 0.1], eth2: [0, 0] };
  // deterministic pseudo-random in [0,1) from an integer seed
  function rand(seed) {
    let x = Math.sin(seed * 127.1 + 311.7) * 43758.5453;
    return x - Math.floor(x);
  }
  function rateAt(iface, tsMs, dir) {
    const p = profile[iface] || [0.25, 0.2];
    const base = p[dir];
    if (!base) return 0;
    const speed = (interfaces.find((i) => i.name === iface) || {}).speed_bps || 1e9;
    const hour = new Date(tsMs).getHours() + new Date(tsMs).getMinutes() / 60;
    const diurnal = 0.45 + 0.55 * Math.max(0, Math.sin(((hour - 6) / 24) * Math.PI * 2)) ** 1.4;
    const wave = 0.75 + 0.25 * Math.sin(tsMs / 9e5 + dir * 2.1);
    const bucket = Math.floor(tsMs / 6e4);
    const noise = 0.72 + 0.56 * rand(bucket * 7 + dir * 131 + iface.length * 17);
    const spike = rand(bucket + dir * 977) > 0.985 ? 2.1 : 1;
    return speed * base * diurnal * wave * noise * spike;
  }
  function series(iface, fromMs, toMs, stepSec) {
    const points = [];
    const start = Math.floor(fromMs / (stepSec * 1000)) * stepSec * 1000;
    for (let ts = start; ts <= toMs; ts += stepSec * 1000) {
      const inBps = rateAt(iface, ts, 0);
      const outBps = rateAt(iface, ts, 1);
      const inBytes = Math.round((inBps / 8) * stepSec);
      const outBytes = Math.round((outBps / 8) * stepSec);
      points.push({
        ts: new Date(ts).toISOString(),
        in_bytes: inBytes, out_bytes: outBytes,
        in_packets: Math.round(inBytes / (820 + 500 * rand(ts / 6e4))),
        out_packets: Math.round(outBytes / (780 + 520 * rand(ts / 6e4 + 5))),
        flows: Math.round(40 + inBps / 2.2e6 + 90 * rand(ts / 6e4 + 9)),
      });
    }
    return points;
  }
  const store = {
    dashboards: [
      { id: 'demo-overview', name: 'Network Overview', device: 'Cisco7606', panels: [
        { id: 'p1', type: 'timeseries', title: 'WAN traffic', interface: 'eth0', x: 0, y: 0, w: 8, h: 4 },
        { id: 'p2', type: 'gauge', title: 'WAN utilisation', interface: 'eth0', x: 8, y: 0, w: 4, h: 4 },
        { id: 'p3', type: 'stat', title: 'LAN throughput', interface: 'eth1', x: 0, y: 4, w: 4, h: 3 },
        { id: 'p4', type: 'top', title: 'Top interfaces', interface: '', x: 4, y: 4, w: 4, h: 3 },
        { id: 'p5', type: 'table', title: 'Recent intervals (eth0)', interface: 'eth0', x: 8, y: 4, w: 4, h: 3 },
        { id: 'p6', type: 'timeseries', title: 'LAN traffic', interface: 'eth1', x: 0, y: 7, w: 12, h: 4 },
      ] },
      { id: 'demo-tunnels', name: 'Tunnels & Storage', device: 'edge-router-2', panels: [
        { id: 'p1', type: 'timeseries', title: 'WireGuard', interface: 'wg0', x: 0, y: 0, w: 6, h: 4 },
        { id: 'p2', type: 'timeseries', title: 'Storage bond', interface: 'bond0', x: 6, y: 0, w: 6, h: 4 },
        { id: 'p3', type: 'stat', title: 'Tunnel throughput', interface: 'wg0', x: 0, y: 4, w: 6, h: 3 },
        { id: 'p4', type: 'gauge', title: 'Bond utilisation', interface: 'bond0', x: 6, y: 4, w: 6, h: 3 },
      ] },
    ],
    users: [
      { id: 1, username: 'admin', role: 'admin', enabled: true, created_at: '2026-01-04T09:12:00Z', last_login: new Date(Date.now() - 36e5).toISOString() },
      { id: 2, username: 'noc-operator', role: 'viewer', enabled: true, created_at: '2026-02-11T14:03:00Z', last_login: new Date(Date.now() - 86400e3).toISOString() },
      { id: 3, username: 'auditor', role: 'viewer', enabled: false, created_at: '2026-03-02T08:40:00Z', last_login: null },
    ],
    devices: [
      { id: 1, name: 'Cisco7606', ip: '172.16.1.233', flow_dir: '/data/nfsen-ng/live/Cisco7606', udp_port: 9996,
        description: 'Core router — main flow exporter', active: 1, interfaces: 5, dashboards: 1, connected: true, status: 'connected' },
      { id: 2, name: 'edge-router-2', ip: '172.16.1.240', flow_dir: '/data/nfsen-ng/live/edge-router-2', udp_port: 9996,
        description: 'Edge router', active: 1, interfaces: 0, dashboards: 1, connected: false, status: 'configured' },
    ],
    keys: [
      { id: 1, name: 'grafana-exporter', prefix: 'nfk_live_9f2c', role: 'viewer', enabled: true, created_at: '2026-01-20T10:00:00Z', last_used_at: new Date(Date.now() - 42e4).toISOString(), expires_at: null },
      { id: 2, name: 'billing-sync', prefix: 'nfk_live_41ab', role: 'viewer', enabled: true, created_at: '2026-04-08T16:22:00Z', last_used_at: new Date(Date.now() - 7200e3).toISOString(), expires_at: '2027-04-08T00:00:00Z' },
    ],
  };
  /* ---- nfsen-ng parity demo data: top / flows / conversations / filters /
         alert rules / sources / settings, all derived from one seeded
         flow-record set so the pages agree with each other. ---- */
  const filterStore = [
    { id: 1, name: 'HTTPS traffic', expression: 'proto tcp and dst port 443' },
    { id: 2, name: 'DNS queries', expression: 'dst port 53' },
    { id: 3, name: 'Internal sources', expression: 'src net 10.0.0.0/8' },
  ];
  const alertRuleStore = [
    { id: 1, name: 'WAN volume spike', metric: 'bytes', threshold: 5000000000, cooldown_min: 30, active: 1 },
    { id: 2, name: 'Flow gap', metric: 'gap_seconds', threshold: 600, cooldown_min: 15, active: 1 },
    { id: 3, name: 'Disk almost full', metric: 'disk_percent', threshold: 85, cooldown_min: 60, active: 0 },
  ];
  let flowData = null;
  function demoFlowRecords() {
    if (flowData) return flowData;
    const inside = ['10.0.0.11', '10.0.0.12', '10.0.0.21', '10.0.0.35', '10.0.0.50', '10.0.1.15', '172.16.0.20', '172.16.0.31'];
    const services = [
      { host: '203.0.113.25', port: 443, proto: 'tcp', as: 15169, weight: 30 },
      { host: '203.0.113.80', port: 80, proto: 'tcp', as: 13335, weight: 14 },
      { host: '198.51.100.53', port: 53, proto: 'udp', as: 13335, weight: 16 },
      { host: '192.0.2.140', port: 443, proto: 'tcp', as: 16509, weight: 12 },
      { host: '198.51.100.22', port: 22, proto: 'tcp', as: 64512, weight: 5 },
      { host: '203.0.113.110', port: 993, proto: 'tcp', as: 15169, weight: 6 },
      { host: '192.0.2.25', port: 25, proto: 'tcp', as: 8075, weight: 4 },
      { host: '198.51.100.123', port: 123, proto: 'udp', as: 64512, weight: 5 },
      { host: '203.0.113.200', port: 3389, proto: 'tcp', as: 8075, weight: 4 },
      { host: '192.0.2.161', port: 161, proto: 'udp', as: 64512, weight: 4 },
    ];
    const totalWeight = services.reduce((s, x) => s + x.weight, 0);
    const now = Date.now();
    const rows = [];
    for (let i = 0; i < 460; i++) {
      let pick = rand(i * 13 + 7) * totalWeight;
      let svc = services[0];
      for (const s of services) { pick -= s.weight; if (pick <= 0) { svc = s; break; } }
      const local = inside[Math.floor(rand(i * 29 + 3) * inside.length) % inside.length];
      const inbound = rand(i * 37 + 11) > 0.42; // most bytes flow inwards
      const heavy = Math.pow(rand(i * 41 + 5), 3);
      const bytes = Math.round(900 + heavy * 9.5e7 + rand(i * 43) * 4e5);
      const packets = Math.max(1, Math.round(bytes / (480 + rand(i * 47) * 920)));
      const ephemeral = 1024 + Math.floor(rand(i * 53) * 64000);
      rows.push({
        ts: new Date(now - Math.floor(rand(i * 59 + 1) * 2 * 3600e3)).toISOString(),
        src: inbound ? svc.host : local,
        dst: inbound ? local : svc.host,
        srcport: inbound ? svc.port : ephemeral,
        dstport: inbound ? ephemeral : svc.port,
        proto: svc.proto,
        bytes, packets, flows: 1,
        srcas: inbound ? svc.as : 64500,
        dstas: inbound ? 64500 : svc.as,
      });
    }
    // a little ICMP noise
    for (let i = 0; i < 14; i++) {
      rows.push({
        ts: new Date(now - Math.floor(rand(i * 61 + 2) * 3600e3)).toISOString(),
        src: inside[i % inside.length], dst: services[i % services.length].host,
        srcport: 0, dstport: 0, proto: 'icmp',
        bytes: 512 + Math.floor(rand(i * 67) * 8192), packets: 8 + Math.floor(rand(i * 71) * 40),
        flows: 1, srcas: 64500, dstas: services[i % services.length].as,
      });
    }
    rows.sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
    flowData = rows;
    return rows;
  }
  function ipInNet(ip, net) {
    const m = String(net).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d{1,2})$/);
    const p = String(ip).split('.').map(Number);
    if (!m || p.length !== 4 || p.some(Number.isNaN)) return false;
    const base = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
    const bits = Number(m[5]);
    const toInt = (a) => ((a[0] << 24) >>> 0) + (a[1] << 16) + (a[2] << 8) + a[3];
    if (bits === 0) return true;
    const mask = (0xffffffff << (32 - bits)) >>> 0;
    return (toInt(p) & mask) === (toInt(base) & mask);
  }
  /* Tolerant demo filter parser: proto / src|dst port / port / src|dst ip|host /
     host / src|dst net CIDR, joined with "and". Unknown terms are ignored. */
  function demoFilterMatch(f, expression) {
    const e = String(expression || '').trim().toLowerCase();
    if (!e) return true;
    const proto = e.match(/proto\s+(tcp|udp|icmp)/);
    if (proto && f.proto !== proto[1]) return false;
    const dstPort = e.match(/dst\s+port\s+(\d+)/);
    const srcPort = e.match(/src\s+port\s+(\d+)/);
    if (dstPort && Number(f.dstport) !== Number(dstPort[1])) return false;
    if (srcPort && Number(f.srcport) !== Number(srcPort[1])) return false;
    if (!dstPort && !srcPort) {
      const anyPort = e.match(/(?:^|\s)port\s+(\d+)/);
      if (anyPort && Number(f.srcport) !== Number(anyPort[1]) && Number(f.dstport) !== Number(anyPort[1])) return false;
    }
    const ipRe = '(\\d{1,3}(?:\\.\\d{1,3}){3})';
    const srcIp = e.match(new RegExp('src\\s+(?:ip|host)\\s+' + ipRe));
    const dstIp = e.match(new RegExp('dst\\s+(?:ip|host)\\s+' + ipRe));
    if (srcIp && f.src !== srcIp[1]) return false;
    if (dstIp && f.dst !== dstIp[1]) return false;
    if (!srcIp && !dstIp) {
      const host = e.match(new RegExp('(?:^|\\s)host\\s+' + ipRe));
      if (host && f.src !== host[1] && f.dst !== host[1]) return false;
    }
    const srcNet = e.match(new RegExp('src\\s+net\\s+' + ipRe + '\\/(\\d{1,2})'));
    const dstNet = e.match(new RegExp('dst\\s+net\\s+' + ipRe + '\\/(\\d{1,2})'));
    if (srcNet && !ipInNet(f.src, srcNet[1] + '/' + srcNet[2])) return false;
    if (dstNet && !ipInNet(f.dst, dstNet[1] + '/' + dstNet[2])) return false;
    return true;
  }
  function demoAggregate(keyFn, limit, filterExpr) {
    const map = new Map();
    for (const f of demoFlowRecords()) {
      if (filterExpr && !demoFilterMatch(f, filterExpr)) continue;
      const key = keyFn(f);
      if (!map.has(key)) map.set(key, { key, src: f.src, dst: f.dst, bytes: 0, packets: 0, flows: 0 });
      const r = map.get(key);
      r.bytes += f.bytes; r.packets += f.packets; r.flows += 1;
    }
    const rows = Array.from(map.values()).sort((a, b) => b.bytes - a.bytes).slice(0, limit);
    return { rows, summary: { files: 20, total_bytes: rows.reduce((s, r) => s + r.bytes, 0) } };
  }
  function clone(v) { return JSON.parse(JSON.stringify(v)); }
  function fail(status, message) {
    const e = new Error(message);
    e.status = status;
    throw e;
  }
  async function handle(method, path, body) {
    await new Promise((r) => setTimeout(r, 90)); // feel like a real request
    const url = new URL(path, location.origin);
    const p = url.pathname;
    const q = url.searchParams;
    const loggedIn = sessionStorage.getItem('netflow-demo-session') === '1';

    if (p === '/api/auth/login' && method === 'POST') {
      if (!body || !body.username || !body.password) fail(400, 'Username and password are required.');
      sessionStorage.setItem('netflow-demo-session', '1');
      return { user: { id: 1, username: body.username, role: 'admin' } };
    }
    if (p === '/api/auth/logout' && method === 'POST') {
      sessionStorage.removeItem('netflow-demo-session');
      return { ok: true };
    }
    if (p === '/api/me') {
      if (!loggedIn) fail(401, 'Not signed in.');
      return { user: { id: 1, username: 'admin', role: 'admin' } };
    }
    if (p === '/api/health') {
      const now = Date.now();
      return {
        status: 'ok', collector: 'running', version: 'demo-1.0.0',
        uptime_seconds: 86400 * 6 + 4210,
        last_flow_at: new Date(now - 4000).toISOString(),
        gap_seconds: 4, flows_per_sec: 1840, packets_per_sec: 96200,
        dropped_flows: 12, database: 'ok', interfaces: interfaces.length,
        storage_bytes: 4.72e9,
      };
    }
    if (p === '/api/interfaces') return { interfaces: clone(interfaces) };
    const metaMatch = p.match(/^\/api\/interface-meta(?:\/(.+))?$/);
    if (metaMatch) {
      const id = metaMatch[1] ? Number(decodeURIComponent(metaMatch[1])) : null;
      if (method === 'GET') {
        const term = (q.get('q') || '').toLowerCase();
        return { interfaces: clone(interfaces.filter((i) => !term ||
          String(i.ifindex).includes(term) || (i.name || '').toLowerCase().includes(term) ||
          (i.description || '').toLowerCase().includes(term))) };
      }
      if (method === 'POST' || method === 'PUT') {
        const idx = method === 'PUT' ? id : Number(body && body.ifindex);
        const name = String((body && (body.interface_name || body.name)) || '').trim();
        if (!idx || idx < 1) fail(400, 'ifIndex must be a number');
        if (!name) fail(400, 'interface name is required');
        const ex = interfaces.find((i) => i.ifindex === idx);
        if (method === 'POST' && ex) fail(409, 'ifIndex ' + idx + ' already exists; edit it instead');
        if (ex) { ex.name = name; ex.description = (body && body.description) || '';
          ex.router_name = (body && body.router_name) || ex.router_name; ex.manual = true; }
        else interfaces.push({ name, ifindex: idx, router_name: (body && body.router_name) || 'Cisco7606',
          description: (body && body.description) || '', status: 'down', manual: true,
          in_bps: 0, out_bps: 0, in_bytes: 0, out_bytes: 0, last_seen: null });
        interfaces.sort((a, b) => a.ifindex - b.ifindex);
        return { ok: true, ifindex: idx };
      }
      if (method === 'DELETE' && id != null) {
        const i = interfaces.findIndex((x) => x.ifindex === id);
        if (i >= 0) interfaces.splice(i, 1);
        return { ok: true };
      }
    }
    if (p === '/api/series') {
      const iface = q.get('interface') || 'eth0';
      const to = parseTs(q.get('to')) || Date.now();
      const from = parseTs(q.get('from')) || to - 3600e3;
      const step = Math.max(5, num(q.get('step'), 60));
      return { interface: iface, points: series(iface, from, to, step) };
    }
    if (p === '/api/daily' || p === '/api/usage') {
      const to = parseTs(q.get('to')) || Date.now();
      const from = parseTs(q.get('from')) || to - 14 * 86400e3;
      const rows = [];
      for (let d = Math.floor(from / 86400e3) * 86400e3; d <= to; d += 86400e3) {
        const date = new Date(d).toISOString().slice(0, 10);
        for (const iface of interfaces) {
          if (iface.status === 'down' && rand(d / 86400e3) > 0.2) continue;
          const dayFactor = 0.65 + 0.7 * rand(d / 86400e3 + iface.name.length);
          const speed = iface.speed_bps;
          const inB = Math.round(speed / 8 * 86400 * (profile[iface.name][0] * 0.42) * dayFactor);
          const outB = Math.round(speed / 8 * 86400 * (profile[iface.name][1] * 0.42) * dayFactor);
          rows.push({ date, interface: iface.name, in_bytes: inB, out_bytes: outB, total_bytes: inB + outB });
        }
      }
      return { rows };
    }
    if (p === '/api/alerts') {
      return { alerts: [
        { id: 1, severity: 'warning', title: 'eth0 utilisation above 80%', message: 'WAN uplink peaked at 86% for 5 minutes.', interface: 'eth0', created_at: new Date(Date.now() - 2 * 3600e3).toISOString(), status: 'active' },
        { id: 2, severity: 'info', title: 'Collector restarted', message: 'Flow collector restarted and resumed without packet loss.', interface: '', created_at: new Date(Date.now() - 26 * 3600e3).toISOString(), status: 'resolved' },
        { id: 3, severity: 'critical', title: 'eth2 link down', message: 'Spare interface eth2 has been down for more than 24 hours.', interface: 'eth2', created_at: new Date(Date.now() - 30 * 3600e3).toISOString(), status: 'active' },
      ] };
    }
    const dashMatch = p.match(/^\/api\/dashboards(?:\/(.+))?$/);
    if (dashMatch) {
      const id = dashMatch[1] ? decodeURIComponent(dashMatch[1]) : null;
      if (method === 'GET' && !id) return { dashboards: clone(store.dashboards) };
      if (method === 'GET' && id) {
        const d = store.dashboards.find((x) => String(x.id) === id);
        if (!d) fail(404, 'Dashboard not found.');
        return clone(d);
      }
      if (method === 'POST') {
        const d = { id: 'demo-' + (++seq), name: (body && body.name) || 'Untitled dashboard', device: (body && body.device) || '', panels: (body && body.panels) || [] };
        store.dashboards.push(d);
        return clone(d);
      }
      if (method === 'PUT' && id) {
        const i = store.dashboards.findIndex((x) => String(x.id) === id);
        if (i < 0) fail(404, 'Dashboard not found.');
        store.dashboards[i] = Object.assign({}, store.dashboards[i], clone(body || {}), { id: store.dashboards[i].id });
        return clone(store.dashboards[i]);
      }
      if (method === 'DELETE' && id) {
        store.dashboards = store.dashboards.filter((x) => String(x.id) !== id);
        return { ok: true };
      }
    }
    const devMatch = p.match(/^\/api\/devices(?:\/(.+))?$/);
    if (devMatch) {
      const id = devMatch[1] ? Number(decodeURIComponent(devMatch[1])) : null;
      if (method === 'GET') return { devices: clone(store.devices) };
      if (method === 'POST' || method === 'PUT') {
        const name = String((body && body.name) || '').trim();
        if (!name) fail(400, 'device name is required');
        if (store.devices.some((d) => d.name === name && d.id !== id)) fail(409, "device '" + name + "' already exists");
        const fields = { name, ip: (body && body.ip) || '', flow_dir: (body && body.flow_dir) || '',
          udp_port: Number((body && body.udp_port) || 9996), description: (body && body.description) || '',
          active: body && body.active != null ? Number(body.active) : 1 };
        if (method === 'POST') {
          const d = Object.assign({ id: ++seq, interfaces: 0, dashboards: 0, connected: false, status: 'configured' }, fields);
          store.devices.push(d);
          return { ok: true, id: d.id };
        }
        const d = store.devices.find((x) => x.id === id);
        if (!d) fail(404, 'Device not found.');
        Object.assign(d, fields);
        d.status = !d.active ? 'disabled' : (d.connected ? 'connected' : 'configured');
        return { ok: true, id: d.id };
      }
      if (method === 'DELETE' && id != null) {
        store.devices = store.devices.filter((d) => d.id !== id);
        return { ok: true };
      }
    }
    const userMatch = p.match(/^\/api\/users(?:\/(.+))?$/);
    if (userMatch) {
      const id = userMatch[1] ? decodeURIComponent(userMatch[1]) : null;
      if (method === 'GET') return { users: clone(store.users) };
      if (method === 'POST') {
        const u = { id: ++seq, username: body.username, role: body.role || 'viewer',
          enabled: body.enabled !== false, created_at: new Date().toISOString(), last_login: null };
        store.users.push(u);
        return clone(u);
      }
      if (method === 'PUT' && id) {
        const u = store.users.find((x) => String(x.id) === id);
        if (!u) fail(404, 'User not found.');
        Object.assign(u, { username: body.username || u.username, role: body.role || u.role,
          enabled: body.enabled == null ? u.enabled : !!body.enabled });
        return clone(u);
      }
      if (method === 'DELETE' && id) {
        store.users = store.users.filter((x) => String(x.id) !== id);
        return { ok: true };
      }
    }
    const keyMatch = p.match(/^\/api\/keys(?:\/(.+))?$/);
    if (keyMatch) {
      const id = keyMatch[1] ? decodeURIComponent(keyMatch[1]) : null;
      if (method === 'GET') return { keys: clone(store.keys) };
      if (method === 'POST') {
        const secret = 'nfk_live_' + Math.random().toString(36).slice(2, 10) + Math.random().toString(36).slice(2, 18);
        const k = { id: ++seq, name: (body && body.name) || 'Unnamed key', prefix: secret.slice(0, 13),
          role: (body && body.role) || 'viewer', enabled: true,
          created_at: new Date().toISOString(), last_used_at: null,
          expires_at: (body && body.expires_at) || null };
        store.keys.push(k);
        return Object.assign(clone(k), { key: secret });
      }
      if (method === 'PUT' && id) {
        const k = store.keys.find((x) => String(x.id) === id);
        if (!k) fail(404, 'API key not found.');
        Object.assign(k, { name: (body && body.name) || k.name,
          enabled: !body || body.enabled == null ? k.enabled : !!body.enabled,
          expires_at: body && 'expires_at' in body ? body.expires_at : k.expires_at });
        return clone(k);
      }
      if (method === 'DELETE' && id) {
        store.keys = store.keys.filter((x) => String(x.id) !== id);
        return { ok: true };
      }
    }
    if (p === '/api/top') {
      const stat = q.get('stat') || 'srcip';
      const limit = Math.max(1, Math.min(1000, num(q.get('limit'), 50)));
      const keyFn = {
        srcip: (f) => f.src, dstip: (f) => f.dst,
        srcport: (f) => String(f.srcport), dstport: (f) => String(f.dstport),
        proto: (f) => f.proto, srcas: (f) => String(f.srcas), dstas: (f) => String(f.dstas),
      }[stat] || ((f) => f.src);
      const out = demoAggregate(keyFn, limit, '');
      return { rows: out.rows.map((r) => ({ key: r.key, bytes: r.bytes, packets: r.packets, flows: r.flows })), summary: out.summary };
    }
    if (p === '/api/flows') {
      const limit = Math.max(1, Math.min(1000, num(q.get('limit'), 100)));
      const filter = q.get('filter') || '';
      const matched = demoFlowRecords().filter((f) => demoFilterMatch(f, filter));
      const rows = matched.slice().sort((a, b) => b.bytes - a.bytes).slice(0, limit)
        .map((f) => ({ ts: f.ts, src: f.src, dst: f.dst, srcport: f.srcport, dstport: f.dstport,
          proto: f.proto, bytes: f.bytes, packets: f.packets }));
      return { rows, summary: { files: 20, matched: matched.length,
        total_bytes: rows.reduce((s, r) => s + r.bytes, 0) } };
    }
    if (p === '/api/conversations') {
      const limit = Math.max(1, Math.min(1000, num(q.get('limit'), 50)));
      const out = demoAggregate((f) => f.src + '|' + f.dst, limit, '');
      return { rows: out.rows.map((r) => ({ src: r.src, dst: r.dst, bytes: r.bytes, packets: r.packets, flows: r.flows })),
        summary: out.summary };
    }
    if (p === '/api/sources') {
      return { sources: [
        { name: 'Cisco7606', files: 6720, newest_age_seconds: 47, disk_percent: 63 },
        { name: 'edge-router-2', files: 6412, newest_age_seconds: 132, disk_percent: 81 },
      ] };
    }
    if (p === '/api/db-size') {
      return { retention: { raw_bucket_days: 14, hourly_days: 400, daily: 'forever' },
        tables: { buckets: { rows: 40320, bytes: 5242880 }, hourly: { rows: 9600, bytes: 1048576 },
          daily: { rows: 400, bytes: 65536 }, collected_files: { rows: 6720, bytes: 262144 },
          rollup_verified: { rows: 400, bytes: 65536 } },
        traffic_tables_bytes: 6684672, oldest_daily: '2025-01-01', verified_days: 400 };
    }
    if (p === '/api/settings') {
      return { collector_interval_seconds: 180, bucket_retention_days: 14,
        daily_retention: 'forever', gap_threshold_seconds: 600,
        disk_warning_percent: 80, nflow_dir: '/data/nfsen-ng/live/Cisco7606' };
    }
    const filterMatch = p.match(/^\/api\/filters(?:\/(.+))?$/);
    if (filterMatch) {
      const id = filterMatch[1] ? decodeURIComponent(filterMatch[1]) : null;
      if (method === 'GET') return { rows: clone(filterStore) };
      if (method === 'POST') {
        if (!body || !body.name || !body.expression) fail(400, 'Name and expression are required.');
        const f = { id: ++seq, name: body.name, expression: body.expression };
        filterStore.push(f);
        return clone(f);
      }
      if (method === 'PUT' && id) {
        const f = filterStore.find((x) => String(x.id) === id);
        if (!f) fail(404, 'Saved filter not found.');
        f.name = (body && body.name) || f.name;
        f.expression = (body && body.expression) || f.expression;
        return clone(f);
      }
      if (method === 'DELETE' && id) {
        const i = filterStore.findIndex((x) => String(x.id) === id);
        if (i >= 0) filterStore.splice(i, 1);
        return { ok: true };
      }
    }
    const ruleMatch = p.match(/^\/api\/alert-rules(?:\/(.+))?$/);
    if (ruleMatch) {
      const id = ruleMatch[1] ? decodeURIComponent(ruleMatch[1]) : null;
      if (method === 'GET') return { rows: clone(alertRuleStore) };
      if (method === 'POST') {
        if (!body || !body.name) fail(400, 'Name is required.');
        const r = { id: ++seq, name: body.name, metric: body.metric || 'bytes',
          threshold: num(body.threshold), cooldown_min: num(body.cooldown_min, 15),
          active: body.active ? 1 : 0 };
        alertRuleStore.push(r);
        return clone(r);
      }
      if (method === 'PUT' && id) {
        const r = alertRuleStore.find((x) => String(x.id) === id);
        if (!r) fail(404, 'Alert rule not found.');
        Object.assign(r, { name: (body && body.name) || r.name,
          metric: (body && body.metric) || r.metric,
          threshold: body && body.threshold != null ? num(body.threshold) : r.threshold,
          cooldown_min: body && body.cooldown_min != null ? num(body.cooldown_min) : r.cooldown_min,
          active: !body || body.active == null ? r.active : (body.active ? 1 : 0) });
        return clone(r);
      }
      if (method === 'DELETE' && id) {
        const i = alertRuleStore.findIndex((x) => String(x.id) === id);
        if (i >= 0) alertRuleStore.splice(i, 1);
        return { ok: true };
      }
    }
    fail(404, 'Unknown endpoint: ' + method + ' ' + p);
  }
  return { handle };
})();

/* ============================== API layer ============================== */
async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      credentials: 'same-origin',
      headers: body != null ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
      body: body != null ? JSON.stringify(body) : undefined,
    });
  } catch (networkErr) {
    if (DEMO) return demoFallback(method, path, body);
    const e = new Error('Network error — the server could not be reached.');
    e.cause = networkErr;
    throw e;
  }
  const text = await res.text();
  let data = null;
  if (text) { try { data = JSON.parse(text); } catch (_) { data = null; } }
  if (!res.ok) {
    // Demo mode is explicit (?demo=1): any failed fetch falls back to seeded
    // data. The demo handler itself still enforces a demo sign-in for /api/me,
    // so the login screen is exercised before seeded data is shown.
    if (DEMO) return demoFallback(method, path, body);
    const msg = (data && (data.error || data.message)) || ('Request failed (' + res.status + ').');
    const e = new Error(typeof msg === 'string' ? msg : 'Request failed (' + res.status + ').');
    e.status = res.status;
    throw e;
  }
  return data;
}
async function demoFallback(method, path, body) {
  state.demoActive = true;
  const badge = $('#demo-badge');
  if (badge) badge.hidden = false;
  return demo.handle(method, path, body);
}
const apiGet = (path) => api('GET', path);

/* ============================== time range ============================== */
const RANGES = [
  { key: '15m', label: 'Last 15 minutes', ms: 15 * 60e3 },
  { key: '1h', label: 'Last 1 hour', ms: 3600e3 },
  { key: '6h', label: 'Last 6 hours', ms: 6 * 3600e3 },
  { key: '24h', label: 'Last 24 hours', ms: 24 * 3600e3 },
  { key: '7d', label: 'Last 7 days', ms: 7 * 86400e3 },
  { key: '30d', label: 'Last 30 days', ms: 30 * 86400e3 },
];
function currentRange() {
  if (state.range === 'custom' && state.customFrom && state.customTo) {
    return { from: state.customFrom, to: state.customTo };
  }
  const preset = RANGES.find((r) => r.key === state.range) || RANGES[1];
  const to = Date.now();
  return { from: to - preset.ms, to };
}
function stepForRange(from, to) {
  const target = (to - from) / 1000 / 140; // aim for ~140 points
  const steps = [5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400];
  for (const s of steps) if (s >= target) return s;
  return 86400;
}
function rangeLabel() {
  if (state.range === 'custom') {
    const r = currentRange();
    return fmtDateTime(r.from) + ' → ' + fmtDateTime(r.to);
  }
  const preset = RANGES.find((r) => r.key === state.range);
  return preset ? preset.label : '';
}
async function fetchSeries(iface) {
  const { from, to } = currentRange();
  const step = stepForRange(from, to);
  const qs = new URLSearchParams({
    interface: iface || '',
    from: new Date(from).toISOString(),
    to: new Date(to).toISOString(),
    step: String(step),
  });
  const data = await apiGet('/api/series?' + qs.toString());
  const points = asList(data, ['points']).map((p) => ({
    ts: parseTs(p.ts != null ? p.ts : p.time),
    in_bytes: num(p.in_bytes), out_bytes: num(p.out_bytes),
    in_packets: num(p.in_packets), out_packets: num(p.out_packets),
    flows: num(p.flows), in_bps: p.in_bps!=null?num(p.in_bps):null, out_bps: p.out_bps!=null?num(p.out_bps):null,
  })).filter((p) => !Number.isNaN(p.ts)).sort((a, b) => a.ts - b.ts);
  return { points, step, from, to };
}
function pointStepSeconds(points, fallback) {
  if (points.length > 1) {
    const diffs = [];
    for (let i = 1; i < Math.min(points.length, 12); i++) diffs.push((points[i].ts - points[i - 1].ts) / 1000);
    diffs.sort((a, b) => a - b);
    const med = diffs[Math.floor(diffs.length / 2)];
    if (med > 0) return med;
  }
  return fallback || 60;
}

/* ============================== chart engine (canvas, DPR-crisp) ============================== */
function setupCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const w = Math.max(40, Math.round(rect.width));
  const h = Math.max(30, Math.round(rect.height));
  if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
  }
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { ctx, w, h };
}
function niceCeil(v) {
  if (!(v > 0)) return 1;
  const pow = Math.pow(10, Math.floor(Math.log10(v)));
  const n = v / pow;
  const nice = n <= 1 ? 1 : n <= 1.5 ? 1.5 : n <= 2 ? 2 : n <= 3 ? 3 : n <= 5 ? 5 : 10;
  return nice * pow;
}

/* series: [{label,color,data:[{ts,v}],fill}] ; opts: {format(v), from, to, zeroLine} */
function drawTimeChart(canvas, series, opts) {
  opts = opts || {};
  const { ctx, w, h } = setupCanvas(canvas);
  const format = opts.format || fmtBps;
  const padL = 58, padR = 10, padT = 10, padB = 24;
  const plotW = Math.max(10, w - padL - padR);
  const plotH = Math.max(10, h - padT - padB);
  let from = opts.from, to = opts.to;
  let max = 0, min = 0;
  for (const s of series) {
    if (s.hidden) continue;
    for (const d of s.data) {
      if (d.v > max) max = d.v;
      if (d.v < min) min = d.v;
      if (from == null || d.ts < from) from = d.ts;
      if (to == null || d.ts > to) to = d.ts;
    }
  }
  if (from == null || to == null || to <= from) { from = Date.now() - 3600e3; to = Date.now(); }
  max = niceCeil(max * 1.08);
  min = min < 0 ? -niceCeil(-min * 1.08) : 0;
  const x = (ts) => padL + ((ts - from) / (to - from)) * plotW;
  const y = (v) => padT + (1 - (v - min) / (max - min)) * plotH;

  ctx.clearRect(0, 0, w, h);
  ctx.font = '11px ' + getComputedStyle(document.body).fontFamily;
  // horizontal grid + y labels
  const rows = 4;
  ctx.lineWidth = 1;
  for (let i = 0; i <= rows; i++) {
    const v = min + ((max - min) * i) / rows;
    const yy = Math.round(y(v)) + 0.5;
    ctx.strokeStyle = cssVar('--chart-grid');
    ctx.beginPath(); ctx.moveTo(padL, yy); ctx.lineTo(padL + plotW, yy); ctx.stroke();
    ctx.fillStyle = cssVar('--chart-label');
    ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    ctx.fillText(format(v), padL - 7, yy);
  }
  // x labels
  const span = to - from;
  const ticks = Math.max(2, Math.min(7, Math.floor(plotW / 110)));
  ctx.textAlign = 'center'; ctx.textBaseline = 'top';
  for (let i = 0; i <= ticks; i++) {
    const ts = from + (span * i) / ticks;
    const label = span > 2 * 86400e3
      ? new Date(ts).toLocaleDateString('en-GB', { day: '2-digit', month: 'short' })
      : span > 86400e3 ? fmtDateTime(ts) : fmtTime(ts);
    ctx.fillStyle = cssVar('--chart-label');
    ctx.fillText(label, Math.min(Math.max(x(ts), padL + 18), padL + plotW - 18), padT + plotH + 6);
  }
  // series — Grafana-style smooth area with vertical gradient
  const smoothPath = (pts) => {
    ctx.moveTo(pts[0][0], pts[0][1]);
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(0, i - 1)], p1 = pts[i], p2 = pts[i + 1], p3 = pts[Math.min(pts.length - 1, i + 2)];
      ctx.bezierCurveTo(p1[0] + (p2[0] - p0[0]) / 6, p1[1] + (p2[1] - p0[1]) / 6,
                        p2[0] - (p3[0] - p1[0]) / 6, p2[1] - (p3[1] - p1[1]) / 6, p2[0], p2[1]);
    }
  };
  for (const s of series) {
    if (s.hidden || !s.data.length) continue;
    const pts = s.data.map((d) => [x(d.ts), y(d.v)]);
    if (s.fill) {
      const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
      grad.addColorStop(0, s.color + '59'); grad.addColorStop(0.55, s.color + '26'); grad.addColorStop(1, s.color + '03');
      ctx.beginPath(); smoothPath(pts);
      ctx.lineTo(pts[pts.length - 1][0], y(Math.max(0, min)));
      ctx.lineTo(pts[0][0], y(Math.max(0, min)));
      ctx.closePath(); ctx.fillStyle = grad; ctx.fill();
    }
    ctx.beginPath(); smoothPath(pts);
    ctx.strokeStyle = s.color; ctx.lineWidth = 2.2; ctx.lineJoin = 'round'; ctx.lineCap = 'round';
    ctx.shadowColor = s.color; ctx.shadowBlur = 5; ctx.stroke(); ctx.shadowBlur = 0;
    const last = pts[pts.length - 1];
    ctx.beginPath(); ctx.arc(last[0], last[1], 3.4, 0, Math.PI * 2);
    ctx.fillStyle = s.color; ctx.fill();
    ctx.lineWidth = 1.6; ctx.strokeStyle = cssVar('--panel'); ctx.stroke();
  }
  return { x, y, from, to, padL, padR, padT, plotW, plotH };
}

/* Register a chart for resize redraws + hover tooltip. Returns instance. */
function mountChart(canvas, series, opts) {
  const id = 'chart-' + (++state.chartSeq);
  canvas.id = id;
  const inst = { canvas, series, opts: opts || {}, geom: null, observer: null };
  inst.redraw = () => {
    if (!canvas.isConnected) return;
    inst.geom = drawTimeChart(canvas, inst.series, inst.opts);
  };
  state.charts.set(id, inst);
  requestAnimationFrame(inst.redraw);
  if (window.ResizeObserver) {
    inst.observer = new ResizeObserver(debounce(() => inst.redraw(), 60));
    inst.observer.observe(canvas);
  }
  canvas.addEventListener('pointermove', (e) => showChartTooltip(inst, e));
  canvas.addEventListener('pointerleave', hideChartTooltip);
  return inst;
}
function pruneCharts() {
  for (const [id, inst] of state.charts) {
    if (!inst.canvas.isConnected) {
      if (inst.observer) inst.observer.disconnect();
      state.charts.delete(id);
    }
  }
}
function nearestPoint(data, ts) {
  if (!data.length) return null;
  let lo = 0, hi = data.length - 1;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (data[mid].ts < ts) lo = mid + 1; else hi = mid;
  }
  const cand = [data[lo], data[lo - 1]].filter(Boolean);
  return cand.reduce((a, b) => (Math.abs(b.ts - ts) < Math.abs(a.ts - ts) ? b : a));
}
function showChartTooltip(inst, e) {
  const g = inst.geom;
  if (!g) return;
  const rect = inst.canvas.getBoundingClientRect();
  const px = e.clientX - rect.left;
  if (px < g.padL || px > g.padL + g.plotW) { hideChartTooltip(); return; }
  const ts = g.from + ((px - g.padL) / g.plotW) * (g.to - g.from);
  const format = inst.opts.format || fmtBps;
  const rows = [];
  let shownTs = ts;
  for (const s of inst.series) {
    if (s.hidden) continue;
    const p = nearestPoint(s.data, ts);
    if (!p) continue;
    shownTs = p.ts;
    rows.push('<div class="tt-row"><span class="swatch" style="background:' + esc(s.color) + '"></span>' +
      '<span>' + esc(s.label) + '</span><span class="tt-val">' + esc(format(p.v)) + '</span></div>');
  }
  if (!rows.length) { hideChartTooltip(); return; }
  const tip = $('#chart-tooltip');
  tip.innerHTML = '<div class="tt-time">' + esc(fmtDateTime(shownTs)) + '</div>' + rows.join('');
  tip.hidden = false;
  // crosshair + dots
  inst.redraw();
  const { ctx } = setupCanvas(inst.canvas);
  const cx = g.x(shownTs);
  ctx.strokeStyle = cssVar('--border-strong');
  ctx.lineWidth = 1;
  ctx.beginPath(); ctx.moveTo(cx, g.padT); ctx.lineTo(cx, g.padT + g.plotH); ctx.stroke();
  for (const s of inst.series) {
    if (s.hidden) continue;
    const p = nearestPoint(s.data, ts);
    if (!p) continue;
    ctx.beginPath();
    ctx.arc(cx, g.y(p.v), 3.5, 0, Math.PI * 2);
    ctx.fillStyle = s.color;
    ctx.fill();
    ctx.strokeStyle = cssVar('--panel');
    ctx.stroke();
  }
  const tipW = tip.offsetWidth, tipH = tip.offsetHeight;
  let left = e.clientX + 16, top = e.clientY - tipH - 12;
  if (left + tipW > window.innerWidth - 8) left = e.clientX - tipW - 16;
  if (top < 8) top = e.clientY + 16;
  tip.style.left = left + 'px';
  tip.style.top = top + 'px';
}
function hideChartTooltip() {
  const tip = $('#chart-tooltip');
  if (tip) tip.hidden = true;
}
function legendHtml(series, format) {
  const fmt = format || fmtBps;
  return '<div class="legend">' + series.map((s, i) => {
    const vals = s.data.map((d) => d.v);
    const cur = vals.length ? vals[vals.length - 1] : 0;
    const peak = vals.length ? Math.max(...vals) : 0;
    return '<button type="button" data-legend="' + i + '" class="' + (s.hidden ? 'off' : '') + '" title="Toggle series">' +
    '<span class="swatch" style="background:' + esc(s.color) + '"></span>' + esc(s.label) +
    ' <strong>' + esc(fmt(cur)) + '</strong><span class="legend-peak">peak ' + esc(fmt(peak)) + '</span></button>';
  }).join('') + '</div>';
}
function wireLegend(container, inst) {
  $$('[data-legend]', container).forEach((btn) => {
    btn.addEventListener('click', () => {
      const s = inst.series[Number(btn.dataset.legend)];
      s.hidden = !s.hidden;
      btn.classList.toggle('off', !!s.hidden);
      inst.redraw();
    });
  });
}
function drawSparkline(canvas, data, color) {
  const { ctx, w, h } = setupCanvas(canvas);
  if (!data.length) return;
  const max = Math.max(...data.map((d) => d.v), 1);
  const min = Math.min(...data.map((d) => d.v), 0);
  const x = (i) => (i / Math.max(1, data.length - 1)) * (w - 4) + 2;
  const y = (v) => h - 3 - ((v - min) / Math.max(1, max - min)) * (h - 8);
  ctx.clearRect(0, 0, w, h);
  ctx.beginPath();
  data.forEach((d, i) => { i ? ctx.lineTo(x(i), y(d.v)) : ctx.moveTo(x(i), y(d.v)); });
  ctx.lineTo(x(data.length - 1), h - 2);
  ctx.lineTo(x(0), h - 2);
  ctx.closePath();
  ctx.globalAlpha = 0.22; ctx.fillStyle = color; ctx.fill(); ctx.globalAlpha = 1;
  ctx.beginPath();
  data.forEach((d, i) => { i ? ctx.lineTo(x(i), y(d.v)) : ctx.moveTo(x(i), y(d.v)); });
  ctx.strokeStyle = color; ctx.lineWidth = 1.8; ctx.lineJoin = 'round'; ctx.stroke();
}
function drawGauge(canvas, pct, neutral) {
  const { ctx, w, h } = setupCanvas(canvas);
  const cx = w / 2, cy = h * 0.72;
  const r = Math.min(w / 2 - 14, h * 0.66);
  const start = Math.PI * 0.85, end = Math.PI * 2.15;
  const clamped = Math.max(0, Math.min(100, pct));
  const color = neutral ? (cssVar('--blue') || '#5794f2') : clamped >= 90 ? cssVar('--red') : clamped >= 70 ? (cssVar('--yellow')) : cssVar('--green');
  ctx.clearRect(0, 0, w, h);
  ctx.lineCap = 'round';
  ctx.beginPath(); ctx.arc(cx, cy, r, start, end);
  ctx.strokeStyle = cssVar('--chip-bg'); ctx.lineWidth = 16; ctx.stroke();
  ctx.beginPath(); ctx.arc(cx, cy, r, start, start + (end - start) * (clamped / 100));
  ctx.strokeStyle = color; ctx.lineWidth = 16; ctx.stroke();
  // threshold ticks at 70 / 90
  ctx.lineWidth = 2; ctx.strokeStyle = cssVar('--muted');
  for (const t of [70, 90]) {
    const a = start + (end - start) * (t / 100);
    ctx.beginPath();
    ctx.moveTo(cx + Math.cos(a) * (r - 12), cy + Math.sin(a) * (r - 12));
    ctx.lineTo(cx + Math.cos(a) * (r + 12), cy + Math.sin(a) * (r + 12));
    ctx.stroke();
  }
}
function drawBarChart(canvas, categories, series, format) {
  const { ctx, w, h } = setupCanvas(canvas);
  const padL = 62, padR = 10, padT = 10, padB = 26;
  const plotW = Math.max(10, w - padL - padR);
  const plotH = Math.max(10, h - padT - padB);
  let max = 0;
  categories.forEach((_, i) => {
    const total = series.reduce((sum, s) => sum + (s.data[i] || 0), 0);
    if (total > max) max = total;
  });
  max = niceCeil(max * 1.08);
  ctx.clearRect(0, 0, w, h);
  ctx.font = '11px ' + getComputedStyle(document.body).fontFamily;
  for (let i = 0; i <= 4; i++) {
    const v = (max * i) / 4;
    const yy = Math.round(padT + plotH - (v / max) * plotH) + 0.5;
    ctx.strokeStyle = cssVar('--chart-grid');
    ctx.beginPath(); ctx.moveTo(padL, yy); ctx.lineTo(padL + plotW, yy); ctx.stroke();
    ctx.fillStyle = cssVar('--chart-label');
    ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    ctx.fillText(format(v), padL - 7, yy);
  }
  const slot = plotW / Math.max(1, categories.length);
  const barW = Math.max(3, Math.min(38, slot * 0.62));
  categories.forEach((label, i) => {
    const cx = padL + slot * i + slot / 2;
    let yBase = padT + plotH;
    for (const s of series) {
      const v = s.data[i] || 0;
      const bh = (v / max) * plotH;
      if (bh > 0) {
        ctx.fillStyle = s.color;
        ctx.fillRect(cx - barW / 2, yBase - bh, barW, bh);
        yBase -= bh;
      }
    }
    if (categories.length <= 16 || i % Math.ceil(categories.length / 14) === 0) {
      ctx.fillStyle = cssVar('--chart-label');
      ctx.textAlign = 'center'; ctx.textBaseline = 'top';
      ctx.fillText(label, cx, padT + plotH + 6);
    }
  });
}

/* ============================== shell / health ============================== */
function setPage(title, subtitle) {
  $('#page-title').textContent = title;
  $('#page-subtitle').textContent = subtitle || '';
  document.title = title + ' · NetFlow Panel';
  $$('#main-nav .nav-item').forEach((a) => {
    const active = a.dataset.route === state.route ||
      (state.route === 'dashboard' && a.dataset.route === 'dashboards');
    a.classList.toggle('active', active);
    if (active) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}
function loadingHtml(text) {
  return '<div class="loading"><span class="spinner"></span><span>' + esc(text || 'Loading…') + '</span></div>';
}
function errorHtml(err, retryId) {
  return '<div class="card empty"><h3>Something went wrong</h3><p>' + esc(err && err.message ? err.message : 'Request failed.') + '</p>' +
    (retryId ? '<button class="btn btn-primary" id="' + esc(retryId) + '" type="button">Retry</button>' : '') + '</div>';
}
function healthGapSeconds(h) {
  if (!h) return null;
  if (h.gap_seconds != null) return num(h.gap_seconds);
  if (h.lag_seconds != null) return num(h.lag_seconds);
  const last = parseTs(h.last_flow_at || h.last_seen || h.last_flow || h.last_packet_at);
  if (!Number.isNaN(last)) return Math.max(0, (Date.now() - last) / 1000);
  return null;
}
const GAP_WARN_SECONDS = 120;
async function refreshHealth() {
  try {
    const h = await apiGet('/api/health');
    state.health = h;
    const gap = healthGapSeconds(h);
    const status = String(h.status || h.collector || '').toLowerCase();
    const down = status === 'down' || status === 'error' || status === 'critical' || status === 'stopped';
    const gapWarn = gap != null && gap > GAP_WARN_SECONDS;
    const dot = $('#collector-dot');
    const label = $('#collector-label');
    const sub = $('#collector-sub');
    const banner = $('#health-banner');
    const navDot = $('#health-dot');
    if (down) {
      dot.className = 'status-dot status-err';
      label.textContent = 'Collector down';
      sub.textContent = 'Check the Health page';
    } else if (gapWarn) {
      dot.className = 'status-dot status-warn';
      label.textContent = 'Flow gap detected';
      sub.textContent = 'Last flow ' + fmtAgo(Date.now() - gap * 1000);
    } else {
      dot.className = 'status-dot status-ok';
      label.textContent = 'Collector running';
      sub.textContent = gap != null ? 'Last flow ' + fmtAgo(Date.now() - gap * 1000) : 'Receiving flows';
    }
    navDot.hidden = !(down || gapWarn);
    if (down || gapWarn) {
      banner.hidden = false;
      banner.innerHTML = '<strong>' + (down ? 'Collector problem.' : 'Flow gap detected.') + '</strong>' +
        '<span>' + (down
          ? 'The flow collector reports status “' + esc(h.status || h.collector || 'down') + '”. Charts may be stale.'
          : 'No flows received for ' + esc(fmtAgo(Date.now() - gap * 1000).replace(' ago', '')) +
            ' (last flow ' + esc(fmtDateTimeFull(Date.now() - gap * 1000)) + '). Charts may be stale.') + '</span>' +
        '<a class="btn btn-secondary btn-sm" href="#/health">Open Health</a>';
    } else {
      banner.hidden = true;
      banner.innerHTML = '';
    }
    return h;
  } catch (_) {
    const dot = $('#collector-dot');
    if (dot) dot.className = 'status-dot status-unknown';
    const sub = $('#collector-sub');
    if (sub) sub.textContent = 'Health check failed';
    return null;
  }
}

/* Time-range + auto-refresh toolbar shared by dashboard and explore. */
function rangeToolbarHtml(extra) {
  const presetOptions = RANGES.map((r) =>
    '<option value="' + r.key + '"' + (state.range === r.key ? ' selected' : '') + '>' + esc(r.label) + '</option>').join('') +
    '<option value="custom"' + (state.range === 'custom' ? ' selected' : '') + '>Custom range…</option>';
  const refreshOptions = [[0, 'Off'], [10, '10s'], [30, '30s'], [60, '1m'], [300, '5m']]
    .map(([v, l]) => '<option value="' + v + '"' + (state.autoRefresh === v ? ' selected' : '') + '>' + l + '</option>').join('');
  return '<div class="toolbar">' + (extra || '') +
    '<span class="spacer"></span>' +
    '<label>Time range <select id="range-select" aria-label="Time range">' + presetOptions + '</select></label>' +
    '<label>Auto-refresh <select id="refresh-select" aria-label="Auto-refresh interval">' + refreshOptions + '</select></label>' +
    '<button class="btn btn-secondary btn-sm" id="live-pause" type="button">' + (state.livePaused ? 'Resume live' : 'Pause live') + '</button>' +
    '<span class="muted" id="live-status">' + (state.livePaused ? 'Live paused' : 'Live') +
    (state.lastUpdated ? ' · Updated ' + esc(fmtTime(state.lastUpdated)) : '') + '</span>' +
    '<button class="btn btn-secondary btn-sm" id="range-refresh" type="button">Refresh now</button>' +
    '</div>';
}
function wireRangeToolbar(onChange) {
  const sel = $('#range-select');
  if (sel) sel.addEventListener('change', async () => {
    if (sel.value === 'custom') {
      const { from, to } = currentRange();
      const toLocal = (ms) => {
        const d = new Date(ms - new Date(ms).getTimezoneOffset() * 60e3);
        return d.toISOString().slice(0, 16);
      };
      const values = await openModal({
        title: 'Custom time range',
        fields: [
          { name: 'from', label: 'From', type: 'datetime-local', value: toLocal(from), required: true },
          { name: 'to', label: 'To', type: 'datetime-local', value: toLocal(to), required: true },
        ],
        submitLabel: 'Apply range',
      });
      if (!values) { sel.value = state.range; return; }
      const f = Date.parse(values.from), t = Date.parse(values.to);
      if (Number.isNaN(f) || Number.isNaN(t) || t <= f) {
        toast('The end of the range must be after the start.', 'err');
        sel.value = state.range;
        return;
      }
      state.range = 'custom';
      state.customFrom = f;
      state.customTo = t;
    } else {
      state.range = sel.value;
    }
    onChange();
  });
  const refreshSel = $('#refresh-select');
  if (refreshSel) refreshSel.addEventListener('change', () => {
    state.autoRefresh = Number(refreshSel.value) || 0;
    startAutoRefresh();
    toast(state.autoRefresh ? 'Auto-refresh every ' + refreshSel.options[refreshSel.selectedIndex].text + '.' : 'Auto-refresh off.', 'ok');
  });
  const btn = $('#range-refresh');
  if (btn) btn.addEventListener('click', () => onChange());
  const pause = $('#live-pause');
  if (pause) pause.addEventListener('click', () => {
    state.livePaused = !state.livePaused;
    startAutoRefresh(); onChange();
    toast(state.livePaused ? 'Live update paused.' : 'Live update resumed.', 'ok');
  });
}
function startAutoRefresh() {
  clearInterval(state.refreshTimer);
  state.refreshTimer = null;
  if (!state.autoRefresh || state.livePaused) return;
  state.refreshTimer = setInterval(() => {
    if (document.hidden || state.livePaused) return;
    if ($('#modal-root').firstChild) return;
    const ae = document.activeElement;
    if (ae && /INPUT|TEXTAREA|SELECT/.test(ae.tagName)) return;
    if (['dashboards','dashboard','explore','health','interfaces','daily','alerts','top','conversations'].includes(state.route)) {
      state.lastUpdated = Date.now(); renderRoute(true);
    }
  }, state.autoRefresh * 1000);
}

/* ============================== panel rendering ============================== */
const PANEL_TYPES = [
  { value: 'timeseries', label: 'Time series' },
  { value: 'stat', label: 'Stat' },
  { value: 'gauge', label: 'Gauge' },
  { value: 'table', label: 'Table' },
  { value: 'top', label: 'Top interfaces' },
];
function panelTypeLabel(type) {
  const t = PANEL_TYPES.find((p) => p.value === type);
  return t ? t.label : type;
}
function normalizePanel(p, index) {
  return {
    id: String(p.id || uid('panel')),
    type: PANEL_TYPES.some((t) => t.value === p.type) ? p.type : 'timeseries',
    title: p.title || panelTypeLabel(p.type || 'timeseries'),
    // Default Traffic/Throughput/Utilisation panels are TOTAL DEVICE
    // (all interfaces, in+out ~31 Gbps), never a single interface.
    interface: (p.interface === '__device__' || (!p.scope && ['Traffic','Throughput','Utilisation'].includes(p.title))) ? '__device__' : (p.interface || ''),
    scope: p.interface === '__device__' || (!p.scope && ['Traffic','Throughput','Utilisation'].includes(p.title)) ? 'device' : (p.scope || 'interface'),
    x: Math.max(0, Math.min(11, Math.round(num(p.x, 0)))),
    y: Math.max(0, Math.round(num(p.y, index || 0))),
    w: Math.max(2, Math.min(12, Math.round(num(p.w, 6)))),
    h: Math.max(2, Math.min(12, Math.round(num(p.h, 4)))),
  };
}

async function renderPanelBody(panel, bodyEl) {
  const colors = seriesColors();
  try {
    if (panel.type === 'top') {
      await renderTopPanel(panel, bodyEl, colors);
      return;
    }
    const isDevice = panel.interface === '__device__' || panel.scope === 'device';
    let iface = isDevice ? '' : (panel.interface || '');
    if (!isDevice && (!iface || /^if\d+$/.test(iface))) {
      const busiest = [...state.interfaces].sort((a,b)=>((b.in_bytes||0)+(b.out_bytes||0))-((a.in_bytes||0)+(a.out_bytes||0)))[0];
      iface = busiest ? ifaceName(busiest) : iface;
    }
    if (!isDevice && !iface) {
      bodyEl.innerHTML = '<div class="panel-empty">No interface selected. Edit this panel to choose one.</div>';
      return;
    }
    const { points, step, from, to } = await fetchSeries(iface);
    if (!bodyEl.isConnected) return;
    if (!points.length) {
      bodyEl.innerHTML = '<div class="panel-empty">No flow data for ' + esc(isDevice ? 'the device (all interfaces)' : iface) + ' in this range.</div>';
      return;
    }
    const stepSec = pointStepSeconds(points, step);
    const inRate = points.map((p) => ({ ts: p.ts, v: p.in_bps != null ? p.in_bps : (p.in_bytes * 8) / stepSec }));
    const outRate = points.map((p) => ({ ts: p.ts, v: p.out_bps != null ? p.out_bps : (p.out_bytes * 8) / stepSec }));
    let liveIn = inRate[inRate.length - 1].v, liveOut = outRate[outRate.length - 1].v;
    if (panel.type === 'stat' || panel.type === 'gauge') {
      try {
        const to = Date.now(), from = to - 15 * 60e3;
        const qs = new URLSearchParams({ interface: iface, from: new Date(from).toISOString(), to: new Date(to).toISOString(), step: '180' });
        const d = await apiGet('/api/series?' + qs.toString());
        const lp = asList(d, ['points']).filter((x) => num(x.in_bytes) + num(x.out_bytes) > 0).pop();
        if (lp) { liveIn = lp.in_bps != null ? num(lp.in_bps) : num(lp.in_bytes) * 8 / 180; liveOut = lp.out_bps != null ? num(lp.out_bps) : num(lp.out_bytes) * 8 / 180; }
      } catch (e) { /* keep range rate */ }
    }

    if (panel.type === 'timeseries') {
      const totalRate = points.map((p, i) => ({ ts: p.ts, v: inRate[i].v + outRate[i].v }));
      const series = isDevice ? [
        { label: 'Download — into device', color: colors.down, data: inRate, fill: true },
        { label: 'Upload — out of device', color: colors.up, data: outRate, fill: true },
        { label: 'Total bandwidth (download + upload)', color: '#f59e0b', data: totalRate, fill: false },
      ] : [
        { label: 'Download', color: colors.down, data: outRate, fill: true },
        { label: 'Upload', color: colors.up, data: inRate, fill: true },
      ];
      bodyEl.innerHTML = '<canvas class="chart" aria-label="' + esc(panel.title) + ' chart"></canvas>' + legendHtml(series, fmtBps);
      const inst = mountChart($('canvas.chart', bodyEl), series, { format: fmtBps, from, to });
      wireLegend(bodyEl, inst);
    } else if (panel.type === 'stat' && isDevice) {
      const totalRate = points.map((p, i) => ({ ts: p.ts, v: inRate[i].v + outRate[i].v }));
      const peakTotal = Math.max(...totalRate.map((d) => d.v));
      const totalVol = points.reduce((s2, p) => s2 + p.in_bytes + p.out_bytes, 0);
      bodyEl.innerHTML = '<div class="stat-split">' +
        '<div class="stat-dir stat-down"><div class="stat-dir-label"><span class="swatch" style="background:' + esc(colors.down) + '"></span>Download — into device</div>' +
        '<div class="stat-value">' + esc(fmtBps(liveIn)) + '</div>' +
        '<div class="stat-sub">Total bandwidth ' + esc(fmtBps(liveIn + liveOut)) + ' · peak total ' + esc(fmtBps(peakTotal)) + '</div>' +
        '<canvas class="spark spark-down" aria-hidden="true"></canvas></div>' +
        '<div class="stat-dir stat-up"><div class="stat-dir-label"><span class="swatch" style="background:' + esc(colors.up) + '"></span>Upload — out of device</div>' +
        '<div class="stat-value">' + esc(fmtBps(liveOut)) + '</div>' +
        '<div class="stat-sub">All interfaces · volume in range ' + esc(fmtBytes(totalVol)) + '</div>' +
        '<canvas class="spark spark-up" aria-hidden="true"></canvas></div></div>';
      requestAnimationFrame(() => {
        const sd = $('canvas.spark-down', bodyEl), su = $('canvas.spark-up', bodyEl);
        if (sd && sd.isConnected) drawSparkline(sd, inRate, colors.down);
        if (su && su.isConnected) drawSparkline(su, outRate, colors.up);
      });
    } else if (panel.type === 'stat') {
      const lastIn = liveIn;
      const lastOut = liveOut;
      const totalIn = points.reduce((s, p) => s + p.in_bytes, 0);
      const totalOut = points.reduce((s, p) => s + p.out_bytes, 0);
            const peakIn = Math.max(...inRate.map((d) => d.v)), peakOut = Math.max(...outRate.map((d) => d.v));
      bodyEl.innerHTML = '<div class="stat-split">' +
        '<div class="stat-dir stat-down"><div class="stat-dir-label"><span class="swatch" style="background:' + esc(colors.down) + '"></span>Download</div>' +
        '<div class="stat-value">' + esc(fmtBps(lastOut)) + '</div>' +
        '<div class="stat-sub">Peak ' + esc(fmtBps(peakOut)) + ' · Total ' + esc(fmtBytes(totalOut)) + '</div>' +
        '<canvas class="spark spark-down" aria-hidden="true"></canvas></div>' +
        '<div class="stat-dir stat-up"><div class="stat-dir-label"><span class="swatch" style="background:' + esc(colors.up) + '"></span>Upload</div>' +
        '<div class="stat-value">' + esc(fmtBps(lastIn)) + '</div>' +
        '<div class="stat-sub">Peak ' + esc(fmtBps(peakIn)) + ' · Total ' + esc(fmtBytes(totalIn)) + '</div>' +
        '<canvas class="spark spark-up" aria-hidden="true"></canvas></div></div>';
      requestAnimationFrame(() => {
        const sd = $('canvas.spark-down', bodyEl), su = $('canvas.spark-up', bodyEl);
        if (sd && sd.isConnected) drawSparkline(sd, outRate, colors.down);
        if (su && su.isConnected) drawSparkline(su, inRate, colors.up);
      });
    } else if (panel.type === 'gauge' && isDevice) {
      const totalRate = points.map((p, i) => ({ ts: p.ts, v: inRate[i].v + outRate[i].v }));
      const peakTotal = Math.max(...totalRate.map((d) => d.v), 1);
      const liveTotal = liveIn + liveOut;
      bodyEl.innerHTML = '<div class="gauge-panel"><canvas width="260" height="170" style="width:260px;height:170px" aria-label="Total device speed gauge"></canvas>' +
        '<div class="gauge-value">' + esc(fmtBps(liveTotal)) + '</div>' +
        '<div class="gauge-sub">Total bandwidth (download + upload), all interfaces · Download ' + esc(fmtBps(liveIn)) +
        ' · Upload ' + esc(fmtBps(liveOut)) + ' · peak total ' + esc(fmtBps(peakTotal)) + '</div></div>';
      const canvas = $('canvas', bodyEl);
      requestAnimationFrame(() => { if (canvas.isConnected) drawGauge(canvas, (liveTotal / peakTotal) * 100, true); });
    } else if (panel.type === 'gauge') {
      const speed = ifaceSpeedBps(findInterface(iface));
      const lastIn = liveIn;
      const lastOut = liveOut;
      const peakDir = Math.max(lastIn, lastOut);
      const denom = speed || Math.max(...inRate.map((d) => d.v), ...outRate.map((d) => d.v), 1);
      const pct = (peakDir / denom) * 100;
      // No known link speed -> this is NOT utilisation. Showing
      // current/peak-in-range as a red % was meaningless (always
      // near 100%). Show the speed itself, gauge scaled to the
      // range peak, neutral colour, clearly labelled.
      bodyEl.innerHTML = '<div class="gauge-panel"><canvas width="260" height="170" style="width:260px;height:170px" aria-label="Utilisation gauge"></canvas>' +
        '<div class="gauge-value">' + esc(speed ? pct.toFixed(1) + '%' : fmtBps(peakDir)) + '</div>' +
        '<div class="gauge-sub">' + (speed
          ? esc(fmtBps(peakDir)) + ' of ' + esc(fmtBps(speed)) + ' link'
          : 'peak in range ' + esc(fmtBps(denom)) + ' · link speed unknown') +
        ' · Download ' + esc(fmtBps(lastOut)) + ' · Upload ' + esc(fmtBps(lastIn)) + '</div></div>';
      const canvas = $('canvas', bodyEl);
      requestAnimationFrame(() => { if (canvas.isConnected) drawGauge(canvas, pct, !speed); });
    } else if (panel.type === 'table') {
      const rows = points.slice(-30).reverse().map((p, i, arr) => {
        const idx = points.length - 1 - i;
        return '<tr><td>' + esc(fmtDateTime(p.ts)) + '</td>' +
           '<td class="num">' + esc(fmtBps(outRate[idx].v)) + '</td>' +
          '<td class="num">' + esc(fmtBps(inRate[idx].v)) + '</td>' +
          '<td class="num">' + esc(fmtBytes(p.in_bytes + p.out_bytes)) + '</td>' +
          '<td class="num">' + esc(fmtInt(p.in_packets + p.out_packets)) + '</td>' +
          '<td class="num">' + esc(fmtInt(p.flows)) + '</td></tr>';
      }).join('');
      bodyEl.innerHTML = '<div class="mini-table-wrap"><table class="mini"><thead><tr>' +
        '<th>Time</th><th class="num">Download</th><th class="num">Upload</th><th class="num">Volume</th>' +
        '<th class="num">Packets</th><th class="num">Flows</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    }
  } catch (err) {
    if (bodyEl.isConnected) {
      bodyEl.innerHTML = '<div class="panel-error">Could not load data: ' + esc(err.message) + '</div>';
    }
  }
}

async function renderTopPanel(panel, bodyEl, colors) {
  const names = state.interfaces.map(ifaceName).filter(Boolean);
  if (!names.length) {
    bodyEl.innerHTML = '<div class="panel-empty">No interfaces reported by the collector yet.</div>';
    return;
  }
  const results = await Promise.all(names.map(async (name) => {
    try {
      const { points } = await fetchSeries(name);
      return {
        name,
        inB: points.reduce((s, p) => s + p.in_bytes, 0),
        outB: points.reduce((s, p) => s + p.out_bytes, 0),
      };
    } catch (_) { return { name, inB: 0, outB: 0 }; }
  }));
  if (!bodyEl.isConnected) return;
  results.sort((a, b) => (b.inB + b.outB) - (a.inB + a.outB));
  const max = Math.max(...results.map((r) => r.inB + r.outB), 1);
  bodyEl.innerHTML = '<div class="top-list">' + results.map((r) => {
    const total = r.inB + r.outB;
    const inPct = (r.inB / max) * 100;
    const outPct = (r.outB / max) * 100;
    return '<div class="top-row"><span class="top-name" title="' + esc(r.name) + '">' + esc(r.name) + '</span>' +
      '<span class="top-bar"><span class="seg-in" style="width:' + inPct.toFixed(1) + '%"></span>' +
      '<span class="seg-out" style="width:' + outPct.toFixed(1) + '%"></span></span>' +
       '<span class="top-val">↓ ' + esc(fmtBytes(r.outB)) + ' · ↑ ' + esc(fmtBytes(r.inB)) + '</span></div>';
  }).join('') + '</div>' +
  '<div class="legend"><span><span class="swatch" style="display:inline-block;background:' + esc(colors.down) + '"></span> Download</span>' +
  '<span><span class="swatch" style="display:inline-block;background:' + esc(colors.up) + '"></span> Upload</span></div>';
}

/* Direction (customer view, same as nfsen-traffic-api/FlowDS):
   upload = in_bytes (customer -> router, flow input interface),
   download = out_bytes (router -> customer, flow output interface). */
/* ============================== dashboards ============================== */
async function loadInterfaces(force) {
  if (state.interfaces.length && !force) return state.interfaces;
  const data = await apiGet('/api/interfaces');
  state.interfaces = asList(data, ['interfaces']);
  state.device = (data && data.device) || null;
  return state.interfaces;
}
function defaultDashboardId() {
  try { return localStorage.getItem('netflow-default-dashboard'); } catch (_) { return null; }
}
function renderDashboardSubnav() {
  const wrap = $('#dashboard-subnav');
  if (!wrap) return;
  const def = defaultDashboardId();
  wrap.innerHTML = state.dashboards.map((d) =>
    '<a class="nav-sub-item" href="#/dashboard/' + encodeURIComponent(d.id) + '">' +
    '<span>' + esc(d.name) + '</span>' +
    (String(d.id) === String(def) ? '<span class="badge badge-ok">Default</span>' : '') + '</a>').join('') +
    '<a class="nav-sub-item nav-sub-add" href="#/dashboards">+ Add dashboard</a>';
}
async function loadDashboards() {
  const data = await apiGet('/api/dashboards');
  state.dashboards = asList(data, ['dashboards']).map((d) => ({
    id: d.id, name: d.name || 'Untitled dashboard', device: d.device || '',
    panels: asList(d.panels || [], []).map(normalizePanel),
    updated_at: d.updated_at || d.created_at || null,
  }));
  renderDashboardSubnav();
  return state.dashboards;
}
async function loadDevices() {
  const data = await apiGet('/api/devices');
  state.devices = asList(data, ['devices']);
  return state.devices;
}
function defaultPanels() {
  return [
    { id: uid('panel'), type: 'timeseries', title: 'Traffic', interface: '__device__', scope: 'device', x: 0, y: 0, w: 8, h: 4 },
    { id: uid('panel'), type: 'gauge', title: 'Utilisation', interface: '__device__', scope: 'device', x: 8, y: 0, w: 4, h: 4 },
    { id: uid('panel'), type: 'stat', title: 'Throughput', interface: '__device__', scope: 'device', x: 0, y: 4, w: 4, h: 3 },
    { id: uid('panel'), type: 'top', title: 'Top interfaces', interface: '', x: 4, y: 4, w: 8, h: 3 },
  ];
}

async function viewDashboards(main, seq) {
  setPage('Dashboards', 'Saved views of your flow data');
  main.innerHTML = loadingHtml('Loading dashboards…');
  try {
    await Promise.all([loadInterfaces(), loadDashboards(), loadDevices().catch(() => { state.devices = []; })]);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  const deviceFilter = state.dashDeviceFilter || '';
  const visibleDashboards = deviceFilter
    ? state.dashboards.filter((d) => (d.device || '') === deviceFilter)
    : state.dashboards;
  const cards = visibleDashboards.map((d) =>
    '<article class="card dash-card" data-open="' + esc(d.id) + '" tabindex="0" role="button" aria-label="Open dashboard ' + esc(d.name) + '">' +
    '<h3>' + esc(d.name) + (String(d.id)===String(defaultDashboardId()) ? ' <span class="badge badge-ok">Default</span>' : '') + '</h3>' +
    '<p class="dash-meta">' + (d.device ? esc(d.device) + ' · ' : '') + d.panels.length + ' panel' + (d.panels.length === 1 ? '' : 's') +
    (d.updated_at ? ' · Updated ' + esc(fmtDateTimeFull(d.updated_at)) : '') + '</p>' +
    '<div class="dash-foot"><span class="badge">' + esc(d.panels.map((p) => panelTypeLabel(p.type)).filter((v, i, a) => a.indexOf(v) === i).join(' · ') || 'Empty') + '</span>' +
    '<span class="spacer"></span>' +
    '<button class="btn btn-secondary btn-sm" data-set-default="' + esc(d.id) + '" type="button">Set default</button>' +
    '<button class="icon-btn" data-rename="' + esc(d.id) + '" type="button" title="Rename" aria-label="Rename dashboard">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
    '<button class="icon-btn" data-delete="' + esc(d.id) + '" type="button" title="Delete" aria-label="Delete dashboard">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/></svg></button>' +
    '</div></article>').join('');

  main.innerHTML =
    '<div class="toolbar"><label>Device <select id="dash-device-filter" style="width:auto">' +
    '<option value="">All devices</option>' +
    (state.devices || []).map((dev) => '<option value="' + esc(dev.name) + '"' +
      (deviceFilter === dev.name ? ' selected' : '') + '>' + esc(dev.name) + '</option>').join('') +
    '</select></label><span class="muted">' + visibleDashboards.length + ' of ' + state.dashboards.length +
    ' dashboards</span><span class="spacer"></span>' +
    '<button class="btn btn-primary" id="new-dashboard" type="button">+ New dashboard</button></div>' +
    (visibleDashboards.length
      ? '<div class="grid-cards">' + cards + '</div>'
      : state.dashboards.length
        ? '<div class="card empty"><h3>No dashboards for this device</h3><p>Create one and assign it to ' + esc(deviceFilter) + '.</p></div>'
      : '<div class="card empty"><h3>No dashboards yet</h3><p>Create your first dashboard to arrange traffic panels.</p>' +
        '<button class="btn btn-primary" id="new-dashboard-empty" type="button">+ New dashboard</button></div>');

  async function createDashboard() {
    const values = await openModal({
      title: 'New dashboard',
      fields: [{ name: 'name', label: 'Name', value: 'Network Overview', required: true },
        { name: 'device', label: 'Device', type: 'select', value: deviceFilter || ((state.devices || [])[0] || {}).name || '',
          options: [{ value: '', label: 'No device' }].concat((state.devices || []).map((dev) => ({ value: dev.name, label: dev.name }))) }],
      submitLabel: 'Create dashboard',
    });
    if (!values) return;
    try {
      const created = await api('POST', '/api/dashboards', { name: values.name, device: values.device, panels: defaultPanels() });
      toast('Dashboard created.', 'ok');
      const id = created && (created.id != null ? created.id : created.dashboard && created.dashboard.id);
      location.hash = id != null ? '#/dashboard/' + encodeURIComponent(id) : '#/dashboards';
      if (id == null) renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }
  const df = $('#dash-device-filter');
  if (df) df.addEventListener('change', () => { state.dashDeviceFilter = df.value; renderRoute(); });
  const nb = $('#new-dashboard'); if (nb) nb.addEventListener('click', createDashboard);
  const ne = $('#new-dashboard-empty'); if (ne) ne.addEventListener('click', createDashboard);

  $$('[data-open]', main).forEach((card) => {
    card.addEventListener('click', (e) => {
      if (e.target.closest('button')) return;
      location.hash = '#/dashboard/' + encodeURIComponent(card.dataset.open);
    });
    card.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        location.hash = '#/dashboard/' + encodeURIComponent(card.dataset.open);
      }
    });
  });
  $$('[data-set-default]', main).forEach((btn) => btn.addEventListener('click', () => {
    try { localStorage.setItem('netflow-default-dashboard', btn.dataset.setDefault); } catch (_) {}
    renderDashboardSubnav(); toast('Default dashboard set.', 'ok'); renderRoute();
  }));
  $$('[data-rename]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const d = state.dashboards.find((x) => String(x.id) === btn.dataset.rename);
    if (!d) return;
    const values = await openModal({
      title: 'Edit dashboard',
      fields: [{ name: 'name', label: 'Name', value: d.name, required: true },
        { name: 'device', label: 'Device', type: 'select', value: d.device || '',
          options: [{ value: '', label: 'No device' }].concat((state.devices || []).map((dev) => ({ value: dev.name, label: dev.name }))) }],
      submitLabel: 'Save dashboard',
    });
    if (!values || values.name === d.name) return;
    try {
      await api('PUT', '/api/dashboards/' + encodeURIComponent(d.id), { name: values.name, device: values.device, panels: d.panels });
      toast('Dashboard saved.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  $$('[data-delete]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const d = state.dashboards.find((x) => String(x.id) === btn.dataset.delete);
    if (!d) return;
    if (!(await confirmModal('Delete dashboard', 'Delete “' + d.name + '” and its ' + d.panels.length + ' panels? This cannot be undone.'))) return;
    try {
      await api('DELETE', '/api/dashboards/' + encodeURIComponent(d.id));
      toast('Dashboard deleted.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
}

function saveDashboardDebounced() {
  clearTimeout(state.saveTimer);
  state.saveTimer = setTimeout(saveDashboard, 500);
}
async function saveDashboard() {
  const d = state.dashboard;
  if (!d) return;
  try {
    await api('PUT', '/api/dashboards/' + encodeURIComponent(d.id), { name: d.name, device: d.device || '', panels: d.panels });
    const el = $('#save-state');
    if (el) el.textContent = 'Saved ' + fmtTime(Date.now());
  } catch (err) {
    toast('Could not save dashboard: ' + err.message, 'err');
  }
}

async function viewDashboard(main, seq, id, keepData) {
  setPage('Dashboard', '');
  if (!keepData || !state.dashboard || String(state.dashboard.id) !== String(id)) {
    main.innerHTML = loadingHtml('Loading dashboard…');
    try {
      await loadInterfaces();
      let dash = null;
      try {
        const data = await apiGet('/api/dashboards/' + encodeURIComponent(id));
        dash = data && data.dashboard ? data.dashboard : data;
      } catch (_) { dash = null; }
      if (!dash || dash.id == null) {
        await loadDashboards();
        dash = state.dashboards.find((d) => String(d.id) === String(id)) || null;
      }
      if (!dash) throw new Error('Dashboard not found.');
      state.dashboard = {
        id: dash.id, name: dash.name || 'Untitled dashboard',
        panels: asList(dash.panels || [], []).map(normalizePanel),
      };
    } catch (err) {
      if (seq !== state.renderSeq) return;
      main.innerHTML = errorHtml(err, 'retry-btn');
      const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
      return;
    }
  }
  if (seq !== state.renderSeq) return;
  const d = state.dashboard;
  setPage(d.name, rangeLabel() + ' · Drag panel headers to move, drag the corner to resize');

  try { await loadDashboards(); } catch (_) {}
  const picker = '<label>Dashboard <select id="dashboard-picker" aria-label="Choose dashboard">' +
    state.dashboards.map((x) => '<option value="' + esc(x.id) + '"' +
      (String(x.id) === String(d.id) ? ' selected' : '') + '>' + esc(x.name) + '</option>').join('') +
    '</select></label>';
  const extra = picker +
    '<a class="btn btn-secondary btn-sm" href="#/dashboards">← All dashboards</a>' +
    '<button class="btn btn-secondary btn-sm" id="add-panel" type="button">+ Add panel</button>' +
    '<button class="btn btn-secondary btn-sm" id="rename-dashboard" type="button">Rename</button>' +
    '<span class="muted" id="save-state" aria-live="polite"></span>';

  try { await loadInterfaces(true); } catch (_) {}
  if (seq !== state.renderSeq) return;
  const dev = state.device || {};
  const ingress = dev.ingress_bps != null ? num(dev.ingress_bps) : state.interfaces.reduce((s, i) => s + num(i.in_bps), 0);
  const egress = dev.egress_bps != null ? num(dev.egress_bps) : state.interfaces.reduce((s, i) => s + num(i.out_bps), 0);
  const throughput = dev.throughput_bps != null ? num(dev.throughput_bps) : Math.max(ingress, egress);
  const combined = dev.combined_bps != null ? num(dev.combined_bps) : ingress + egress;
  const deviceStrip =
    '<section class="card card-pad device-card"><div class="device-head">' +
    '<div><h3>Total device speed</h3><p class="muted">Download = traffic entering the device, Upload = traffic leaving the device (all interfaces, latest 3-minute bucket). Total bandwidth is download + upload.</p></div>' +
    '<div class="device-speed"><div class="stat-dir stat-down"><div class="stat-dir-label">Download — into device</div>' +
     '<div class="stat-value">' + esc(fmtBps(ingress)) + '</div>' +
     '<div class="stat-sub">Upload — out of device ' + esc(fmtBps(egress)) + '</div></div>' +
    '<div class="stat-dir stat-up"><div class="stat-dir-label">Total bandwidth</div>' +
    '<div class="stat-value">' + esc(fmtBps(combined)) + '</div>' +
    '<div class="stat-sub">download + upload</div></div></div></div></section>';
  main.innerHTML = rangeToolbarHtml(extra) + deviceStrip +
    (d.panels.length
      ? '<div class="dash-grid" id="dash-grid"></div>'
      : '<div class="card empty"><h3>This dashboard is empty</h3><p>Add a panel to start visualising traffic.</p>' +
        '<button class="btn btn-primary" id="add-panel-empty" type="button">+ Add panel</button></div>');

  wireRangeToolbar(() => renderRoute(true));
  const pickerEl = $('#dashboard-picker');
  if (pickerEl) pickerEl.addEventListener('change', () => {
    location.hash = '#/dashboard/' + encodeURIComponent(pickerEl.value);
  });
  const addBtn = $('#add-panel'); if (addBtn) addBtn.addEventListener('click', () => addPanel());
  const addEmpty = $('#add-panel-empty'); if (addEmpty) addEmpty.addEventListener('click', () => addPanel());
  const renameBtn = $('#rename-dashboard');
  if (renameBtn) renameBtn.addEventListener('click', async () => {
    const values = await openModal({
      title: 'Edit dashboard',
      fields: [{ name: 'name', label: 'Name', value: d.name, required: true },
        { name: 'device', label: 'Device', type: 'select', value: d.device || '',
          options: [{ value: '', label: 'No device' }].concat((state.devices || []).map((dev) => ({ value: dev.name, label: dev.name }))) }],
      submitLabel: 'Save dashboard',
    });
    if (!values) return;
    d.name = values.name;
    await saveDashboard();
    renderRoute(true);
  });

  const grid = $('#dash-grid');
  if (!grid) return;
  for (const panel of d.panels) grid.appendChild(buildPanelEl(panel, grid));
  pruneCharts();
}

function buildPanelEl(panel, grid) {
  const el = document.createElement('section');
  el.className = 'panel panel-' + panel.type;
  el.dataset.panelId = panel.id;
  el.style.gridColumn = (panel.x + 1) + ' / span ' + panel.w;
  el.style.gridRow = (panel.y + 1) + ' / span ' + panel.h;
  el.innerHTML =
    '<header class="panel-header" title="Drag to move">' +
    '<h3 class="panel-title">' + esc(panel.title) +
    (panel.interface === '__device__' ? '<small>All interfaces · total (in + out)</small>' : panel.interface ? '<small>' + esc(panel.interface) + '</small>' : '') + '</h3>' +
    '<div class="panel-tools">' +
    '<button class="icon-btn" data-act="edit" type="button" title="Edit panel" aria-label="Edit panel">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
    '<button class="icon-btn" data-act="duplicate" type="button" title="Duplicate panel" aria-label="Duplicate panel">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg></button>' +
    '<button class="icon-btn" data-act="delete" type="button" title="Delete panel" aria-label="Delete panel">' +
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>' +
    '</div></header>' +
    '<div class="panel-body">' + loadingHtml('Loading…') + '</div>' +
    '<div class="panel-resize" title="Drag to resize" aria-hidden="true"></div>';

  const body = $('.panel-body', el);
  renderPanelBody(panel, body);

  $('[data-act="edit"]', el).addEventListener('click', () => editPanel(panel));
  $('[data-act="duplicate"]', el).addEventListener('click', () => {
    const copy = Object.assign({}, panel, { id: uid('panel'), title: panel.title + ' copy', y: panel.y + panel.h });
    state.dashboard.panels.push(copy);
    saveDashboardDebounced();
    renderRoute(true);
  });
  $('[data-act="delete"]', el).addEventListener('click', async () => {
    if (!(await confirmModal('Delete panel', 'Delete the “' + panel.title + '” panel from this dashboard?'))) return;
    state.dashboard.panels = state.dashboard.panels.filter((p) => p.id !== panel.id);
    saveDashboardDebounced();
    renderRoute(true);
  });

  attachDrag(panel, el, grid);
  attachResize(panel, el, grid);
  return el;
}

function gridMetrics(grid) {
  const rect = grid.getBoundingClientRect();
  const gap = 12;
  const colW = (rect.width - gap * 11) / 12;
  return { colW, rowH: 84, gap, stepX: colW + gap, stepY: 84 + gap };
}
function attachDrag(panel, el, grid) {
  const header = $('.panel-header', el);
  header.addEventListener('pointerdown', (e) => {
    if (e.target.closest('button') || window.innerWidth <= 960) return;
    e.preventDefault();
    const m = gridMetrics(grid);
    const startX = e.clientX, startY = e.clientY;
    const origX = panel.x, origY = panel.y;
    let dx = 0, dy = 0;
    el.classList.add('dragging');
    header.setPointerCapture(e.pointerId);
    function move(ev) {
      dx = ev.clientX - startX;
      dy = ev.clientY - startY;
      el.style.transform = 'translate(' + dx + 'px,' + dy + 'px)';
    }
    function up() {
      header.removeEventListener('pointermove', move);
      header.removeEventListener('pointerup', up);
      header.removeEventListener('pointercancel', up);
      el.classList.remove('dragging');
      el.style.transform = '';
      const nx = Math.max(0, Math.min(12 - panel.w, origX + Math.round(dx / m.stepX)));
      const ny = Math.max(0, origY + Math.round(dy / m.stepY));
      if (nx !== panel.x || ny !== panel.y) {
        panel.x = nx; panel.y = ny;
        el.style.gridColumn = (panel.x + 1) + ' / span ' + panel.w;
        el.style.gridRow = (panel.y + 1) + ' / span ' + panel.h;
        saveDashboardDebounced();
        pruneCharts();
        for (const inst of state.charts.values()) inst.redraw();
      }
    }
    header.addEventListener('pointermove', move);
    header.addEventListener('pointerup', up);
    header.addEventListener('pointercancel', up);
  });
}
function attachResize(panel, el, grid) {
  const handle = $('.panel-resize', el);
  handle.addEventListener('pointerdown', (e) => {
    if (window.innerWidth <= 960) return;
    e.preventDefault();
    e.stopPropagation();
    const m = gridMetrics(grid);
    const startX = e.clientX, startY = e.clientY;
    const origW = panel.w, origH = panel.h;
    const startRect = el.getBoundingClientRect();
    let nw = origW, nh = origH;
    el.classList.add('resizing');
    handle.setPointerCapture(e.pointerId);
    function move(ev) {
      nw = Math.max(2, Math.min(12 - panel.x, origW + Math.round((ev.clientX - startX) / m.stepX)));
      nh = Math.max(2, Math.min(12, origH + Math.round((ev.clientY - startY) / m.stepY)));
      el.style.width = Math.max(80, startRect.width + (ev.clientX - startX)) + 'px';
      el.style.height = Math.max(80, startRect.height + (ev.clientY - startY)) + 'px';
    }
    function up() {
      handle.removeEventListener('pointermove', move);
      handle.removeEventListener('pointerup', up);
      handle.removeEventListener('pointercancel', up);
      el.classList.remove('resizing');
      el.style.width = '';
      el.style.height = '';
      if (nw !== panel.w || nh !== panel.h) {
        panel.w = nw; panel.h = nh;
        el.style.gridColumn = (panel.x + 1) + ' / span ' + panel.w;
        el.style.gridRow = (panel.y + 1) + ' / span ' + panel.h;
        saveDashboardDebounced();
      }
      pruneCharts();
      for (const inst of state.charts.values()) inst.redraw();
      const body = $('.panel-body', el);
      if (body && (panel.type === 'gauge' || panel.type === 'stat')) renderPanelBody(panel, body);
    }
    handle.addEventListener('pointermove', move);
    handle.addEventListener('pointerup', up);
    handle.addEventListener('pointercancel', up);
  });
}

function panelFormFields(panel) {
  const ifaceOptions = [{ value: '__device__', label: 'All interfaces — total device (in + out)' }, { value: '', label: panel.type === 'top' ? 'All interfaces' : 'First interface' }]
    .concat(state.interfaces.map((i) => {
      const name = ifaceName(i);
      const desc = i.description ? ' — ' + i.description : '';
      return { value: name, label: name + desc };
    }));
  return [
    { name: 'title', label: 'Title', value: panel.title, required: true },
    { name: 'type', label: 'Panel type', type: 'select', value: panel.type, options: PANEL_TYPES },
    { name: 'interface', label: 'Interface', type: 'select', value: panel.interface, options: ifaceOptions },
    { name: 'w', label: 'Width (columns, 2–12)', type: 'number', value: panel.w, min: 2, max: 12 },
    { name: 'h', label: 'Height (rows, 2–12)', type: 'number', value: panel.h, min: 2, max: 12 },
  ];
}
async function editPanel(panel) {
  const values = await openModal({
    title: 'Edit panel', fields: panelFormFields(panel), submitLabel: 'Save panel', twoCol: false,
  });
  if (!values) return;
  panel.title = values.title;
  panel.type = values.type;
  panel.interface = values.interface;
  panel.scope = values.interface === '__device__' ? 'device' : 'interface';
  panel.w = Math.max(2, Math.min(12 - panel.x, Math.round(num(values.w, panel.w))));
  panel.h = Math.max(2, Math.min(12, Math.round(num(values.h, panel.h))));
  saveDashboardDebounced();
  renderRoute(true);
}
async function addPanel() {
  const d = state.dashboard;
  if (!d) return;
  const bottom = d.panels.reduce((max, p) => Math.max(max, p.y + p.h), 0);
  const draft = {
    id: uid('panel'), type: 'timeseries', title: 'Traffic',
    interface: '__device__', scope: 'device',
    x: 0, y: bottom, w: 6, h: 4,
  };
  const values = await openModal({
    title: 'Add panel', fields: panelFormFields(draft), submitLabel: 'Add panel',
  });
  if (!values) return;
  draft.title = values.title;
  draft.type = values.type;
  draft.interface = values.interface;
  draft.scope = values.interface === '__device__' ? 'device' : 'interface';
  draft.w = Math.max(2, Math.min(12, Math.round(num(values.w, 6))));
  draft.h = Math.max(2, Math.min(12, Math.round(num(values.h, 4))));
  d.panels.push(draft);
  saveDashboardDebounced();
  renderRoute(true);
}

/* ============================== explore ============================== */
async function viewExplore(main, seq) {
  setPage('Explore', 'Inspect one interface in detail · ' + rangeLabel());
  main.innerHTML = loadingHtml('Loading interfaces…');
  try { await loadInterfaces(); } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  const names = state.interfaces.map(ifaceName).filter(Boolean);
  if (!names.includes(state.exploreInterface)) state.exploreInterface = names[0] || '';
  const iface = state.exploreInterface;
  const ifaceOptions = names.map((n) =>
    '<option value="' + esc(n) + '"' + (n === iface ? ' selected' : '') + '>' + esc(n) + '</option>').join('');
  const metricOptions = [['bytes', 'Throughput (bps)'], ['packets', 'Packets per second'], ['flows', 'Flows']]
    .map(([v, l]) => '<option value="' + v + '"' + (state.exploreMetric === v ? ' selected' : '') + '>' + l + '</option>').join('');

  const extra = '<label>Interface <select id="explore-iface" aria-label="Interface">' + ifaceOptions + '</select></label>' +
    '<label>Metric <select id="explore-metric" aria-label="Metric">' + metricOptions + '</select></label>';
  main.innerHTML = rangeToolbarHtml(extra) +
    '<div id="explore-body">' + loadingHtml('Loading series…') + '</div>';
  wireRangeToolbar(() => renderRoute(true));
  $('#explore-iface').addEventListener('change', (e) => {
    state.exploreInterface = e.target.value;
    renderRoute(true);
  });
  $('#explore-metric').addEventListener('change', (e) => {
    state.exploreMetric = e.target.value;
    renderRoute(true);
  });

  const body = $('#explore-body');
  if (!iface) {
    body.innerHTML = '<div class="card empty"><h3>No interfaces yet</h3><p>The collector has not reported any interfaces. Check the Health page.</p></div>';
    return;
  }
  try {
    const { points, step, from, to } = await fetchSeries(iface);
    if (seq !== state.renderSeq || !body.isConnected) return;
    if (!points.length) {
      body.innerHTML = '<div class="card empty"><h3>No data in this range</h3><p>No flow records for ' + esc(iface) + ' between ' +
        esc(fmtDateTime(from)) + ' and ' + esc(fmtDateTime(to)) + '.</p></div>';
      return;
    }
    const stepSec = pointStepSeconds(points, step);
    const colors = seriesColors();
    let series, format;
    if (state.exploreMetric === 'packets') {
      format = (v) => fmtCount(v) + ' pps';
      series = [
        { label: 'Download packets', color: colors.down, fill: true, data: points.map((p) => ({ ts: p.ts, v: p.out_packets / stepSec })) },
        { label: 'Upload packets', color: colors.up, fill: true, data: points.map((p) => ({ ts: p.ts, v: p.in_packets / stepSec })) },
      ];
    } else if (state.exploreMetric === 'flows') {
      format = (v) => fmtCount(v) + ' flows';
      series = [{ label: 'Flows', color: colors.flows, fill: true, data: points.map((p) => ({ ts: p.ts, v: p.flows })) }];
    } else {
      format = fmtBps;
      series = [
        { label: 'Download', color: colors.down, fill: true, data: points.map((p) => ({ ts: p.ts, v: (p.out_bytes * 8) / stepSec })) },
        { label: 'Upload', color: colors.up, fill: true, data: points.map((p) => ({ ts: p.ts, v: (p.in_bytes * 8) / stepSec })) },
      ];
    }
    const totalIn = points.reduce((s, p) => s + p.in_bytes, 0);
    const totalOut = points.reduce((s, p) => s + p.out_bytes, 0);
    const peakIn = Math.max(...points.map((p) => (p.in_bytes * 8) / stepSec));
    const peakOut = Math.max(...points.map((p) => (p.out_bytes * 8) / stepSec));
    const avgIn = totalIn * 8 / Math.max(1, (to - from) / 1000);
    const avgOut = totalOut * 8 / Math.max(1, (to - from) / 1000);
    const totalFlows = points.reduce((s, p) => s + p.flows, 0);
    const speed = ifaceSpeedBps(findInterface(iface));

    body.innerHTML =
      '<div class="stat-cards">' +
      kpi('Download total', fmtBytes(totalOut), 'avg ' + fmtBps(avgOut)) +
      kpi('Upload total', fmtBytes(totalIn), 'avg ' + fmtBps(avgIn)) +
      kpi('Peak download', fmtBps(peakOut), speed ? (peakOut / speed * 100).toFixed(1) + '% of ' + fmtBps(speed) + ' link' : 'highest interval') +
      kpi('Peak upload', fmtBps(peakIn), speed ? (peakIn / speed * 100).toFixed(1) + '% of ' + fmtBps(speed) + ' link' : 'highest interval') +
      kpi('Flows', fmtCount(totalFlows), points.length + ' intervals · step ' + stepSec + 's') +
      '</div>' +
      '<section class="card card-pad"><h3 style="margin-bottom:10px">' + esc(iface) + ' — ' +
      esc(state.exploreMetric === 'bytes' ? 'throughput' : state.exploreMetric) + '</h3>' +
      '<div style="height:340px"><canvas class="chart" id="explore-chart" style="width:100%;height:100%;display:block" aria-label="Explore chart"></canvas></div>' +
      legendHtml(series, format) + '</section>' +
      '<h3 style="margin:20px 0 10px">Intervals</h3>' +
      '<div class="table-wrap"><table class="data"><thead><tr><th>Time</th>' +
      '<th class="num">Download</th><th class="num">Upload</th><th class="num">Download volume</th><th class="num">Upload volume</th>' +
      '<th class="num">Packets</th><th class="num">Flows</th></tr></thead><tbody>' +
      points.slice(-50).reverse().map((p) =>
        '<tr><td>' + esc(fmtDateTime(p.ts)) + '</td>' +
         '<td class="num">' + esc(fmtBps((p.out_bytes * 8) / stepSec)) + '</td>' +
        '<td class="num">' + esc(fmtBps((p.in_bytes * 8) / stepSec)) + '</td>' +
        '<td class="num">' + esc(fmtBytes(p.out_bytes)) + '</td>' +
        '<td class="num">' + esc(fmtBytes(p.in_bytes)) + '</td>' +
        '<td class="num">' + esc(fmtInt(p.in_packets + p.out_packets)) + '</td>' +
        '<td class="num">' + esc(fmtInt(p.flows)) + '</td></tr>').join('') +
      '</tbody></table></div>';
    const inst = mountChart($('#explore-chart', body), series, { format, from, to });
    wireLegend(body, inst);
  } catch (err) {
    if (seq === state.renderSeq && body.isConnected) body.innerHTML = errorHtml(err, null);
  }
}
function kpi(label, value, sub) {
  return '<div class="card kpi"><div class="kpi-label">' + esc(label) + '</div>' +
    '<div class="kpi-value">' + esc(value) + '</div><div class="kpi-sub">' + esc(sub || '') + '</div></div>';
}

/* ============================== interfaces ============================== */
async function viewInterfaces(main, seq) {
  setPage('Interfaces', 'Interfaces reported by the flow collector');
  main.innerHTML = loadingHtml('Loading interfaces…');
  let list;
  try {
    list = await loadInterfaces(true);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  if (!list.length) {
    main.innerHTML = '<div class="card empty"><h3>No interfaces reported</h3>' +
      '<p>Once the collector receives flows, interfaces will appear here automatically.</p></div>';
    return;
  }
  const up = list.filter((i) => String(i.status || 'up').toLowerCase() === 'up').length;
  const dev2 = state.device || {};
  const ingressBps = dev2.ingress_bps != null ? num(dev2.ingress_bps) : list.reduce((s, i) => s + num(i.in_bps), 0);
  const egressBps = dev2.egress_bps != null ? num(dev2.egress_bps) : list.reduce((s, i) => s + num(i.out_bps), 0);
  const throughputBps = dev2.throughput_bps != null ? num(dev2.throughput_bps) : Math.max(ingressBps, egressBps);
  const combinedBps = dev2.combined_bps != null ? num(dev2.combined_bps) : ingressBps + egressBps;
  const router = (list[0] && list[0].router_name) || 'Cisco7606';
  const isAdmin = !state.user || state.user.role === 'admin';
  main.innerHTML =
    '<section class="card card-pad device-card"><div class="device-head">' +
    '<div><h3>' + esc(router) + '</h3><p class="muted">Flow exporter · ' + list.length +
    ' interfaces · ' + up + ' up · ' + (list.length - up) + ' down</p></div>' +
    '<div class="device-speed"><div class="stat-dir stat-down"><div class="stat-dir-label">Download — into device</div>' +
    '<div class="stat-value">' + esc(fmtBps(ingressBps)) + '</div>' +
    '<div class="stat-sub">Upload — out of device ' + esc(fmtBps(egressBps)) + '</div></div>' +
    '<div class="stat-dir stat-up"><div class="stat-dir-label">Total bandwidth</div>' +
    '<div class="stat-value">' + esc(fmtBps(combinedBps)) + '</div>' +
    '<div class="stat-sub">download + upload</div></div></div></div></section>' +
    '<div class="stat-cards">' +
    kpi('Interfaces', String(list.length), up + ' up · ' + (list.length - up) + ' down') +
    kpi('Total received', fmtBytes(list.reduce((s, i) => s + num(i.in_bytes), 0)), 'all interfaces, all time') +
    kpi('Total sent', fmtBytes(list.reduce((s, i) => s + num(i.out_bytes), 0)), 'all interfaces, all time') +
    '</div>' +
    '<div class="toolbar"><label>Search <input type="search" id="iface-search" placeholder="ifIndex, name or description" value="' +
    esc(state.ifaceSearch || '') + '" style="width:280px"></label>' +
    '<span class="muted" id="iface-count"></span><span class="spacer"></span>' +
    (isAdmin ? '<button class="btn btn-primary" id="iface-add" type="button">+ Add interface</button>' : '') +
    '</div><div id="iface-table"></div>';
  const editIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg>';
  const delIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg>';
  function renderRows() {
    const term = String(state.ifaceSearch || '').trim().toLowerCase();
    const rows = list.filter((i) => !term || String(i.ifindex).includes(term) ||
      ifaceName(i).toLowerCase().includes(term) ||
      String(i.description || '').toLowerCase().includes(term) ||
      String(i.router_name || '').toLowerCase().includes(term));
    $('#iface-count', main).textContent = rows.length + ' of ' + list.length + ' interfaces';
    $('#iface-table', main).innerHTML = rows.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Interface name</th><th>ifIndex</th>' +
        '<th>Description</th><th>Status</th><th class="num">In speed</th><th class="num">Out speed</th>' +
        '<th class="num">Received</th><th class="num">Sent</th><th>Last seen</th><th></th></tr></thead><tbody>' +
        rows.map((i) => {
          const name = ifaceName(i);
          const status = String(i.status || 'up').toLowerCase();
          return '<tr><td><span class="cell-main">' + esc(name) + '</span>' +
            (i.manual ? '<span class="cell-sub">edited manually</span>' : '') + '</td>' +
            '<td class="mono">' + esc(i.ifindex != null ? i.ifindex : '—') + '</td>' +
            '<td>' + esc(i.description || '—') + '</td>' +
            '<td><span class="badge ' + (status === 'up' ? 'badge-ok' : 'badge-err') + '">' + esc(status) + '</span></td>' +
            '<td class="num"><strong>' + esc(fmtBps(num(i.in_bps))) + '</strong></td>' +
            '<td class="num"><strong>' + esc(fmtBps(num(i.out_bps))) + '</strong></td>' +
            '<td class="num">' + esc(fmtBytes(i.in_bytes)) + '</td>' +
            '<td class="num">' + esc(fmtBytes(i.out_bytes)) + '</td>' +
            '<td>' + esc(i.last_seen ? fmtDateTimeFull(i.last_seen) : '—') + '</td>' +
            '<td><div class="row-actions"><a class="btn btn-secondary btn-sm" href="#/explore" data-explore="' + esc(name) + '">Explore</a>' +
            (isAdmin
              ? '<button class="icon-btn" data-edit-iface="' + esc(i.ifindex) + '" type="button" title="Edit interface" aria-label="Edit interface">' + editIcon + '</button>' +
                '<button class="icon-btn" data-delete-iface="' + esc(i.ifindex) + '" type="button" title="Delete interface metadata" aria-label="Delete interface metadata">' + delIcon + '</button>'
              : '') +
            '</div></td></tr>';
        }).join('') + '</tbody></table></div>'
      : '<div class="card empty"><h3>No interface matches</h3><p>Try another ifIndex, name or description.</p></div>';
    $$('[data-explore]', main).forEach((a) => a.addEventListener('click', () => {
      state.exploreInterface = a.dataset.explore;
    }));
    $$('[data-edit-iface]', main).forEach((btn) => btn.addEventListener('click', () =>
      ifaceModal(list.find((x) => String(x.ifindex) === btn.dataset.editIface))));
    $$('[data-delete-iface]', main).forEach((btn) => btn.addEventListener('click', async () => {
      const i = list.find((x) => String(x.ifindex) === btn.dataset.deleteIface);
      if (!i) return;
      if (!(await confirmModal('Delete interface metadata',
        'Delete the name and description of ifIndex ' + i.ifindex + ' (' + ifaceName(i) + ')? ' +
        'Traffic history is kept; if flows keep arriving, the interface returns as if' + i.ifindex + '.'))) return;
      try {
        await api('DELETE', '/api/interface-meta/' + encodeURIComponent(i.ifindex));
        toast('Interface metadata deleted.', 'ok');
        renderRoute();
      } catch (err) { toast(err.message, 'err'); }
    }));
  }
  async function ifaceModal(existing) {
    const values = await openModal({
      title: existing ? 'Edit interface' : 'Add interface',
      sub: 'Manual name and description win over every automatic source and are never overwritten by the collector.',
      fields: [
        { name: 'ifindex', label: 'ifIndex', type: 'number', required: true, min: 1,
          value: existing ? existing.ifindex : '',
          hint: existing ? 'ifIndex is the key and cannot be changed here.' : 'The SNMP ifIndex reported in the flows.' },
        { name: 'interface_name', label: 'Interface name', required: true,
          value: existing ? ifaceName(existing) : '', placeholder: 'Port-channel2.1350' },
        { name: 'description', label: 'Description', value: existing ? (existing.description || '') : '',
          placeholder: 'Customer or uplink description' },
        { name: 'router_name', label: 'Router', value: existing ? (existing.router_name || 'Cisco7606') : router },
      ],
      submitLabel: existing ? 'Save interface' : 'Add interface',
    });
    if (!values) return;
    const payload = { ifindex: Number(values.ifindex), interface_name: values.interface_name,
      description: values.description, router_name: values.router_name };
    try {
      if (existing) await api('PUT', '/api/interface-meta/' + encodeURIComponent(existing.ifindex), payload);
      else await api('POST', '/api/interface-meta', payload);
      toast(existing ? 'Interface saved.' : 'Interface added.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }
  const search = $('#iface-search', main);
  search.addEventListener('input', () => { state.ifaceSearch = search.value; renderRows(); });
  const addBtn = $('#iface-add', main);
  if (addBtn) addBtn.addEventListener('click', () => ifaceModal(null));
  renderRows();
}

/* ============================== daily usage ============================== */
async function viewDaily(main, seq) {
  setPage('Usage Breakdown', 'Hourly, daily, monthly and yearly traffic by interface');
  if (!state.dailyTo) {
    const today = new Date();
    state.dailyTo = today.toISOString().slice(0, 10);
    state.dailyFrom = new Date(today.getTime() - 13 * 86400e3).toISOString().slice(0, 10);
  }
  main.innerHTML =
    '<div class="toolbar">' +
    '<label>From <input type="date" id="daily-from" value="' + esc(state.dailyFrom) + '" style="width:auto"></label>' +
    '<label>To <input type="date" id="daily-to" value="' + esc(state.dailyTo) + '" style="width:auto"></label>' +
    '<label>Granularity <select id="daily-gran" style="width:auto">' +
    [['hour','Hourly'],['day','Daily'],['month','Monthly'],['year','Yearly']].map(([g,label])=>'<option value="'+g+'"'+(state.dailyGran===g?' selected':'')+'>'+label+'</option>').join('') +
    '</select></label>' +
    '<button class="btn btn-primary btn-sm" id="daily-apply" type="button">Apply</button>' +
    '<span class="spacer"></span>' +
    '<button class="btn btn-secondary btn-sm" id="daily-csv" type="button">Export CSV</button></div>' +
    '<div id="daily-body">' + loadingHtml('Loading daily usage…') + '</div>';

  $('#daily-apply').addEventListener('click', () => {
    state.dailyFrom = $('#daily-from').value;
    state.dailyTo = $('#daily-to').value; state.dailyGran = $('#daily-gran').value;
    renderRoute(true);
  });

  const body = $('#daily-body');
  try {
    const qs = new URLSearchParams({
      from: new Date(state.dailyFrom + 'T00:00:00').toISOString(),
      to: new Date(state.dailyTo + 'T23:59:59').toISOString(),
    });
    const data = await apiGet('/api/usage?granularity=' + encodeURIComponent(state.dailyGran||'day') + '&from=' + state.dailyFrom + '&to=' + state.dailyTo);
    if (seq !== state.renderSeq || !body.isConnected) return;
    const rows = asList(data, ['rows']).map((r) => ({
      date: String(r.date || '').slice(0, 10),
      interface: r.interface || r.name || '',
      in_bytes: num(r.in_bytes), out_bytes: num(r.out_bytes),
      total_bytes: r.total_bytes != null ? num(r.total_bytes) : num(r.in_bytes) + num(r.out_bytes),
    })).sort((a, b) => b.date.localeCompare(a.date) || b.total_bytes - a.total_bytes);

    if (!rows.length) {
      body.innerHTML = '<div class="card empty"><h3>No usage in this period</h3><p>Try a wider date range.</p></div>';
      return;
    }
    const totalIn = rows.reduce((s, r) => s + r.in_bytes, 0);
    const totalOut = rows.reduce((s, r) => s + r.out_bytes, 0);
    const byDate = new Map();
    for (const r of rows) {
      if (!byDate.has(r.date)) byDate.set(r.date, { inB: 0, outB: 0 });
      const d = byDate.get(r.date);
      d.inB += r.in_bytes; d.outB += r.out_bytes;
    }
    const dates = Array.from(byDate.keys()).sort();
    const colors = seriesColors();
    const busiest = rows.reduce((a, b) => (b.total_bytes > a.total_bytes ? b : a), rows[0]);

    body.innerHTML =
      '<div class="stat-cards">' +
      kpi('Total volume', fmtBytes(totalIn + totalOut), dates.length + ' days') +
      kpi('Received', fmtBytes(totalIn), ((totalIn / Math.max(1, totalIn + totalOut)) * 100).toFixed(0) + '% of total') +
      kpi('Sent', fmtBytes(totalOut), ((totalOut / Math.max(1, totalIn + totalOut)) * 100).toFixed(0) + '% of total') +
      kpi('Busiest day', fmtBytes(busiest.total_bytes), busiest.interface + ' · ' + busiest.date) +
      '</div>' +
      '<section class="card card-pad"><h3 style="margin-bottom:10px">Daily volume (all interfaces)</h3>' +
      '<div style="height:280px"><canvas id="daily-chart" style="width:100%;height:100%;display:block" aria-label="Daily volume chart"></canvas></div>' +
      '<div class="legend"><span><span class="swatch" style="display:inline-block;background:' + esc(colors.down) + '"></span> Download</span>' +
      '<span><span class="swatch" style="display:inline-block;background:' + esc(colors.up) + '"></span> Upload</span></div></section>' +
      '<h3 style="margin:20px 0 10px">Breakdown</h3>' +
      '<div class="table-wrap"><table class="data"><thead><tr><th>Date</th><th>Interface</th>' +
      '<th class="num">In</th><th class="num">Out</th><th class="num">Total</th><th class="num">Share</th></tr></thead><tbody>' +
      rows.map((r) => '<tr><td>' + esc(r.date) + '</td><td><span class="cell-main">' + esc(r.interface) + '</span></td>' +
        '<td class="num">' + esc(fmtBytes(r.in_bytes)) + '</td>' +
        '<td class="num">' + esc(fmtBytes(r.out_bytes)) + '</td>' +
        '<td class="num"><strong>' + esc(fmtBytes(r.total_bytes)) + '</strong></td>' +
        '<td class="num">' + ((r.total_bytes / Math.max(1, totalIn + totalOut)) * 100).toFixed(1) + '%</td></tr>').join('') +
      '</tbody></table></div>';

    const canvas = $('#daily-chart', body);
    const draw = () => {
      if (!canvas.isConnected) return;
      drawBarChart(canvas,
        dates.map((d) => d.slice(5)),
        [
          { label: 'Download', color: colors.down, data: dates.map((d) => byDate.get(d).outB) },
          { label: 'Upload', color: colors.up, data: dates.map((d) => byDate.get(d).inB) },
        ],
        fmtBytes);
    };
    requestAnimationFrame(draw);
    if (window.ResizeObserver) new ResizeObserver(debounce(draw, 80)).observe(canvas);

    $('#daily-csv').addEventListener('click', () => {
      const csv = 'date,interface,in_bytes,out_bytes,total_bytes\n' +
        rows.map((r) => [r.date, r.interface, r.in_bytes, r.out_bytes, r.total_bytes].join(',')).join('\n');
      const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
      const a = document.createElement('a');
      a.href = url;
      a.download = 'netflow-daily-' + state.dailyFrom + '-to-' + state.dailyTo + '.csv';
      a.click();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      toast('CSV exported.', 'ok');
    });
  } catch (err) {
    if (seq === state.renderSeq && body.isConnected) body.innerHTML = errorHtml(err, null);
  }
}

/* ============================== users ============================== */
async function viewUsers(main, seq) {
  setPage('Users', 'Panel accounts and roles');
  main.innerHTML = loadingHtml('Loading users…');
  let users;
  try {
    users = asList(await apiGet('/api/users'), ['users']);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  main.innerHTML =
    '<div class="toolbar"><span class="muted">' + users.length + ' user' + (users.length === 1 ? '' : 's') + '</span>' +
    '<span class="spacer"></span><button class="btn btn-primary" id="new-user" type="button">+ New user</button></div>' +
    (users.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Username</th><th>Role</th><th>Status</th>' +
        '<th>Created</th><th>Last sign-in</th><th></th></tr></thead><tbody>' +
        users.map((u) => {
          const enabled = u.enabled !== false && u.disabled !== true;
          return '<tr><td><span class="cell-main">' + esc(u.username || u.name || '—') + '</span>' +
            (state.user && String(u.username) === String(state.user.username) ? '<span class="cell-sub">You</span>' : '') + '</td>' +
            '<td><span class="badge ' + (u.role === 'admin' ? 'badge-blue' : '') + '">' + esc(u.role || 'viewer') + '</span></td>' +
            '<td><span class="badge ' + (enabled ? 'badge-ok' : 'badge-err') + '">' + (enabled ? 'Enabled' : 'Disabled') + '</span></td>' +
            '<td>' + esc(u.created_at ? fmtDateTimeFull(u.created_at) : '—') + '</td>' +
            '<td>' + esc(u.last_login ? fmtDateTimeFull(u.last_login) : 'Never') + '</td>' +
            '<td><div class="row-actions">' +
            '<button class="icon-btn" data-edit-user="' + esc(u.id) + '" type="button" title="Edit user" aria-label="Edit user">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
            '<button class="icon-btn" data-delete-user="' + esc(u.id) + '" type="button" title="Delete user" aria-label="Delete user">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>' +
            '</div></td></tr>';
        }).join('') + '</tbody></table></div>'
      : '<div class="card empty"><h3>No users</h3><p>Create the first panel account.</p></div>');

  const roleOptions = [
    { value: 'viewer', label: 'Viewer — read-only' },
    { value: 'admin', label: 'Admin — full access' },
  ];
  $('#new-user').addEventListener('click', async () => {
    const values = await openModal({
      title: 'New user',
      fields: [
        { name: 'username', label: 'Username', required: true, autocomplete: 'off' },
        { name: 'password', label: 'Password', type: 'password', required: true, autocomplete: 'new-password' },
        { name: 'role', label: 'Role', type: 'select', value: 'viewer', options: roleOptions },
        { name: 'enabled', label: 'Enabled', type: 'checkbox', value: true },
      ],
      submitLabel: 'Create user',
    });
    if (!values) return;
    try {
      await api('POST', '/api/users', values);
      toast('User created.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  });
  $$('[data-edit-user]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const u = users.find((x) => String(x.id) === btn.dataset.editUser);
    if (!u) return;
    const values = await openModal({
      title: 'Edit user',
      fields: [
        { name: 'username', label: 'Username', value: u.username || '', required: true, autocomplete: 'off' },
        { name: 'password', label: 'New password', type: 'password', autocomplete: 'new-password', hint: 'Leave blank to keep the current password.' },
        { name: 'role', label: 'Role', type: 'select', value: u.role || 'viewer', options: roleOptions },
        { name: 'enabled', label: 'Enabled', type: 'checkbox', value: u.enabled !== false },
      ],
      submitLabel: 'Save user',
    });
    if (!values) return;
    const payload = { username: values.username, role: values.role, enabled: values.enabled };
    if (values.password) payload.password = values.password;
    try {
      await api('PUT', '/api/users/' + encodeURIComponent(u.id), payload);
      toast('User saved.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  $$('[data-delete-user]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const u = users.find((x) => String(x.id) === btn.dataset.deleteUser);
    if (!u) return;
    if (!(await confirmModal('Delete user', 'Delete the account “' + (u.username || u.id) + '”? They will no longer be able to sign in.'))) return;
    try {
      await api('DELETE', '/api/users/' + encodeURIComponent(u.id));
      toast('User deleted.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
}

/* ============================== API keys ============================== */
async function viewKeys(main, seq) {
  setPage('API Keys', 'Programmatic access to the NetFlow API');
  main.innerHTML = loadingHtml('Loading API keys…');
  let keys;
  try {
    keys = asList(await apiGet('/api/keys'), ['keys', 'api_keys']);
  } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  main.innerHTML =
    '<div class="toolbar"><span class="muted">' + keys.length + ' key' + (keys.length === 1 ? '' : 's') +
    ' · A key secret is shown only once, at creation.</span>' +
    '<span class="spacer"></span><button class="btn btn-primary" id="new-key" type="button">+ New API key</button></div>' +
    (keys.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Name</th><th>Key</th><th>Role</th><th>Status</th>' +
        '<th>Created</th><th>Last used</th><th>Expires</th><th></th></tr></thead><tbody>' +
        keys.map((k) => {
          const enabled = k.enabled !== false && k.revoked !== true;
          const expired = k.expires_at && parseTs(k.expires_at) < Date.now();
          return '<tr><td><span class="cell-main">' + esc(k.name || 'Unnamed key') + '</span></td>' +
            '<td class="mono">' + esc(k.prefix || '••••••••') + '…</td>' +
            '<td><span class="badge ' + (k.role === 'admin' ? 'badge-blue' : '') + '">' + esc(k.role || 'viewer') + '</span></td>' +
            '<td><span class="badge ' + (expired ? 'badge-warn' : enabled ? 'badge-ok' : 'badge-err') + '">' +
            (expired ? 'Expired' : enabled ? 'Active' : 'Revoked') + '</span></td>' +
            '<td>' + esc(k.created_at ? fmtDateTimeFull(k.created_at) : '—') + '</td>' +
            '<td>' + esc(k.last_used_at ? fmtDateTimeFull(k.last_used_at) : 'Never') + '</td>' +
            '<td>' + esc(k.expires_at ? fmtDateTimeFull(k.expires_at) : 'Never') + '</td>' +
            '<td><div class="row-actions">' +
            '<button class="icon-btn" data-edit-key="' + esc(k.id) + '" type="button" title="Edit key" aria-label="Edit API key">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
            '<button class="icon-btn" data-delete-key="' + esc(k.id) + '" type="button" title="Revoke key" aria-label="Revoke API key">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>' +
            '</div></td></tr>';
        }).join('') + '</tbody></table></div>'
      : '<div class="card empty"><h3>No API keys</h3><p>Create a key to query flow data from scripts and exporters.</p></div>');

  $('#new-key').addEventListener('click', async () => {
    const values = await openModal({
      title: 'New API key',
      sub: 'The secret is shown once after creation — copy it somewhere safe.',
      fields: [
        { name: 'name', label: 'Name', required: true, placeholder: 'e.g. grafana-exporter' },
        { name: 'role', label: 'Role', type: 'select', value: 'viewer', options: [
          { value: 'viewer', label: 'Viewer — read-only' },
          { value: 'admin', label: 'Admin — full access' },
        ] },
        { name: 'expires_at', label: 'Expires on (optional)', type: 'date' },
      ],
      submitLabel: 'Create key',
    });
    if (!values) return;
    const payload = { name: values.name, role: values.role };
    if (values.expires_at) payload.expires_at = new Date(values.expires_at + 'T23:59:59').toISOString();
    try {
      const created = await api('POST', '/api/keys', payload);
      const secret = created && (created.key || created.secret || created.token);
      if (secret) {
        await openModal({
          title: 'API key created',
          sub: 'Copy this secret now. It will not be shown again.',
          extraHtml: '<p class="key-once" id="key-secret">' + esc(secret) + '</p>',
          submitLabel: 'Done',
          onOpen(root) {
            const actions = $('.modal-actions', root);
            const copyBtn = document.createElement('button');
            copyBtn.type = 'button';
            copyBtn.className = 'btn btn-secondary';
            copyBtn.textContent = 'Copy secret';
            copyBtn.addEventListener('click', async () => {
              try {
                await navigator.clipboard.writeText(secret);
                toast('API key copied to clipboard.', 'ok');
              } catch (_) {
                const el = $('#key-secret', root);
                const range = document.createRange();
                range.selectNodeContents(el);
                const sel = window.getSelection();
                sel.removeAllRanges();
                sel.addRange(range);
                toast('Select and copy the highlighted secret.', 'ok');
              }
            });
            actions.insertBefore(copyBtn, actions.firstChild);
          },
        });
      } else {
        toast('API key created.', 'ok');
      }
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  });
  $$('[data-edit-key]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const k = keys.find((x) => String(x.id) === btn.dataset.editKey);
    if (!k) return;
    const values = await openModal({
      title: 'Edit API key',
      fields: [
        { name: 'name', label: 'Name', value: k.name || '', required: true },
        { name: 'enabled', label: 'Enabled', type: 'checkbox', value: k.enabled !== false },
        { name: 'expires_at', label: 'Expires on (optional)', type: 'date',
          value: k.expires_at ? String(k.expires_at).slice(0, 10) : '' },
      ],
      submitLabel: 'Save key',
    });
    if (!values) return;
    try {
      await api('PUT', '/api/keys/' + encodeURIComponent(k.id), {
        name: values.name,
        enabled: values.enabled,
        expires_at: values.expires_at ? new Date(values.expires_at + 'T23:59:59').toISOString() : null,
      });
      toast('API key saved.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  $$('[data-delete-key]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const k = keys.find((x) => String(x.id) === btn.dataset.deleteKey);
    if (!k) return;
    if (!(await confirmModal('Revoke API key',
      'Revoke “' + (k.name || 'this key') + '”? Anything using it will stop working immediately.', 'Revoke'))) return;
    try {
      await api('DELETE', '/api/keys/' + encodeURIComponent(k.id));
      toast('API key revoked.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
}

/* ============================== health ============================== */
async function viewHealth(main, seq) {
  setPage('Health', 'Collector status and active alerts');
  main.innerHTML = loadingHtml('Checking collector health…');
  let health = null, alerts = [], healthErr = null;
  try { health = await refreshHealth(); } catch (err) { healthErr = err; }
  try { alerts = asList(await apiGet('/api/alerts'), ['alerts']); } catch (_) { alerts = []; }
  if (seq !== state.renderSeq) return;
  if (!health) {
    main.innerHTML = errorHtml(healthErr || new Error('Health endpoint did not respond.'), 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  const gap = healthGapSeconds(health);
  const status = String(health.status || health.collector || 'unknown').toLowerCase();
  const down = ['down', 'error', 'critical', 'stopped'].includes(status);
  const gapWarn = gap != null && gap > GAP_WARN_SECONDS;
  const lastFlow = parseTs(health.last_flow_at || health.last_seen || health.last_flow);
  const uptime = num(health.uptime_seconds);
  const uptimeLabel = uptime
    ? Math.floor(uptime / 86400) + 'd ' + Math.floor((uptime % 86400) / 3600) + 'h ' + Math.floor((uptime % 3600) / 60) + 'm'
    : '—';

  const detailRows = Object.entries(health)
    .filter(([, v]) => v == null || ['string', 'number', 'boolean'].includes(typeof v))
    .map(([k, v]) => '<dt>' + esc(k.replace(/_/g, ' ')) + '</dt><dd>' + esc(v == null ? '—' : v) + '</dd>')
    .join('');

  const sevBadge = (s) => {
    s = String(s || 'info').toLowerCase();
    if (s === 'critical' || s === 'error') return 'badge-err';
    if (s === 'warning' || s === 'warn') return 'badge-warn';
    return 'badge-blue';
  };

  main.innerHTML =
    '<div class="health-grid">' +
    kpi('Collector', down ? 'Down' : gapWarn ? 'Flow gap' : 'Running',
      'status: ' + (health.status || health.collector || 'unknown')) +
    kpi('Last flow', Number.isNaN(lastFlow) ? (gap != null ? fmtAgo(Date.now() - gap * 1000) : '—') : fmtAgo(lastFlow),
      Number.isNaN(lastFlow) ? '' : fmtDateTimeFull(lastFlow)) +
    kpi('Flows / second', health.flows_per_sec != null ? fmtCount(health.flows_per_sec) : '—',
      health.packets_per_sec != null ? fmtCount(health.packets_per_sec) + ' packets/s' : '') +
    kpi('Uptime', uptimeLabel, health.version ? 'version ' + health.version : '') +
    kpi('Dropped flows', health.dropped_flows != null ? fmtInt(health.dropped_flows) : '—',
      health.storage_bytes != null ? 'storage ' + fmtBytes(health.storage_bytes) : '') +
    kpi('Database', String(health.database || '—'), health.interfaces != null ? health.interfaces + ' interfaces' : '') +
    '</div>' +
    '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px;align-items:start">' +
    '<section class="card card-pad"><h3 style="margin-bottom:14px">Collector details</h3>' +
    '<dl class="detail-list">' + detailRows + '</dl></section>' +
    '<section class="card"><h3 style="padding:16px 16px 6px">Alerts</h3>' +
    (alerts.length
      ? alerts.map((a) =>
          '<div class="alert-row"><span class="badge ' + sevBadge(a.severity) + '">' + esc(a.severity || 'info') + '</span>' +
          '<div class="alert-body"><div class="alert-title">' + esc(a.title || a.message || 'Alert') + '</div>' +
          (a.message && a.title ? '<div class="alert-sub">' + esc(a.message) + '</div>' : '') +
          '<div class="alert-sub">' + esc([a.interface, a.created_at ? fmtDateTimeFull(a.created_at) : '', a.status]
            .filter(Boolean).join(' · ')) + '</div></div></div>').join('')
      : '<div class="empty"><h3>No alerts</h3><p>Nothing needs attention right now.</p></div>') +
    '</section></div>';
}

/* ============================== nfsen-ng parity: shared ============================== */
const TOP_STATS = [
  { value: 'srcip', label: 'Source IP', keyLabel: 'Source IP' },
  { value: 'dstip', label: 'Destination IP', keyLabel: 'Destination IP' },
  { value: 'srcport', label: 'Source port', keyLabel: 'Source port' },
  { value: 'dstport', label: 'Destination port', keyLabel: 'Destination port' },
  { value: 'proto', label: 'Protocol', keyLabel: 'Protocol' },
  { value: 'srcas', label: 'Source AS', keyLabel: 'Source AS' },
  { value: 'dstas', label: 'Destination AS', keyLabel: 'Destination AS' },
];
const PORT_SERVICES = {
  22: 'SSH', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3', 123: 'NTP',
  143: 'IMAP', 161: 'SNMP', 443: 'HTTPS', 465: 'SMTPS', 587: 'Submission',
  993: 'IMAPS', 995: 'POP3S', 1194: 'OpenVPN', 1723: 'PPTP', 3306: 'MySQL',
  3389: 'RDP', 5060: 'SIP', 5432: 'PostgreSQL', 8080: 'HTTP alt', 8443: 'HTTPS alt',
};
const PROTO_NAMES = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' };
function protoLabel(proto) {
  const s = String(proto == null ? '' : proto).trim();
  if (!s) return '—';
  if (/^\d+$/.test(s)) return PROTO_NAMES[s] ? PROTO_NAMES[s] + ' (' + s + ')' : 'Proto ' + s;
  return s.toUpperCase();
}
function topKeyLabel(stat, key) {
  const k = String(key == null ? '' : key);
  if (stat === 'proto') return protoLabel(k);
  if (stat === 'srcas' || stat === 'dstas') return /^as/i.test(k) ? k.toUpperCase() : 'AS' + k;
  if (stat === 'srcport' || stat === 'dstport') {
    return PORT_SERVICES[k] ? k + ' · ' + PORT_SERVICES[k] : k;
  }
  return k;
}
/* Shown before any nfdump-backed query runs: these scans read capture files
   on the server, so they never auto-run on page load. */
function notRunHtml(title, text) {
  return '<div class="card empty"><h3>' + esc(title) + '</h3><p>' + esc(text) + '</p></div>';
}
function lastRunHtml(result) {
  if (!result) return '';
  return '<span class="muted">Last run ' + esc(fmtDateTimeFull(result.ranAt)) +
    (result.paramsLabel ? ' · ' + esc(result.paramsLabel) : '') + '</span>';
}
function shareBarHtml(bytes, total) {
  const pct = total > 0 ? (num(bytes) / total) * 100 : 0;
  return '<span class="share-cell"><span class="share-bar"><span style="width:' +
    Math.max(0, Math.min(100, pct)).toFixed(1) + '%"></span></span>' +
    '<span class="share-pct">' + pct.toFixed(1) + '%</span></span>';
}
function limitOptionsHtml(current, values) {
  return values.map((v) =>
    '<option value="' + v + '"' + (Number(current) === v ? ' selected' : '') + '>' + v + '</option>').join('');
}
function downloadCsv(filename, header, rows) {
  const cell = (v) => {
    const s = String(v == null ? '' : v);
    return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const csv = [header].concat(rows).map((r) => r.map(cell).join(',')).join('\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
  toast('CSV exported.', 'ok');
}
function sortedRows(rows, sort) {
  const dir = sort.dir < 0 ? -1 : 1;
  return rows.slice().sort((a, b) => {
    const av = a[sort.key], bv = b[sort.key];
    if (typeof av === 'number' || typeof bv === 'number') return (num(av) - num(bv)) * dir;
    return String(av == null ? '' : av).localeCompare(String(bv == null ? '' : bv)) * dir;
  });
}
function sortThHtml(label, key, sort, numeric) {
  const active = sort.key === key;
  const arrow = active ? (sort.dir < 0 ? ' ↓' : ' ↑') : '';
  return '<th' + (numeric ? ' class="num"' : '') + '><button type="button" class="sort-btn' +
    (active ? ' active' : '') + '" data-sort="' + esc(key) + '" title="Sort by ' + esc(label) + '">' +
    esc(label) + arrow + '</button></th>';
}
function wireSortHeaders(root, sort, rerender) {
  $$('[data-sort]', root).forEach((btn) => btn.addEventListener('click', () => {
    if (sort.key === btn.dataset.sort) sort.dir = -sort.dir;
    else { sort.key = btn.dataset.sort; sort.dir = -1; }
    rerender();
  }));
}
function summaryNoteHtml(data) {
  if (data && data.note) {
    return '<div class="cost-note cost-note-warn" role="alert"><strong>No capture data:</strong> ' +
      esc(data.note) + '. The collector may not have written flow files yet — check Health.</div>';
  }
  return '';
}

/* ============================== top talkers ============================== */
async function viewTop(main, seq) {
  setPage('Top Talkers', 'Heaviest sources, destinations, ports, protocols and AS numbers');
  const statOptions = TOP_STATS.map((s) =>
    '<option value="' + s.value + '"' + (state.topStat === s.value ? ' selected' : '') + '>' + esc(s.label) + '</option>').join('');
  main.innerHTML =
    '<div class="toolbar"><label>Statistic <select id="top-stat" aria-label="Statistic">' + statOptions + '</select></label>' +
    '<label>Limit <select id="top-limit" aria-label="Row limit">' + limitOptionsHtml(state.topLimit, [10, 25, 50, 100, 250, 500]) + '</select></label>' +
    '<button class="btn btn-primary btn-sm" id="top-run" type="button">Refresh</button>' +
    '<span class="spacer"></span><span id="top-lastrun">' + lastRunHtml(state.topResult) + '</span>' +
    (state.topResult ? '<button class="btn btn-secondary btn-sm" id="top-csv" type="button">Export CSV</button>' : '') +
    '</div><div id="top-body"></div>';

  const body = $('#top-body');
  function renderResult() {
    const result = state.topResult;
    if (!result) {
      body.innerHTML = loadingHtml('Loading top talkers…');
      return;
    }
    const rows = sortedRows(result.rows, state.topSort);
    const totalBytes = result.rows.reduce((s, r) => s + num(r.bytes), 0);
    const totalPackets = result.rows.reduce((s, r) => s + num(r.packets), 0);
    const totalFlows = result.rows.reduce((s, r) => s + num(r.flows), 0);
    const statLabel = (TOP_STATS.find((s) => s.value === result.stat) || {}).keyLabel || 'Key';
    const maxBytes = Math.max(1, ...result.rows.map((r) => num(r.bytes)));
    const bars = result.rows.slice(0, 15).map((r) =>
      '<div class="rank-row"><span class="rank-key mono" title="' + esc(topKeyLabel(result.stat, r.key)) + '">' +
      esc(topKeyLabel(result.stat, r.key)) + '</span>' +
      '<span class="rank-bar"><span style="width:' + ((num(r.bytes) / maxBytes) * 100).toFixed(1) + '%"></span></span>' +
      '<span class="rank-val">' + esc(fmtBytes(r.bytes)) + ' · ' +
      (totalBytes ? ((num(r.bytes) / totalBytes) * 100).toFixed(1) : '0.0') + '%</span></div>').join('');
    body.innerHTML = summaryNoteHtml(result) +
      '<div class="stat-cards">' +
      kpi('Entries returned', fmtInt(result.rows.length), 'by ' + statLabel.toLowerCase()) +
      kpi('Total bytes', fmtBytes(totalBytes), 'of returned entries') +
      kpi('Total packets', fmtInt(totalPackets), totalPackets ? 'avg ' + fmtBytes(totalBytes / totalPackets) + ' per packet' : '') +
      kpi('Total flows', fmtInt(totalFlows), result.summary && result.summary.files != null ? result.summary.files + ' capture files scanned' : '') +
      '</div>' +
      (result.rows.length
        ? '<section class="card card-pad" style="margin-bottom:16px"><h3 style="margin-bottom:12px">Top ' +
          Math.min(15, result.rows.length) + ' by bytes</h3><div class="rank-list">' + bars + '</div>' +
          '<p class="muted" style="margin:12px 0 0">Select a row in the table to open it as a Flows filter.</p></section>' +
          '<div class="table-wrap"><table class="data"><thead><tr><th class="num">#</th>' +
          sortThHtml(statLabel, 'key', state.topSort, false) +
          sortThHtml('Bytes', 'bytes', state.topSort, true) + '<th class="num">Share</th>' +
          sortThHtml('Packets', 'packets', state.topSort, true) +
          sortThHtml('Flows', 'flows', state.topSort, true) +
          '<th class="num">Bytes / flow</th></tr></thead><tbody>' +
          rows.map((r, i) =>
            '<tr class="clickable" data-top-key="' + esc(r.key) + '" tabindex="0" title="Open in Flows">' +
            '<td class="num muted">' + (i + 1) + '</td>' +
            '<td><span class="cell-main mono">' + esc(topKeyLabel(result.stat, r.key)) + '</span></td>' +
            '<td class="num"><strong>' + esc(fmtBytes(r.bytes)) + '</strong></td>' +
            '<td class="num">' + shareBarHtml(r.bytes, totalBytes) + '</td>' +
            '<td class="num">' + esc(fmtInt(r.packets)) + '</td>' +
            '<td class="num">' + esc(fmtInt(r.flows)) + '</td>' +
            '<td class="num">' + esc(num(r.flows) ? fmtBytes(num(r.bytes) / num(r.flows)) : '—') + '</td></tr>').join('') +
          '</tbody></table></div>'
        : notRunHtml('No rows returned', 'The scan found no flow records. Check the collector on the Health page.'));
    wireSortHeaders(body, state.topSort, renderResult);
    $$('[data-top-key]', body).forEach((tr) => {
      const open = () => {
        const key = tr.dataset.topKey;
        const expr = {
          srcip: 'src ip ' + key, dstip: 'dst ip ' + key,
          srcport: 'src port ' + key, dstport: 'dst port ' + key,
          proto: 'proto ' + String(key).toLowerCase().replace(/[^a-z]/g, ''),
          srcas: 'src as ' + key, dstas: 'dst as ' + key,
        }[result.stat] || '';
        state.flowsFilter = expr;
        toast('Filter set in Flows.', 'ok');
        location.hash = '#/flows';
      };
      tr.addEventListener('click', open);
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
    });
  }
  renderResult();

  $('#top-stat').addEventListener('change', (e) => { state.topStat = e.target.value; runTop(); });
  $('#top-limit').addEventListener('change', (e) => { state.topLimit = Number(e.target.value) || 25; runTop(); });
  const csvBtn = $('#top-csv');
  if (csvBtn) csvBtn.addEventListener('click', () => {
    const r = state.topResult;
    if (r) downloadCsv('netflow-top-' + r.stat + '.csv', ['key', 'bytes', 'packets', 'flows'],
      r.rows.map((x) => [x.key, x.bytes, x.packets, x.flows]));
  });
  let topRunning = false;
  async function runTop() {
    if (topRunning) return; topRunning = true;
    const btn = $('#top-run');
    if (btn) { btn.disabled = true; btn.textContent = 'Refreshing…'; }
    if (!state.topResult) body.innerHTML = loadingHtml('Loading top talkers…');
    try {
      const qs = new URLSearchParams({ stat: state.topStat, limit: String(state.topLimit) });
      const data = await apiGet('/api/top?' + qs.toString());
      if (seq !== state.renderSeq || !body.isConnected) { topRunning = false; return; }
      state.topResult = {
        stat: state.topStat,
        rows: asList(data, ['rows']).map((r) => ({
          key: r.key, bytes: num(r.bytes), packets: num(r.packets), flows: num(r.flows),
        })),
        summary: data && data.summary ? data.summary : null,
        note: data && data.note ? data.note : null,
        ranAt: Date.now(),
        paramsLabel: 'statistic ' + state.topStat + ', limit ' + state.topLimit,
      };
      renderRoute(true); // re-render toolbar (CSV button, last-run) from cache, no new scan
    } catch (err) {
      if (seq === state.renderSeq && body.isConnected) {
        body.innerHTML = errorHtml(err, null);
        if (btn) { btn.disabled = false; btn.textContent = 'Refresh'; }
      }
    } finally { topRunning = false; }
  }
  $('#top-run').addEventListener('click', runTop);
  const fresh = state.topResult && state.topResult.stat === state.topStat &&
    (Date.now() - state.topResult.ranAt) < 5 * 60 * 1000;
  if (!fresh) runTop();
}

/* ============================== flows + saved filters ============================== */
const FILTER_CHIPS = [
  'proto tcp', 'proto udp', 'dst port 443', 'dst port 53',
  'src net 10.0.0.0/8', 'dst net 10.0.0.0/8', 'host 10.0.0.11',
];
function filterSyntaxError(expr) {
  if (!expr) return '';
  if (!/^[A-Za-z0-9 ._:/()<>!=+-]+$/.test(expr)) {
    return 'Filter contains characters the server rejects. Use letters, numbers and . _ : / ( ) < > ! = + - only (no quotes or semicolons).';
  }
  return '';
}
async function loadSavedFilters() {
  const data = await apiGet('/api/filters');
  state.savedFilters = asList(data, ['rows', 'filters']).map((f) => ({
    id: f.id, name: f.name || 'Untitled filter', expression: f.expression || '',
  }));
  return state.savedFilters;
}
async function viewFlows(main, seq) {
  setPage('Flows', 'Raw flow records with an nfdump filter expression and saved filters');
  main.innerHTML =
    '<div class="toolbar flows-toolbar">' +
    '<label class="filter-field">Filter expression ' +
    '<input type="text" id="flows-filter" class="mono" autocomplete="off" spellcheck="false" ' +
    'placeholder="e.g. proto tcp and dst port 443" value="' + esc(state.flowsFilter) + '"></label>' +
    '<label>Limit <select id="flows-limit" aria-label="Row limit">' +
    limitOptionsHtml(state.flowsLimit, [25, 50, 100, 250, 500, 1000]) + '</select></label>' +
    '<button class="btn btn-primary btn-sm" id="flows-run" type="button">Refresh</button>' +
    '<button class="btn btn-secondary btn-sm" id="flows-save" type="button">Save filter</button>' +
    '<span class="spacer"></span><span id="flows-lastrun">' + lastRunHtml(state.flowsResult) + '</span>' +
    (state.flowsResult ? '<button class="btn btn-secondary btn-sm" id="flows-csv" type="button">Export CSV</button>' : '') +
    '</div>' +
    '<div class="chip-row" aria-label="Filter building blocks"><span class="muted">Insert:</span>' +
    FILTER_CHIPS.map((c) => '<button type="button" class="chip-btn mono" data-chip="' + esc(c) + '">' + esc(c) + '</button>').join('') +
    '<button type="button" class="chip-btn" id="flows-clear">Clear</button></div>' +
    '<p class="form-error" id="flows-filter-error" role="alert" hidden></p>' +
    '<div class="two-col"><div id="flows-body" class="two-col-main"></div>' +
    '<aside class="card card-pad two-col-side" aria-label="Saved filters">' +
    '<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px"><h3 style="flex:1">Saved filters</h3>' +
    '<button class="btn btn-secondary btn-sm" id="filter-new" type="button">+ New</button></div>' +
    '<div id="saved-filters">' + loadingHtml('Loading saved filters…') + '</div></aside></div>';

  const body = $('#flows-body');
  const filterInput = $('#flows-filter');
  filterInput.addEventListener('input', () => {
    state.flowsFilter = filterInput.value;
    const err = filterSyntaxError(filterInput.value.trim());
    const errEl = $('#flows-filter-error');
    errEl.textContent = err;
    errEl.hidden = !err;
  });
  filterInput.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); $('#flows-run').click(); }
  });
  $('#flows-limit').addEventListener('change', (e) => { state.flowsLimit = Number(e.target.value) || 100; });
  $$('[data-chip]', main).forEach((btn) => btn.addEventListener('click', () => {
    const cur = filterInput.value.trim();
    filterInput.value = cur ? cur + ' and ' + btn.dataset.chip : btn.dataset.chip;
    filterInput.dispatchEvent(new Event('input'));
    filterInput.focus();
  }));
  $('#flows-clear').addEventListener('click', () => {
    filterInput.value = '';
    filterInput.dispatchEvent(new Event('input'));
    filterInput.focus();
  });

  function renderResult() {
    const result = state.flowsResult;
    if (!result) {
      body.innerHTML = loadingHtml('Loading flows…');
      return;
    }
    const rows = sortedRows(result.rows, state.flowsSort);
    const totalBytes = result.rows.reduce((s, r) => s + num(r.bytes), 0);
    const totalPackets = result.rows.reduce((s, r) => s + num(r.packets), 0);
    const summary = result.summary || {};
    body.innerHTML = summaryNoteHtml(result) +
      '<div class="stat-cards">' +
      kpi('Flows returned', fmtInt(result.rows.length),
        summary.matched != null ? fmtInt(summary.matched) + ' matched the filter' : 'limit ' + result.limit) +
      kpi('Total bytes', fmtBytes(totalBytes), 'of returned flows') +
      kpi('Total packets', fmtInt(totalPackets), totalPackets ? 'avg ' + fmtBytes(totalBytes / totalPackets) + ' per packet' : '') +
      kpi('Capture files', summary.files != null ? fmtInt(summary.files) : '—', 'scanned on the server') +
      '</div>' +
      (result.rows.length
        ? '<div class="table-wrap"><table class="data"><thead><tr>' +
          sortThHtml('Time', 'tsMs', state.flowsSort, false) +
          '<th>Source</th><th>Destination</th><th>Protocol</th>' +
          sortThHtml('Bytes', 'bytes', state.flowsSort, true) +
          sortThHtml('Packets', 'packets', state.flowsSort, true) +
          '<th class="num">Bytes / packet</th></tr></thead><tbody>' +
          rows.map((r) =>
            '<tr><td>' + esc(Number.isNaN(r.tsMs) ? (r.ts || '—') : fmtDateTimeFull(r.tsMs)) + '</td>' +
            '<td class="mono"><span class="cell-main">' + esc(r.src || '—') + '</span>' +
            (num(r.srcport) ? '<span class="cell-sub">port ' + esc(r.srcport) +
              (PORT_SERVICES[r.srcport] ? ' · ' + esc(PORT_SERVICES[r.srcport]) : '') + '</span>' : '') + '</td>' +
            '<td class="mono"><span class="cell-main">' + esc(r.dst || '—') + '</span>' +
            (num(r.dstport) ? '<span class="cell-sub">port ' + esc(r.dstport) +
              (PORT_SERVICES[r.dstport] ? ' · ' + esc(PORT_SERVICES[r.dstport]) : '') + '</span>' : '') + '</td>' +
            '<td><span class="badge badge-blue">' + esc(protoLabel(r.proto)) + '</span></td>' +
            '<td class="num"><strong>' + esc(fmtBytes(r.bytes)) + '</strong></td>' +
            '<td class="num">' + esc(fmtInt(r.packets)) + '</td>' +
            '<td class="num">' + esc(num(r.packets) ? fmtBytes(num(r.bytes) / num(r.packets)) : '—') + '</td></tr>').join('') +
          '</tbody></table></div>'
        : notRunHtml('No flows matched', 'No records matched this filter in the scanned capture files. Loosen the filter and run again.'));
    wireSortHeaders(body, state.flowsSort, renderResult);
  }
  renderResult();

  const csvBtn = $('#flows-csv');
  if (csvBtn) csvBtn.addEventListener('click', () => {
    const r = state.flowsResult;
    if (r) downloadCsv('netflow-flows.csv', ['ts', 'src', 'dst', 'srcport', 'dstport', 'proto', 'bytes', 'packets'],
      r.rows.map((x) => [x.ts, x.src, x.dst, x.srcport, x.dstport, x.proto, x.bytes, x.packets]));
  });

  let flowsRunning=false;
  async function runFlows() {
    if(flowsRunning) return; flowsRunning=true;
    const expr = filterInput.value.trim();
    const syntaxErr = filterSyntaxError(expr);
    if (syntaxErr) {
      const errEl = $('#flows-filter-error');
      errEl.textContent = syntaxErr;
      errEl.hidden = false;
      filterInput.focus();
      flowsRunning=false; return;
    }
    state.flowsFilter = expr;
    const btn = $('#flows-run');
    if(btn){btn.disabled=true;btn.textContent='Refreshing…';}
    if(!state.flowsResult) body.innerHTML = loadingHtml('Loading flows…');
    try {
      const qs = new URLSearchParams({ filter: expr, limit: String(state.flowsLimit) });
      const data = await apiGet('/api/flows?' + qs.toString());
      if (seq !== state.renderSeq || !body.isConnected) { flowsRunning=false; return; }
      state.flowsResult = {
        filter: expr, limit: state.flowsLimit,
        rows: asList(data, ['rows']).map((r) => ({
          ts: r.ts, tsMs: parseTs(r.ts), src: r.src, dst: r.dst,
          srcport: r.srcport, dstport: r.dstport, proto: r.proto,
          bytes: num(r.bytes), packets: num(r.packets),
        })),
        summary: data && data.summary ? data.summary : null,
        note: data && data.note ? data.note : null,
        ranAt: Date.now(),
        paramsLabel: (expr ? 'filter “' + expr + '”, ' : 'no filter, ') + 'limit ' + state.flowsLimit,
      };
      renderRoute(true);
    } catch (err) {
      if (seq === state.renderSeq && body.isConnected) {
        body.innerHTML = errorHtml(err, null);
        if (btn) { btn.disabled = false; btn.textContent = 'Refresh'; }
      }
    } finally { flowsRunning=false; }
  }
  $('#flows-run').addEventListener('click', runFlows);
  $('#flows-limit').addEventListener('change', runFlows);
  const flowsFresh = state.flowsResult && state.flowsResult.filter === state.flowsFilter.trim() &&
    (Date.now() - state.flowsResult.ranAt) < 5*60*1000;
  if (!flowsFresh) runFlows();

  /* ---- saved filters CRUD (cheap DB calls, safe to load with the page) ---- */
  async function renderSavedFilters() {
    const wrap = $('#saved-filters');
    if (!wrap) return;
    try {
      await loadSavedFilters();
    } catch (err) {
      if (wrap.isConnected) wrap.innerHTML = '<p class="muted">Could not load saved filters: ' + esc(err.message) + '</p>';
      return;
    }
    if (seq !== state.renderSeq || !wrap.isConnected) return;
    if (!state.savedFilters.length) {
      wrap.innerHTML = '<p class="muted">No saved filters yet. Write an expression and press Save filter, or create one with New.</p>';
      return;
    }
    wrap.innerHTML = state.savedFilters.map((f) =>
      '<div class="saved-filter"><div class="saved-filter-main">' +
      '<span class="cell-main">' + esc(f.name) + '</span>' +
      '<span class="cell-sub mono">' + esc(f.expression) + '</span></div>' +
      '<div class="row-actions">' +
      '<button class="btn btn-secondary btn-sm" data-apply-filter="' + esc(f.id) + '" type="button">Apply</button>' +
      '<button class="icon-btn" data-edit-filter="' + esc(f.id) + '" type="button" title="Edit filter" aria-label="Edit saved filter">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
      '<button class="icon-btn" data-delete-filter="' + esc(f.id) + '" type="button" title="Delete filter" aria-label="Delete saved filter">' +
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>' +
      '</div></div>').join('');
    $$('[data-apply-filter]', wrap).forEach((btn) => btn.addEventListener('click', () => {
      const f = state.savedFilters.find((x) => String(x.id) === btn.dataset.applyFilter);
      if (!f) return;
      filterInput.value = f.expression;
      filterInput.dispatchEvent(new Event('input'));
      toast('Saved filter “' + f.name + '” applied.', 'ok');
      runFlows();
    }));
    $$('[data-edit-filter]', wrap).forEach((btn) => btn.addEventListener('click', async () => {
      const f = state.savedFilters.find((x) => String(x.id) === btn.dataset.editFilter);
      if (!f) return;
      const values = await openModal({
        title: 'Edit saved filter',
        fields: [
          { name: 'name', label: 'Name', value: f.name, required: true },
          { name: 'expression', label: 'Filter expression', value: f.expression, required: true,
            hint: 'Example: proto tcp and dst port 443' },
        ],
        submitLabel: 'Save filter',
      });
      if (!values) return;
      const syntaxErr = filterSyntaxError(values.expression);
      if (syntaxErr) { toast(syntaxErr, 'err'); return; }
      try {
        await api('PUT', '/api/filters/' + encodeURIComponent(f.id),
          { name: values.name, expression: values.expression });
        toast('Saved filter updated.', 'ok');
        renderSavedFilters();
      } catch (err) { toast(err.message, 'err'); }
    }));
    $$('[data-delete-filter]', wrap).forEach((btn) => btn.addEventListener('click', async () => {
      const f = state.savedFilters.find((x) => String(x.id) === btn.dataset.deleteFilter);
      if (!f) return;
      if (!(await confirmModal('Delete saved filter', 'Delete “' + f.name + '” (' + f.expression + ')?'))) return;
      try {
        await api('DELETE', '/api/filters/' + encodeURIComponent(f.id));
        toast('Saved filter deleted.', 'ok');
        renderSavedFilters();
      } catch (err) { toast(err.message, 'err'); }
    }));
  }
  async function createSavedFilter(prefillExpression) {
    const values = await openModal({
      title: 'Save filter',
      fields: [
        { name: 'name', label: 'Name', required: true, placeholder: 'e.g. HTTPS traffic' },
        { name: 'expression', label: 'Filter expression', value: prefillExpression || '', required: true,
          hint: 'Example: proto tcp and dst port 443' },
      ],
      submitLabel: 'Save filter',
    });
    if (!values) return;
    const syntaxErr = filterSyntaxError(values.expression);
    if (syntaxErr) { toast(syntaxErr, 'err'); return; }
    try {
      await api('POST', '/api/filters', { name: values.name, expression: values.expression });
      toast('Filter saved.', 'ok');
      renderSavedFilters();
    } catch (err) { toast(err.message, 'err'); }
  }
  $('#filter-new').addEventListener('click', () => createSavedFilter(filterInput.value.trim()));
  $('#flows-save').addEventListener('click', () => {
    if (!filterInput.value.trim()) {
      toast('Write a filter expression first, then save it.', 'err');
      filterInput.focus();
      return;
    }
    createSavedFilter(filterInput.value.trim());
  });
  renderSavedFilters();
}

/* ============================== conversations ============================== */
const SANKEY_COLORS = ['#5794f2', '#73bf69', '#f46800', '#b877d9', '#fade2a', '#8ab8ff', '#f2495c', '#2dc4b6', '#ff9830', '#c8a2ff'];
function sankeyHtml(rows) {
  const links = rows.slice(0, 20);
  const srcTotals = new Map(), dstTotals = new Map();
  for (const r of links) {
    srcTotals.set(r.src, (srcTotals.get(r.src) || 0) + num(r.bytes));
    dstTotals.set(r.dst, (dstTotals.get(r.dst) || 0) + num(r.bytes));
  }
  const srcs = Array.from(srcTotals.entries()).sort((a, b) => b[1] - a[1]);
  const dsts = Array.from(dstTotals.entries()).sort((a, b) => b[1] - a[1]);
  const total = srcs.reduce((s, x) => s + x[1], 0) || 1;
  const W = 940, leftX = 225, rightX = 700, nodeW = 14, gap = 12;
  const H = Math.max(340, Math.max(srcs.length, dsts.length) * 40);
  const scale = (H - gap * (Math.max(srcs.length, dsts.length) - 1) - 8) / total;
  const layout = (entries) => {
    const map = new Map();
    let y = 4;
    for (const [name, bytes] of entries) {
      const h = Math.max(3, bytes * scale);
      map.set(name, { y, h, bytes, used: 0 });
      y += h + gap;
    }
    return map;
  };
  const srcNodes = layout(srcs), dstNodes = layout(dsts);
  const colorOf = new Map(srcs.map(([name], i) => [name, SANKEY_COLORS[i % SANKEY_COLORS.length]]));
  const paths = links.map((r) => {
    const s = srcNodes.get(r.src), d = dstNodes.get(r.dst);
    const w = Math.max(1, num(r.bytes) * scale);
    const y1 = s.y + s.used + w / 2;
    const y2 = d.y + d.used + w / 2;
    s.used += w; d.used += w;
    const x1 = leftX + nodeW, x2 = rightX;
    const mx = (x1 + x2) / 2;
    return '<path d="M' + x1 + ' ' + y1.toFixed(1) + ' C' + mx + ' ' + y1.toFixed(1) + ', ' +
      mx + ' ' + y2.toFixed(1) + ', ' + x2 + ' ' + y2.toFixed(1) + '" fill="none" stroke="' +
      colorOf.get(r.src) + '" stroke-width="' + w.toFixed(1) + '" stroke-opacity="0.45">' +
      '<title>' + esc(r.src) + ' → ' + esc(r.dst) + ': ' + esc(fmtBytes(r.bytes)) +
      ' (' + esc(fmtInt(r.flows)) + ' flows)</title></path>';
  }).join('');
  const nodeSvg = (entries, nodes, x, anchor) => entries.map(([name, bytes]) => {
    const n = nodes.get(name);
    const labelX = anchor === 'end' ? x - 10 : x + nodeW + 10;
    return '<rect x="' + x + '" y="' + n.y.toFixed(1) + '" width="' + nodeW + '" height="' +
      n.h.toFixed(1) + '" rx="3" fill="' + (anchor === 'end' ? colorOf.get(name) : 'var(--muted)') + '">' +
      '<title>' + esc(name) + ': ' + esc(fmtBytes(bytes)) + '</title></rect>' +
      '<text x="' + labelX + '" y="' + (n.y + n.h / 2).toFixed(1) + '" text-anchor="' + anchor +
      '" dominant-baseline="middle" class="sankey-label">' + esc(name) +
      '<tspan class="sankey-sub"> · ' + esc(fmtBytes(bytes)) + '</tspan></text>';
  }).join('');
  return '<div class="sankey-wrap"><svg class="sankey" viewBox="0 0 ' + W + ' ' + H +
    '" role="img" aria-label="Conversation flow diagram" preserveAspectRatio="xMidYMid meet">' +
    paths + nodeSvg(srcs, srcNodes, leftX, 'end') + nodeSvg(dsts, dstNodes, rightX, 'start') +
    '</svg></div>' +
    '<p class="muted" style="margin:10px 0 0">Band width is proportional to bytes. Showing the top ' +
    links.length + ' of ' + rows.length + ' conversations; hover a band for exact values.</p>';
}
function matrixHtml(rows) {
  const srcTotals = new Map(), dstTotals = new Map(), cells = new Map();
  for (const r of rows) {
    srcTotals.set(r.src, (srcTotals.get(r.src) || 0) + num(r.bytes));
    dstTotals.set(r.dst, (dstTotals.get(r.dst) || 0) + num(r.bytes));
    cells.set(r.src + '|' + r.dst, num(r.bytes));
  }
  const srcs = Array.from(srcTotals.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map((x) => x[0]);
  const dsts = Array.from(dstTotals.entries()).sort((a, b) => b[1] - a[1]).slice(0, 12).map((x) => x[0]);
  const max = Math.max(1, ...Array.from(cells.values()));
  return '<div class="table-wrap matrix-wrap"><table class="data matrix"><thead><tr><th>Source \\ Destination</th>' +
    dsts.map((d) => '<th class="num mono">' + esc(d) + '</th>').join('') + '</tr></thead><tbody>' +
    srcs.map((s) => '<tr><th class="mono matrix-rowhead">' + esc(s) + '</th>' +
      dsts.map((d) => {
        const v = cells.get(s + '|' + d) || 0;
        if (!v) return '<td class="num matrix-empty">·</td>';
        const alpha = (0.10 + 0.80 * Math.sqrt(v / max)).toFixed(2);
        return '<td class="num matrix-cell" style="background:rgba(87,148,242,' + alpha + ')" title="' +
          esc(s) + ' → ' + esc(d) + ': ' + esc(fmtBytes(v)) + '">' + esc(fmtBytes(v)) + '</td>';
      }).join('') + '</tr>').join('') +
    '</tbody></table></div>' +
    '<p class="muted" style="margin:10px 0 0">Top ' + srcs.length + ' sources × top ' + dsts.length +
    ' destinations by bytes; darker cells carry more traffic.</p>';
}
async function viewConversations(main, seq) {
  setPage('Conversations', 'Who talks to whom — flow diagram, matrix and ranked table');
  const views = [['flow', 'Flow bars'], ['matrix', 'Matrix'], ['table', 'Table']];
  main.innerHTML =
    '<div class="toolbar"><label>Limit <select id="conv-limit" aria-label="Row limit">' +
    limitOptionsHtml(state.convLimit, [10, 25, 50, 100, 250]) + '</select></label>' +
    '<button class="btn btn-primary btn-sm" id="conv-run" type="button">Refresh</button>' +
    '<div class="segmented" role="group" aria-label="Conversation view">' +
    views.map(([v, l]) => '<button type="button" data-conv-view="' + v + '"' +
      (state.convView === v ? ' class="active" aria-pressed="true"' : ' aria-pressed="false"') + '>' + l + '</button>').join('') +
    '</div><span class="spacer"></span><span id="conv-lastrun">' + lastRunHtml(state.convResult) + '</span>' +
    (state.convResult ? '<button class="btn btn-secondary btn-sm" id="conv-csv" type="button">Export CSV</button>' : '') +
    '</div>' + '<div id="conv-body"></div>';

  const body = $('#conv-body');
  function renderResult() {
    const result = state.convResult;
    if (!result) {
      body.innerHTML = loadingHtml('Loading conversations…');
      return;
    }
    const rows = result.rows;
    const totalBytes = rows.reduce((s, r) => s + num(r.bytes), 0);
    const totalFlows = rows.reduce((s, r) => s + num(r.flows), 0);
    let viewHtml;
    if (!rows.length) {
      viewHtml = notRunHtml('No conversations returned', 'The scan found no flow records. Check the collector on the Health page.');
    } else if (state.convView === 'matrix') {
      viewHtml = '<section class="card card-pad"><h3 style="margin-bottom:12px">Traffic matrix</h3>' + matrixHtml(rows) + '</section>';
    } else if (state.convView === 'table') {
      viewHtml = '<div class="table-wrap"><table class="data"><thead><tr><th class="num">#</th><th>Source</th><th>Destination</th>' +
        '<th class="num">Bytes</th><th class="num">Share</th><th class="num">Packets</th><th class="num">Flows</th>' +
        '<th class="num">Bytes / flow</th></tr></thead><tbody>' +
        rows.map((r, i) => '<tr><td class="num muted">' + (i + 1) + '</td>' +
          '<td class="mono"><span class="cell-main">' + esc(r.src) + '</span></td>' +
          '<td class="mono"><span class="cell-main">' + esc(r.dst) + '</span></td>' +
          '<td class="num"><strong>' + esc(fmtBytes(r.bytes)) + '</strong></td>' +
          '<td class="num">' + shareBarHtml(r.bytes, totalBytes) + '</td>' +
          '<td class="num">' + esc(fmtInt(r.packets)) + '</td>' +
          '<td class="num">' + esc(fmtInt(r.flows)) + '</td>' +
          '<td class="num">' + esc(num(r.flows) ? fmtBytes(num(r.bytes) / num(r.flows)) : '—') + '</td></tr>').join('') +
        '</tbody></table></div>';
    } else {
      viewHtml = '<section class="card card-pad"><h3 style="margin-bottom:12px">Source → destination flow</h3>' +
        sankeyHtml(rows) + '</section>';
    }
    body.innerHTML = summaryNoteHtml(result) +
      '<div class="stat-cards">' +
      kpi('Conversations', fmtInt(rows.length), 'source → destination pairs') +
      kpi('Total bytes', fmtBytes(totalBytes), 'of returned pairs') +
      kpi('Total flows', fmtInt(totalFlows), result.summary && result.summary.files != null ? result.summary.files + ' capture files scanned' : '') +
      kpi('Heaviest pair', rows.length ? fmtBytes(rows[0].bytes) : '—',
        rows.length ? rows[0].src + ' → ' + rows[0].dst : '') +
      '</div>' + viewHtml;
  }
  renderResult();

  $$('[data-conv-view]', main).forEach((btn) => btn.addEventListener('click', () => {
    state.convView = btn.dataset.convView;
    $$('[data-conv-view]', main).forEach((b) => {
      const active = b === btn;
      b.classList.toggle('active', active);
      b.setAttribute('aria-pressed', String(active));
    });
    renderResult();
  }));
  $('#conv-limit').addEventListener('change', (e) => { state.convLimit = Number(e.target.value) || 25; runConv(); });
  const csvBtn = $('#conv-csv');
  if (csvBtn) csvBtn.addEventListener('click', () => {
    const r = state.convResult;
    if (r) downloadCsv('netflow-conversations.csv', ['src', 'dst', 'bytes', 'packets', 'flows'],
      r.rows.map((x) => [x.src, x.dst, x.bytes, x.packets, x.flows]));
  });
  let convRunning=false;
  async function runConv() {
    if(convRunning) return; convRunning=true;
    const btn = $('#conv-run');
    if(btn){btn.disabled=true;btn.textContent='Refreshing…';}
    if(!state.convResult) body.innerHTML = loadingHtml('Loading conversations…');
    try {
      const data = await apiGet('/api/conversations?limit=' + encodeURIComponent(state.convLimit));
      if (seq !== state.renderSeq || !body.isConnected) { convRunning=false; return; }
      state.convResult = {
        rows: asList(data, ['rows']).map((r) => ({
          src: r.src, dst: r.dst, bytes: num(r.bytes), packets: num(r.packets), flows: num(r.flows),
        })).sort((a, b) => b.bytes - a.bytes),
        summary: data && data.summary ? data.summary : null,
        note: data && data.note ? data.note : null,
        ranAt: Date.now(),
        paramsLabel: 'limit ' + state.convLimit,
      };
      renderRoute(true);
    } catch (err) {
      if (seq === state.renderSeq && body.isConnected) {
        body.innerHTML = errorHtml(err, null);
        if (btn) { btn.disabled = false; btn.textContent = 'Refresh'; }
      }
    } finally { convRunning=false; }
  }
  $('#conv-run').addEventListener('click', runConv);
  const convFresh = state.convResult && (Date.now()-state.convResult.ranAt) < 5*60*1000;
  if (!convFresh) runConv();
}

/* ============================== alerts (rules + history) ============================== */
const ALERT_METRICS = [
  { value: 'bytes', label: 'Bytes in window' },
  { value: 'packets', label: 'Packets in window' },
  { value: 'flows', label: 'Flows in window' },
  { value: 'flows_per_sec', label: 'Flows per second' },
  { value: 'gap_seconds', label: 'Flow gap (seconds)' },
  { value: 'disk_percent', label: 'Disk usage (percent)' },
  { value: 'interface_down', label: 'Interface down / silent' },
];
function alertMetricLabel(metric) {
  const m = ALERT_METRICS.find((x) => x.value === metric);
  return m ? m.label : String(metric || '—');
}
function alertThresholdLabel(rule) {
  const t = num(rule.threshold);
  if (rule.metric === 'bytes') return fmtBytes(t) + ' (' + fmtInt(t) + ' B)';
  if (rule.metric === 'disk_percent') return t + '%';
  if (rule.metric === 'gap_seconds') return fmtInt(t) + ' s';
  return fmtInt(t);
}
async function viewAlerts(main, seq) {
  setPage('Alerts', 'Threshold rules with cooldown, plus alert history');
  main.innerHTML = loadingHtml('Loading alert rules…');
  let rules = [], alerts = [], rulesErr = null;
  try {
    rules = asList(await apiGet('/api/alert-rules'), ['rows', 'rules', 'alert_rules']);
  } catch (err) { rulesErr = err; }
  try { alerts = asList(await apiGet('/api/alerts'), ['alerts']); } catch (_) { alerts = []; }
  if (seq !== state.renderSeq) return;

  const activeCount = rules.filter((r) => r.active === true || num(r.active) === 1).length;
  const sevBadge = (s) => {
    s = String(s || 'info').toLowerCase();
    if (s === 'critical' || s === 'error') return 'badge-err';
    if (s === 'warning' || s === 'warn') return 'badge-warn';
    return 'badge-blue';
  };
  main.innerHTML =
    '<div class="stat-cards">' +
    kpi('Alert rules', fmtInt(rules.length), activeCount + ' active · ' + (rules.length - activeCount) + ' paused') +
    kpi('Alerts in history', fmtInt(alerts.length),
      alerts.filter((a) => String(a.status || '').toLowerCase() === 'active').length + ' still active') +
    '</div>' +
    '<div class="toolbar"><h3 style="flex:1">Threshold rules</h3>' +
    '<span class="muted">Cooldown stops a rule re-firing repeatedly while it stays over threshold.</span>' +
    '<button class="btn btn-primary" id="new-rule" type="button">+ New rule</button></div>' +
    (rulesErr
      ? errorHtml(rulesErr, 'retry-btn')
      : rules.length
        ? '<div class="table-wrap" style="margin-bottom:20px"><table class="data"><thead><tr><th>Rule</th><th>Metric</th>' +
          '<th class="num">Threshold</th><th class="num">Cooldown</th><th>Active</th><th></th></tr></thead><tbody>' +
          rules.map((r) => {
            const active = r.active === true || num(r.active) === 1;
            return '<tr><td><span class="cell-main">' + esc(r.name || 'Unnamed rule') + '</span></td>' +
              '<td>' + esc(alertMetricLabel(r.metric)) + '<span class="cell-sub mono">' + esc(r.metric || '') + '</span></td>' +
              '<td class="num"><strong>' + esc(alertThresholdLabel(r)) + '</strong></td>' +
              '<td class="num">' + esc(fmtInt(r.cooldown_min)) + ' min</td>' +
              '<td><label class="switch-label"><input type="checkbox" data-toggle-rule="' + esc(r.id) + '"' +
              (active ? ' checked' : '') + '> <span class="badge ' + (active ? 'badge-ok' : '') + '">' +
              (active ? 'Active' : 'Paused') + '</span></label></td>' +
              '<td><div class="row-actions">' +
              '<button class="icon-btn" data-edit-rule="' + esc(r.id) + '" type="button" title="Edit rule" aria-label="Edit alert rule">' +
              '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
              '<button class="icon-btn" data-delete-rule="' + esc(r.id) + '" type="button" title="Delete rule" aria-label="Delete alert rule">' +
              '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>' +
              '</div></td></tr>';
          }).join('') + '</tbody></table></div>'
        : '<div class="card empty" style="margin-bottom:20px"><h3>No alert rules yet</h3>' +
          '<p>Create a threshold rule, for example bytes in a window or a flow gap, with a cooldown between repeats.</p>' +
          '<button class="btn btn-primary" id="new-rule-empty" type="button">+ New rule</button></div>') +
    '<section class="card"><h3 style="padding:16px 16px 6px">Alert history</h3>' +
    (alerts.length
      ? alerts.map((a) =>
          '<div class="alert-row"><span class="badge ' + sevBadge(a.severity) + '">' + esc(a.severity || 'info') + '</span>' +
          '<div class="alert-body"><div class="alert-title">' + esc(a.title || a.message || 'Alert') + '</div>' +
          (a.message && a.title ? '<div class="alert-sub">' + esc(a.message) + '</div>' : '') +
          '<div class="alert-sub">' + esc([a.interface, a.created_at ? fmtDateTimeFull(a.created_at) : '', a.status]
            .filter(Boolean).join(' · ')) + '</div></div></div>').join('')
      : '<div class="empty"><h3>No alerts</h3><p>Nothing has fired yet. Rules above decide when an alert is raised.</p></div>') +
    '</section>';

  const retry = $('#retry-btn');
  if (retry) retry.addEventListener('click', () => renderRoute());

  function ruleFields(rule) {
    return [
      { name: 'name', label: 'Name', value: rule ? rule.name : '', required: true,
        placeholder: 'e.g. WAN volume spike' },
      { name: 'metric', label: 'Metric', type: 'select', value: rule ? rule.metric : 'bytes',
        options: ALERT_METRICS },
      { name: 'threshold', label: 'Threshold', type: 'number', min: 0, step: 'any',
        value: rule ? rule.threshold : 1000000000, required: true,
        hint: 'In the metric unit: raw bytes for Bytes, seconds for Flow gap, percent for Disk usage.' },
      { name: 'cooldown_min', label: 'Cooldown (minutes)', type: 'number', min: 0, step: 1,
        value: rule ? rule.cooldown_min : 15, required: true,
        hint: 'Minimum minutes between repeat alerts from this rule.' },
      { name: 'active', label: 'Active', type: 'checkbox',
        value: rule ? (rule.active === true || num(rule.active) === 1) : true },
    ];
  }
  function rulePayload(values) {
    return {
      name: values.name, metric: values.metric,
      threshold: Math.max(0, Math.round(num(values.threshold))),
      cooldown_min: Math.max(0, Math.round(num(values.cooldown_min, 15))),
      active: values.active ? 1 : 0,
    };
  }
  async function createRule() {
    const values = await openModal({
      title: 'New alert rule', fields: ruleFields(null), submitLabel: 'Create rule',
    });
    if (!values) return;
    try {
      await api('POST', '/api/alert-rules', rulePayload(values));
      toast('Alert rule created.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }
  const nb = $('#new-rule'); if (nb) nb.addEventListener('click', createRule);
  const ne = $('#new-rule-empty'); if (ne) ne.addEventListener('click', createRule);

  $$('[data-toggle-rule]', main).forEach((box) => box.addEventListener('change', async () => {
    const rule = rules.find((x) => String(x.id) === box.dataset.toggleRule);
    if (!rule) return;
    box.disabled = true;
    try {
      await api('PUT', '/api/alert-rules/' + encodeURIComponent(rule.id), {
        name: rule.name, metric: rule.metric, threshold: num(rule.threshold),
        cooldown_min: num(rule.cooldown_min, 15), active: box.checked ? 1 : 0,
      });
      toast('Rule “' + (rule.name || '') + '” ' + (box.checked ? 'activated.' : 'paused.'), 'ok');
      renderRoute(true);
    } catch (err) {
      toast(err.message, 'err');
      box.checked = !box.checked;
      box.disabled = false;
    }
  }));
  $$('[data-edit-rule]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const rule = rules.find((x) => String(x.id) === btn.dataset.editRule);
    if (!rule) return;
    const values = await openModal({
      title: 'Edit alert rule', fields: ruleFields(rule), submitLabel: 'Save rule',
    });
    if (!values) return;
    try {
      await api('PUT', '/api/alert-rules/' + encodeURIComponent(rule.id), rulePayload(values));
      toast('Alert rule saved.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  $$('[data-delete-rule]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const rule = rules.find((x) => String(x.id) === btn.dataset.deleteRule);
    if (!rule) return;
    if (!(await confirmModal('Delete alert rule',
      'Delete “' + (rule.name || 'this rule') + '”? It will stop raising alerts immediately.'))) return;
    try {
      await api('DELETE', '/api/alert-rules/' + encodeURIComponent(rule.id));
      toast('Alert rule deleted.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
}

/* ============================== settings + sources ============================== */
const SETTING_LABELS = {
  collector_interval_seconds: ['Collector interval', (v) => fmtInt(v) + ' seconds'],
  bucket_retention_days: ['Bucket retention', (v) => fmtInt(v) + ' days'],
  daily_retention: ['Daily totals retention', (v) => String(v)],
  gap_threshold_seconds: ['Flow-gap alert threshold', (v) => fmtInt(v) + ' seconds'],
  disk_warning_percent: ['Disk warning threshold', (v) => num(v) + '%'],
  nflow_dir: ['Capture directory', (v) => String(v)],
};
function fmtAgeSeconds(seconds) {
  const s = Math.max(0, Math.round(num(seconds)));
  if (s < 60) return s + 's';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
  if (s < 86400) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  return Math.floor(s / 86400) + 'd ' + Math.floor((s % 86400) / 3600) + 'h';
}
async function viewSettings(main, seq) {
  setPage('Settings', 'Collector configuration, capture sources and panel preferences');
  main.innerHTML = loadingHtml('Loading settings…');
  let settings = null, sources = [], settingsErr = null, sourcesErr = null;
  try { settings = await apiGet('/api/settings'); } catch (err) { settingsErr = err; }
  let dbSize = null;
  try { dbSize = await apiGet('/api/db-size'); } catch (err) { dbSize = null; }
  try {
    const data = await apiGet('/api/sources');
    sources = asList(data, ['sources', 'rows']);
  } catch (err) { sourcesErr = err; }
  if (seq !== state.renderSeq) return;
  settings = settings && settings.settings ? settings.settings : (settings || {});
  const diskWarn = num(settings.disk_warning_percent, 80);
  const gapThreshold = num(settings.gap_threshold_seconds, 600);
  const theme = document.documentElement.getAttribute('data-theme') || 'dark';

  const settingRows = Object.entries(settings)
    .filter(([, v]) => v == null || ['string', 'number', 'boolean'].includes(typeof v))
    .map(([k, v]) => {
      const spec = SETTING_LABELS[k];
      const label = spec ? spec[0] : k.replace(/_/g, ' ');
      const value = v == null ? '—' : spec ? spec[1](v) : String(v);
      return '<dt>' + esc(label) + '</dt><dd' + (k === 'nflow_dir' ? ' class="mono"' : '') + '>' + esc(value) + '</dd>';
    }).join('');

  main.innerHTML =
    '<div class="two-col">' +
    '<div class="two-col-main" style="display:flex;flex-direction:column;gap:14px">' +
    '<section class="card card-pad"><h3 style="margin-bottom:6px">Collector settings</h3>' +
    '<p class="muted" style="margin:0 0 14px">Read from the server. These values are managed in the ' +
    'collector configuration and environment on the host, so they are shown read-only here; ' +
    'change them there and restart the collector to apply.</p>' +
    (settingsErr
      ? '<p class="muted">Could not load settings: ' + esc(settingsErr.message) + '</p>'
      : settingRows
        ? '<dl class="detail-list">' + settingRows + '</dl>'
        : '<p class="muted">The server returned no settings.</p>') +
    '</section>' +
    '<section class="card card-pad"><h3 style="margin-bottom:6px">Database size &amp; retention</h3>' +
    '<p class="muted" style="margin:0 0 14px">Consumption totals are never deleted. Raw 3-minute buckets compact into hourly totals (kept 400 days), then daily totals kept forever; monthly and yearly views derive from daily. Pruning happens only after the coarser total is verified byte-exact.</p>' +
    (dbSize && dbSize.tables
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Table</th><th class="num">Rows</th><th class="num">Size</th></tr></thead><tbody>' +
        Object.entries(dbSize.tables).map(([name, t]) =>
          '<tr><td><span class="cell-main">' + esc(name) + '</span></td><td class="num">' +
          esc(fmtInt(t.rows)) + '</td><td class="num">' +
          esc(t.bytes ? fmtBytes(t.bytes) : '—') + '</td></tr>').join('') +
        '</tbody></table></div>' +
        '<p class="muted" style="margin:10px 0 0">Verified days: ' + esc(fmtInt(dbSize.verified_days || 0)) +
        (dbSize.oldest_daily ? ' · oldest daily total: ' + esc(dbSize.oldest_daily) : '') + '</p>'
      : '<p class="muted">Database size report unavailable.</p>') +
    '</section>' +
    '<section class="card card-pad"><h3 style="margin-bottom:6px">Capture sources</h3>' +
    '<p class="muted" style="margin:0 0 14px">Exporters writing flow capture files. A newest-file age ' +
    'beyond the gap threshold (' + esc(fmtAgeSeconds(gapThreshold)) + ') or disk usage at the warning ' +
    'level (' + esc(diskWarn) + '%) needs attention.</p>' +
    (sourcesErr
      ? '<p class="muted">Could not load sources: ' + esc(sourcesErr.message) + '</p>'
      : sources.length
        ? '<div class="table-wrap"><table class="data"><thead><tr><th>Source</th><th class="num">Files</th>' +
          '<th>Newest file age</th><th style="min-width:180px">Disk usage</th></tr></thead><tbody>' +
          sources.map((s) => {
            const age = num(s.newest_age_seconds);
            const disk = Math.max(0, Math.min(100, num(s.disk_percent)));
            const ageBad = age > gapThreshold;
            const diskBad = disk >= diskWarn;
            return '<tr><td><span class="cell-main">' + esc(s.name || 'Unnamed source') + '</span></td>' +
              '<td class="num">' + esc(s.files != null ? fmtInt(s.files) : '—') + '</td>' +
              '<td><span class="badge ' + (ageBad ? 'badge-warn' : 'badge-ok') + '">' +
              esc(fmtAgeSeconds(age)) + (ageBad ? ' · gap' : '') + '</span></td>' +
              '<td><span class="disk-cell"><span class="disk-bar"><span class="' + (diskBad ? 'disk-bad' : '') +
              '" style="width:' + disk.toFixed(0) + '%"></span></span><span>' + disk.toFixed(0) + '%</span></span></td></tr>';
          }).join('') + '</tbody></table></div>'
        : '<p class="muted">No capture sources reported yet.</p>') +
    '</section></div>' +
    '<aside class="two-col-side" style="display:flex;flex-direction:column;gap:14px">' +
    '<section class="card card-pad"><h3 style="margin-bottom:12px">Appearance</h3>' +
    '<div class="segmented" role="group" aria-label="Theme">' +
    '<button type="button" data-theme-choice="dark"' + (theme === 'dark' ? ' class="active" aria-pressed="true"' : ' aria-pressed="false"') + '>Dark</button>' +
    '<button type="button" data-theme-choice="light"' + (theme === 'light' ? ' class="active" aria-pressed="true"' : ' aria-pressed="false"') + '>Light</button>' +
    '</div><p class="muted" style="margin:12px 0 0">Stored in this browser and applied immediately, no reload.</p></section>' +
    '<section class="card card-pad"><h3 style="margin-bottom:12px">Panel</h3>' +
    '<dl class="detail-list">' +
    '<dt>Signed in as</dt><dd>' + esc((state.user && (state.user.username || state.user.name)) || '—') +
    ' (' + esc((state.user && state.user.role) || 'viewer') + ')</dd>' +
    '<dt>Data mode</dt><dd>' + (state.demoActive ? 'Demo data (seeded, ?demo=1)' : 'Live server data') + '</dd>' +
    '<dt>Collector</dt><dd>' + esc(state.health ? (state.health.status || state.health.collector || 'unknown') : 'unknown') +
    (state.health && state.health.version ? ' · version ' + esc(state.health.version) : '') + '</dd>' +
    '</dl>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">' +
    '<a class="btn btn-secondary btn-sm" href="#/users">Users</a>' +
    '<a class="btn btn-secondary btn-sm" href="#/keys">API Keys</a>' +
    '<a class="btn btn-secondary btn-sm" href="#/health">Health</a>' +
    '<a class="btn btn-secondary btn-sm" href="#/alerts">Alert rules</a></div></section>' +
    '</aside></div>';

  $$('[data-theme-choice]', main).forEach((btn) => btn.addEventListener('click', () => {
    if (document.documentElement.getAttribute('data-theme') !== btn.dataset.themeChoice) toggleTheme();
  }));
}

async function viewProfile(main, seq) {
  setPage('Profile', 'Your account and password');
  let me = state.user || {};
  try { me = await apiGet('/api/me'); } catch (e) {}
  if (seq !== state.renderSeq) return;
  const name = me.username || me.name || 'User';
  const role = me.role || 'viewer';
  main.innerHTML =
    '<div class="profile-grid">' +
      '<section class="card profile-card profile-id">' +
        '<span class="profile-avatar" aria-hidden="true">' + esc(name.slice(0, 1).toUpperCase()) + '</span>' +
        '<h2>' + esc(name) + '</h2>' +
        '<span class="badge badge-blue">' + esc(role) + '</span>' +
        '<div class="profile-meta">' +
          '<div><span>Username</span><strong>' + esc(name) + '</strong></div>' +
          '<div><span>Role</span><strong>' + esc(role) + '</strong></div>' +
          '<div><span>Session</span><strong>Signed in</strong></div>' +
        '</div>' +
      '</section>' +
      '<section class="card profile-card">' +
        '<h3>Change password</h3>' +
        '<p class="card-sub">Use a long password you do not reuse anywhere else.</p>' +
        '<form class="profile-form" id="pw-form" novalidate>' +
          '<label class="field"><span>Current password</span>' +
            '<input id="pw-cur" type="password" autocomplete="current-password" required></label>' +
          '<label class="field"><span>New password</span>' +
            '<input id="pw-new" type="password" autocomplete="new-password" required></label>' +
          '<label class="field"><span>Confirm new password</span>' +
            '<input id="pw-confirm" type="password" autocomplete="new-password" required></label>' +
          '<button class="btn btn-primary" id="pw-save" type="submit">Change password</button>' +
          '<p id="pw-msg" class="profile-msg" role="status"></p>' +
        '</form>' +
      '</section>' +
    '</div>';
  $('#pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msg = $('#pw-msg');
    const cur = $('#pw-cur').value, next = $('#pw-new').value, confirm = $('#pw-confirm').value;
    msg.className = 'profile-msg';
    if (!cur || !next) { msg.textContent = 'Enter your current and new password.'; msg.classList.add('err'); return; }
    if (next.length < 8) { msg.textContent = 'New password must be at least 8 characters.'; msg.classList.add('err'); return; }
    if (next !== confirm) { msg.textContent = 'New passwords do not match.'; msg.classList.add('err'); return; }
    const btn = $('#pw-save'); btn.disabled = true; btn.textContent = 'Changing…';
    try {
      await api('POST', '/api/me/password', { current_password: cur, new_password: next });
      msg.textContent = 'Password changed.'; msg.classList.add('ok');
      $('#pw-cur').value = ''; $('#pw-new').value = ''; $('#pw-confirm').value = '';
    } catch (err) { msg.textContent = err.message || 'Password change failed.'; msg.classList.add('err'); }
    finally { btn.disabled = false; btn.textContent = 'Change password'; }
  });
}



/* ============================== devices ============================== */
async function viewDevices(main, seq) {
  setPage('Devices', 'Connected flow exporters — configured graphically, no config files');
  main.innerHTML = loadingHtml('Loading devices…');
  let devices;
  try {
    devices = await loadDevices();
  } catch (err) {
    if (seq !== state.renderSeq) return;
    main.innerHTML = errorHtml(err, 'retry-btn');
    const r = $('#retry-btn'); if (r) r.addEventListener('click', () => renderRoute());
    return;
  }
  if (seq !== state.renderSeq) return;
  const isAdmin = !state.user || state.user.role === 'admin';
  const connected = devices.filter((d) => d.connected || d.status === 'connected').length;
  main.innerHTML =
    '<section class="card card-pad" style="margin-bottom:14px"><h3 style="margin-bottom:6px">Graphical configuration</h3>' +
    '<p class="muted" style="margin:0">After install, add each exporter here: name, IP, capture directory and UDP port. ' +
    'Point the device NetFlow v9 export at this server on that UDP port; interfaces appear automatically once flows arrive, ' +
    'and dashboards can be assigned per device on the <a href="#/dashboards">Dashboards</a> page.</p></section>' +
    '<div class="stat-cards">' +
    kpi('Devices', String(devices.length), connected + ' connected') +
    kpi('Interfaces', String(devices.reduce((s, d) => s + num(d.interfaces), 0)), 'across all devices') +
    kpi('Device dashboards', String(devices.reduce((s, d) => s + num(d.dashboards), 0)), 'assigned to a device') +
    '</div>' +
    '<div class="toolbar"><span class="muted">' + devices.length + ' device' + (devices.length === 1 ? '' : 's') +
    '</span><span class="spacer"></span>' +
    (isAdmin ? '<button class="btn btn-primary" id="device-add" type="button">+ Add device</button>' : '') + '</div>' +
    (devices.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Device</th><th>IP / hostname</th>' +
        '<th>Status</th><th class="num">Interfaces</th><th class="num">Dashboards</th>' +
        '<th class="num">UDP port</th><th></th></tr></thead><tbody>' +
        devices.map((d) => {
          const status = d.status || (d.connected ? 'connected' : 'configured');
          return '<tr><td><span class="cell-main">' + esc(d.name) + '</span>' +
            (d.description ? '<span class="cell-sub">' + esc(d.description) + '</span>' : '') + '</td>' +
            '<td><span class="mono">' + esc(d.ip || '—') + '</span>' +
            (d.flow_dir ? '<span class="cell-sub mono">' + esc(d.flow_dir) + '</span>' : '') + '</td>' +
            '<td><span class="badge ' + (status === 'connected' ? 'badge-ok' : status === 'disabled' ? 'badge-err' : 'badge-blue') + '">' + esc(status) + '</span></td>' +
            '<td class="num">' + esc(fmtInt(d.interfaces || 0)) + '</td>' +
            '<td class="num">' + esc(fmtInt(d.dashboards || 0)) + '</td>' +
            '<td class="num">' + esc(d.udp_port || 9996) + '</td>' +
            '<td><div class="row-actions">' +
            '<a class="btn btn-secondary btn-sm" href="#/dashboards" data-device-dashboards="' + esc(d.name) + '">Dashboards</a>' +
            (isAdmin
              ? '<button class="icon-btn" data-edit-device="' + esc(d.id) + '" type="button" title="Edit device" aria-label="Edit device">' +
                '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M17 3a2.8 2.8 0 1 1 4 4L8 20l-5 1 1-5Z"/></svg></button>' +
                '<button class="icon-btn" data-delete-device="' + esc(d.id) + '" type="button" title="Delete device" aria-label="Delete device">' +
                '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/></svg></button>'
              : '') +
            '</div></td></tr>';
        }).join('') + '</tbody></table></div>'
      : '<div class="card empty"><h3>No devices yet</h3><p>Add your first flow exporter to start collecting.</p></div>');
  async function deviceModal(existing) {
    const values = await openModal({
      title: existing ? 'Edit device' : 'Add device',
      sub: 'Point the exporter NetFlow v9 export at this server on the UDP port below.',
      fields: [
        { name: 'name', label: 'Device name', required: true, value: existing ? existing.name : '',
          placeholder: 'Cisco7606', hint: 'Dashboards and interfaces reference the device by this name.' },
        { name: 'ip', label: 'IP / hostname', value: existing ? (existing.ip || '') : '', placeholder: '172.16.1.233' },
        { name: 'flow_dir', label: 'Capture directory', value: existing ? (existing.flow_dir || '') : '/data/nfsen-ng/live/Cisco7606' },
        { name: 'udp_port', label: 'UDP port', type: 'number', min: 1, max: 65535,
          value: existing ? (existing.udp_port || 9996) : 9996 },
        { name: 'description', label: 'Description', value: existing ? (existing.description || '') : '' },
        { name: 'active', label: 'Active', type: 'checkbox',
          value: existing ? (existing.active === true || num(existing.active) === 1) : true },
      ],
      submitLabel: existing ? 'Save device' : 'Add device',
    });
    if (!values) return;
    const payload = { name: values.name, ip: values.ip, flow_dir: values.flow_dir,
      udp_port: Number(values.udp_port) || 9996, description: values.description,
      active: values.active ? 1 : 0 };
    try {
      if (existing) await api('PUT', '/api/devices/' + encodeURIComponent(existing.id), payload);
      else await api('POST', '/api/devices', payload);
      toast(existing ? 'Device saved.' : 'Device added.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }
  const addBtn = $('#device-add', main);
  if (addBtn) addBtn.addEventListener('click', () => deviceModal(null));
  $$('[data-edit-device]', main).forEach((btn) => btn.addEventListener('click', () =>
    deviceModal(devices.find((x) => String(x.id) === btn.dataset.editDevice))));
  $$('[data-delete-device]', main).forEach((btn) => btn.addEventListener('click', async () => {
    const d = devices.find((x) => String(x.id) === btn.dataset.deleteDevice);
    if (!d) return;
    if (!(await confirmModal('Delete device',
      'Delete device “' + d.name + '”? Its dashboards and traffic history are kept.'))) return;
    try {
      await api('DELETE', '/api/devices/' + encodeURIComponent(d.id));
      toast('Device deleted.', 'ok');
      renderRoute();
    } catch (err) { toast(err.message, 'err'); }
  }));
  $$('[data-device-dashboards]', main).forEach((a) => a.addEventListener('click', () => {
    state.dashDeviceFilter = a.dataset.deviceDashboards;
  }));
}

/* ============================== API documentation ============================== */
function viewDocs(main, seq) {
  setPage('API Docs', 'HTTP API reference for integrations');
  const origin = location.origin;
  const ep = (method, path, desc, example, response) =>
    '<section class="card card-pad" style="margin-bottom:14px">' +
    '<h3><span class="badge ' + (method === 'GET' ? 'badge-ok' : 'badge-blue') + '">' + method + '</span> ' +
    '<code>' + esc(path) + '</code></h3><p class="muted">' + esc(desc) + '</p>' +
    (example ? '<pre class="code-block">' + esc(example) + '</pre>' : '') +
    (response ? '<p class="muted"><strong>Response:</strong> ' + esc(response) + '</p>' : '') +
    '</section>';
  main.innerHTML =
    '<section class="card card-pad" style="margin-bottom:14px"><h3>Authentication</h3>' +
    '<p class="muted">Integration endpoints under <code>/api/v1/</code> accept an API key from the ' +
    '<a href="#/keys">API Keys</a> page, sent as <code>Authorization: Bearer &lt;key&gt;</code> or ' +
    '<code>X-API-Token: &lt;key&gt;</code>. Panel endpoints under <code>/api/</code> use the signed-in ' +
    'session cookie. All responses are JSON; errors return <code>{"error": "..."}</code> with a matching HTTP status.</p>' +
    '<pre class="code-block">curl -H "Authorization: Bearer YOUR_API_KEY" ' + esc(origin) + '/api/v1/interfaces</pre></section>' +
    '<section class="card card-pad" style="margin-bottom:14px"><h3>Traffic direction</h3>' +
    '<p class="muted">Per interface, <code>in_bytes</code> is traffic entering the router on that interface ' +
    '(customer upload) and <code>out_bytes</code> is traffic leaving the router on that interface ' +
    '(customer download). <code>upload_*</code> mirrors <code>in_*</code> and <code>download_*</code> mirrors ' +
    '<code>out_*</code>. Device totals: <code>ingress_bps</code> is download into the device, ' +
    '<code>egress_bps</code> is upload out of the device, and <code>combined_bps</code> is their sum (total bandwidth). ' +
    'Speeds are exact bytes of the latest 3-minute bucket × 8 ÷ 180; byte totals are never rounded.</p></section>' +
    ep('GET', '/api/v1/interfaces',
      'All interfaces with ifIndex, name, description, status, current in/out speed, all-time received/sent bytes and last seen, plus device totals.',
      'curl -H "Authorization: Bearer YOUR_API_KEY" ' + origin + '/api/v1/interfaces',
      '{"interfaces": [{"ifindex": 58, "interface_name": "Port-channel2.1350", "description": "...", "in_bps": 0, "out_bps": 0, "in_bytes": 0, "out_bytes": 0}], "device": {...}}') +
    ep('GET', '/api/v1/traffic/batch?from=YYYY-MM-DD&to=YYYY-MM-DD',
      'Per-interface upload/download byte totals for a date range (daily aggregates, kept forever).',
      'curl -H "Authorization: Bearer YOUR_API_KEY" "' + origin + '/api/v1/traffic/batch?from=2026-12-01&to=2026-12-26"',
      '{"results": [{"interface": "...", "ifindex": 58, "upload_bytes": 0, "download_bytes": 0, "total_bytes": 0, "flows": 0}]}') +
    ep('GET', '/api/interface-meta?q=text',
      'Search interface metadata by ifIndex, name, description or router. Session auth.',
      null, '{"interfaces": [...]}') +
    ep('POST', '/api/interface-meta',
      'Add interface metadata (admin). Body: {"ifindex": 58, "interface_name": "Port-channel2.1350", "description": "...", "router_name": "Cisco7606"}. Returns 409 if the ifIndex already exists.',
      'curl -X POST -H "Content-Type: application/json" -b cookies.txt -d \'{"ifindex":58,"interface_name":"Port-channel2.1350","description":"Uplink"}\' ' + origin + '/api/interface-meta',
      '{"ok": true, "ifindex": 58}') +
    ep('PUT', '/api/interface-meta/{ifindex}',
      'Edit the name/description of an existing ifIndex (admin). Manual values win over automatic sources and are never overwritten by the collector.',
      null, '{"ok": true, "ifindex": 58}') +
    ep('DELETE', '/api/interface-meta/{ifindex}',
      'Delete interface metadata (admin). Traffic history is kept; an interface that keeps receiving flows returns as if{ifindex}.',
      null, '{"ok": true}') +
    ep('GET', '/api/devices',
      'Connected/configured flow-exporter devices with interface and dashboard counts. Session auth.',
      null, '{"devices": [{"id": 1, "name": "Cisco7606", "ip": "...", "status": "connected"}]}') +
    ep('POST', '/api/devices',
      'Add a device (admin). Body: {"name": "Cisco7606", "ip": "172.16.1.233", "flow_dir": "/data/nfsen-ng/live/Cisco7606", "udp_port": 9996, "description": "...", "active": 1}. PUT /api/devices/{id} edits, DELETE removes. Dashboards reference a device by name.',
      null, '{"ok": true, "id": 1}') +
    ep('GET', '/api/series?from=&to=&step=180&interface=',
      'Time series points (bucket_ts, in/out bytes and bps). from/to accept epoch seconds or ISO dates; interface accepts a name or ifIndex. Session auth.',
      null, '{"points": [...], "step": 180}') +
    ep('GET', '/api/usage?granularity=hour|day|month|year&from=YYYY-MM-DD&to=YYYY-MM-DD',
      'Usage breakdown rows per period and interface. Session auth.',
      null, '{"granularity": "day", "rows": [{"period": "2026-12-26", "interface": "...", "in_bytes": 0, "out_bytes": 0}]}') +
    ep('GET', '/api/top?stat=srcip|dstip|srcport|dstport|proto|srcas|dstas&limit=50',
      'Top talkers from the latest capture files. Session auth.', null, '{"rows": [...], "summary": {...}}') +
    ep('GET', '/api/flows?filter=proto tcp and dst port 443&limit=50',
      'Raw flow records from the latest capture file, with an nfdump filter expression. Session auth.',
      null, '{"rows": [...], "summary": {...}}') +
    ep('GET', '/api/conversations?limit=25',
      'Ranked source → destination conversations. Session auth.', null, '{"rows": [...], "summary": {...}}') +
    ep('GET', '/api/health',
      'Collector health: gap state, newest capture file age, disk usage and nfsen-traffic-api connectivity. No auth.',
      'curl ' + origin + '/api/health', '{"ok": true, "gap": false, ...}') +
    '<section class="card card-pad"><h3>Notes</h3><p class="muted">' +
    'Buckets are collected every 3 minutes per interface. Raw buckets are kept 14 days, hourly aggregates 400 days ' +
    'and daily aggregates forever, so old consumption is never deleted while the database stays light. ' +
    'API keys are created, edited and deleted on the <a href="#/keys">API Keys</a> page; a new key is shown only once.</p></section>';
}

/* ============================== router ============================== */
function parseRoute() {
  const hash = location.hash.replace(/^#\/?/, '');
  const parts = hash.split('/').filter(Boolean);
  if (!parts.length) return { route: 'dashboards', param: null };
  if (parts[0] === 'dashboard' && parts[1]) return { route: 'dashboard', param: decodeURIComponent(parts[1]) };
  const known = ['dashboards', 'explore', 'interfaces', 'daily', 'top', 'flows', 'conversations', 'alerts', 'devices', 'users', 'keys', 'docs', 'profile', 'settings', 'health'];
  return { route: known.includes(parts[0]) ? parts[0] : 'dashboards', param: null };
}
async function renderRoute(keepData) {
  if (!state.user) return;
  const { route, param } = parseRoute();
  state.route = route;
  state.routeParam = param;
  const seq = ++state.renderSeq;
  hideChartTooltip();
  document.body.classList.remove('sidebar-open');
  const scrim = $('#sidebar-scrim');
  if (scrim) scrim.hidden = true;
  const main = $('#main');
  try {
    if (route === 'dashboards') await viewDashboards(main, seq);
    else if (route === 'dashboard') await viewDashboard(main, seq, param, keepData);
    else if (route === 'explore') await viewExplore(main, seq);
    else if (route === 'interfaces') await viewInterfaces(main, seq);
    else if (route === 'daily') await viewDaily(main, seq);
    else if (route === 'users') await viewUsers(main, seq);
    else if (route === 'keys') await viewKeys(main, seq);
    else if (route === 'top') await viewTop(main, seq);
    else if (route === 'flows') await viewFlows(main, seq);
    else if (route === 'conversations') await viewConversations(main, seq);
    else if (route === 'alerts') await viewAlerts(main, seq);
    else if (route === 'profile') await viewProfile(main, seq);
    else if (route === 'settings') await viewSettings(main, seq);
    else if (route === 'health') await viewHealth(main, seq);
    else if (route === 'docs') viewDocs(main, seq);
    else if (route === 'devices') await viewDevices(main, seq);
  } catch (err) {
    if (seq === state.renderSeq) main.innerHTML = errorHtml(err, null);
  }
  pruneCharts();
}

/* ============================== auth / boot ============================== */
function showLogin() {
  state.user = null;
  $('#app-view').hidden = true;
  $('#login-view').hidden = false;
  if (DEMO) $('#demo-hint').hidden = false;
  const u = $('#login-username');
  if (u) setTimeout(() => u.focus(), 40);
}
function showApp(user) {
  state.user = user || {};
  $('#login-view').hidden = true;
  $('#app-view').hidden = false;
  const name = state.user.username || state.user.name || 'User';
  $('#user-name').textContent = name;
  $('#user-role').textContent = state.user.role || 'viewer';
  $('#user-avatar').textContent = name.slice(0, 1).toUpperCase();
  if (DEMO && state.demoActive) $('#demo-badge').hidden = false;
  refreshHealth(); startAutoRefresh();
  clearInterval(state.healthTimer);
  state.healthTimer = setInterval(() => { if (!document.hidden && state.user) refreshHealth(); }, 60000);
  if (!location.hash) {
    const def = defaultDashboardId();
    location.hash = def ? '#/dashboard/' + encodeURIComponent(def) : '#/dashboards';
  }
  loadDashboards().catch(() => {});
  renderRoute();
}
function toggleTheme() {
  const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('netflow-theme', next); } catch (_) { /* private mode */ }
  pruneCharts();
  for (const inst of state.charts.values()) inst.redraw();
  if (state.user && ['dashboard', 'explore', 'daily', 'top', 'flows', 'conversations', 'alerts', 'settings'].includes(state.route)) renderRoute(true);
}

function wireShell() {
  const expandBtn = $('#dashboards-expand');
  if (expandBtn) expandBtn.addEventListener('click', (e) => {
    e.preventDefault(); e.stopPropagation();
    const sub = $('#dashboard-subnav');
    const open = sub.hidden;
    sub.hidden = !open;
    expandBtn.setAttribute('aria-expanded', String(open));
    expandBtn.textContent = open ? '▾' : '▸';
  });
  $('#theme-toggle').addEventListener('click', toggleTheme);
  $('#login-theme').addEventListener('click', toggleTheme);
  $('#global-refresh').addEventListener('click', () => { refreshHealth(); renderRoute(true); });
  $('#sidebar-collapse').addEventListener('click', () => {
    if (window.innerWidth <= 960) {
      document.body.classList.remove('sidebar-open');
      $('#sidebar-scrim').hidden = true;
    } else {
      document.body.classList.toggle('sidebar-collapsed');
      setTimeout(() => { for (const inst of state.charts.values()) inst.redraw(); }, 220);
    }
  });
  $('#sidebar-open').addEventListener('click', () => {
    document.body.classList.add('sidebar-open');
    $('#sidebar-scrim').hidden = false;
  });
  $('#sidebar-scrim').addEventListener('click', () => {
    document.body.classList.remove('sidebar-open');
    $('#sidebar-scrim').hidden = true;
  });
  $('#logout-btn').addEventListener('click', async () => {
    try { await api('POST', '/api/auth/logout'); } catch (_) { /* still sign out locally */ }
    clearInterval(state.healthTimer);
    clearInterval(state.refreshTimer);
    state.interfaces = [];
    state.dashboard = null;
    showLogin();
    toast('Signed out.', 'ok');
  });
  $('#toggle-password').addEventListener('click', () => {
    const input = $('#login-password');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    $('#toggle-password').setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    input.focus();
  });
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = $('#login-username').value.trim();
    const password = $('#login-password').value;
    const errEl = $('#login-error');
    const submit = $('#login-submit');
    errEl.hidden = true;
    if (!username || !password) {
      errEl.textContent = 'Enter your username and password.';
      errEl.hidden = false;
      return;
    }
    submit.disabled = true;
    submit.textContent = 'Signing in…';
    try {
      const data = await api('POST', '/api/auth/login', { username, password });
      let user = data && (data.user || data);
      if (!user || !(user.username || user.name)) {
        const me = await apiGet('/api/me');
        user = me && (me.user || me);
      }
      $('#login-password').value = '';
      showApp(user);
      toast('Welcome back, ' + (user.username || user.name || 'user') + '.', 'ok');
    } catch (err) {
      errEl.textContent = err.status === 401
        ? 'Invalid username or password.'
        : (err.message || 'Sign-in failed. Please try again.');
      errEl.hidden = false;
    } finally {
      submit.disabled = false;
      submit.textContent = 'Sign in';
    }
  });
  window.addEventListener('hashchange', () => renderRoute());
  window.addEventListener('resize', debounce(() => {
    pruneCharts();
    for (const inst of state.charts.values()) inst.redraw();
  }, 150));
}

async function boot() {
  wireShell();
  try {
    const me = await apiGet('/api/me');
    const user = me && (me.user || me);
    if (user && (user.username || user.name || user.id != null)) {
      showApp(user);
      return;
    }
    showLogin();
  } catch (_) {
    showLogin();
  }
}
document.addEventListener('DOMContentLoaded', boot);

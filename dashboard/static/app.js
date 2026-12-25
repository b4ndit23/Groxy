/* GROXY dashboard client — vanilla ES2020, no dependencies, CSP-safe.
 *
 * All API-fed text goes through textContent / createElement: host, path and
 * error strings are attacker-controlled and are never parsed as markup. */
(() => {
  'use strict';

  const TAB_NAMES = ['traffic', 'tunnels', 'rules', 'system'];
  const KEY_TO_TAB = { 1: 'traffic', 2: 'tunnels', 3: 'rules', 4: 'system' };
  const MAX_ROWS = 500;
  const REQUEST_LIMIT = 300;
  const RECENT_LIMIT = 12;
  const RECENT_FETCH_ROWS = 100;
  const LARGE_TRANSFER_BYTES = 5 * 1024 * 1024;
  const POLL_STATS_MS = 2000;
  const POLL_TUNNELS_MS = 1000;
  const FILTER_DEBOUNCE_MS = 250;
  const CONFIRM_REVERT_MS = 4000;
  const NOTICE_HIDE_MS = 10000;
  const STREAM_BACKOFF_MS = [1000, 2000, 5000];
  const UA_CUSTOM = '__custom__';

  const state = {
    session: null,
    stats: null,
    rules: { blocked_hosts: [], user_agent: '', paused: false },
    uaPresets: [],
    uaPresetSig: null,
    tunnels: [],
    tunnelSamples: new Map(),
    tunnelRates: new Map(),
    recent: [],
    activeTunnelIds: new Set(),
    events: [],
    eventIds: new Set(),
    tab: 'traffic',
    filter: { q: '', kind: '', status: '' },
    filterTimer: 0,
    noticeTimer: 0,
    lastNotice: { key: '', at: 0 },
    confirm: { key: null, timer: 0 },
    reqSeq: 0,
    busy: { stats: false, tunnels: false, rules: false, action: false },
    stream: {
      controller: null,
      timer: 0,
      attempt: 0,
      resyncOnOpen: false,
      stopped: false,
      phase: 'offline',
    },
  };

  const grab = (id) => document.getElementById(id);

  const $ = {
    notice: grab('notice'),
    noticeText: grab('notice-text'),
    noticeClose: grab('notice-close'),
    chipModeVal: grab('chip-mode-val'),
    chipProxyVal: grab('chip-proxy-val'),
    chipPaused: grab('chip-paused'),
    chipActiveVal: grab('chip-active-val'),
    chipUptimeVal: grab('chip-uptime-val'),

    tileRequests: grab('tile-requests'),
    tileRpm: grab('tile-rpm'),
    tileBytesIn: grab('tile-bytes-in'),
    tileBytesOut: grab('tile-bytes-out'),
    tileTunnels: grab('tile-tunnels'),
    tileTunnelsTotal: grab('tile-tunnels-total'),
    tileBlocked: grab('tile-blocked'),
    tileErrors: grab('tile-errors'),
    tileTunActive: grab('tile-tun-active'),
    tileTunTotal: grab('tile-tun-total'),

    filterQ: grab('filter-q'),
    filterKind: grab('filter-kind'),
    filterStatus: grab('filter-status'),
    trafficCount: grab('traffic-count'),
    trafficBody: grab('traffic-body'),
    trafficEmpty: grab('traffic-empty'),
    trafficEmptyTitle: grab('traffic-empty-title'),
    trafficEmptyDefault: grab('traffic-empty-default'),
    trafficEmptyProxy: grab('traffic-empty-proxy'),
    trafficEmptyCurlRow: grab('traffic-empty-curl-row'),
    trafficEmptyCurl: grab('traffic-empty-curl'),
    trafficEmptyFiltered: grab('traffic-empty-filtered'),

    tunnelsBody: grab('tunnels-body'),
    tunnelsEmpty: grab('tunnels-empty'),
    tunnelsCount: grab('tunnels-count'),
    recentBody: grab('recent-body'),
    recentEmpty: grab('recent-empty'),
    recentCount: grab('recent-count'),

    rulesCount: grab('rules-count'),
    rulePattern: grab('rule-pattern'),
    btnAddRule: grab('btn-add-rule'),
    rulesList: grab('rules-list'),
    rulesEmpty: grab('rules-empty'),
    uaPreset: grab('ua-preset'),
    uaInput: grab('ua-input'),
    btnSaveUa: grab('btn-save-ua'),
    uaState: grab('ua-state'),
    pauseState: grab('pause-state'),
    btnPause: grab('btn-pause'),
    btnPauseCancel: grab('btn-pause-cancel'),
    btnClear: grab('btn-clear'),
    btnClearCancel: grab('btn-clear-cancel'),
    rulesSettings: grab('rules-settings'),

    sysMode: grab('sys-mode'),
    sysProxy: grab('sys-proxy'),
    sysDashboard: grab('sys-dashboard'),
    sysSettings: grab('sys-settings'),
    sysVersion: grab('sys-version'),
    sysStream: grab('sys-stream'),

    chipStream: grab('chip-stream'),
    chipStreamText: grab('chip-stream-text'),
  };

  /* ---------- small formatting helpers ---------- */

  function asString(value) {
    if (typeof value === 'string') return value;
    if (typeof value === 'number' && Number.isFinite(value)) return String(value);
    return '';
  }

  function asNumber(value, fallback) {
    const n = typeof value === 'number' ? value : Number(value);
    return Number.isFinite(n) ? n : (fallback === undefined ? 0 : fallback);
  }

  function pad2(n) {
    return n < 10 ? '0' + n : String(n);
  }

  function fmtCount(value) {
    const n = Math.round(asNumber(value, 0));
    if (n <= 0) return '0';
    return n.toLocaleString('en-US');
  }

  function humanBytes(value) {
    let v = asNumber(value, 0);
    if (v < 0) v = 0;
    if (v < 1024) return Math.round(v) + ' B';
    const units = ['KB', 'MB', 'GB'];
    let idx = 0;
    v /= 1024;
    while (v >= 1024 && idx < units.length - 1) {
      v /= 1024;
      idx += 1;
    }
    return v.toFixed(1) + ' ' + units[idx];
  }

  function fmtTime(value) {
    const s = asString(value);
    if (!s) return '—';
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return '—';
    return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds());
  }

  function fmtUptime(value) {
    let s = Math.round(asNumber(value, 0));
    if (s < 0) s = 0;
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const sec = s % 60;
    if (h > 0) return h + 'h ' + pad2(m) + 'm ' + pad2(sec) + 's';
    if (m > 0) return m + 'm ' + pad2(sec) + 's';
    return sec + 's';
  }

  function fmtMs(value) {
    const n = Math.round(asNumber(value, 0));
    return String(n < 0 ? 0 : n);
  }

  function fmtStatus(ev) {
    const st = Math.round(asNumber(ev && ev.status, 0));
    return st > 0 ? String(st) : '—';
  }

  function statusClass(status) {
    const st = Math.round(asNumber(status, 0));
    if (st >= 200 && st < 300) return '2xx';
    if (st >= 300 && st < 400) return '3xx';
    if (st >= 400 && st < 500) return '4xx';
    if (st >= 500) return '5xx';
    return 'none';
  }

  /* A blocked event wins the row tone; status class stays available for filtering. */
  function toneOf(ev) {
    if (ev && ev.blocked === true) return 'blocked';
    return statusClass(ev && ev.status);
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function cell(className, text) {
    const td = document.createElement('td');
    td.className = className;
    td.textContent = text;
    return td;
  }

  /* ---------- notice strip ---------- */

  function notice(message, tone) {
    const text = asString(message) || 'unexpected error';
    const kind = tone === 'ok' ? 'ok' : tone === 'err' ? 'err' : 'info';
    const key = kind + '|' + text;
    const now = Date.now();
    // Polls can fail every couple of seconds; keep one strip, don't churn it.
    if (state.lastNotice.key === key && now - state.lastNotice.at < 4000) {
      state.lastNotice.at = now;
      return;
    }
    state.lastNotice = { key: key, at: now };
    $.noticeText.textContent = text;
    $.notice.className = 'notice notice-' + kind;
    $.notice.hidden = false;
    if (state.noticeTimer) clearTimeout(state.noticeTimer);
    state.noticeTimer = setTimeout(hideNotice, NOTICE_HIDE_MS);
  }

  function hideNotice() {
    if (state.noticeTimer) {
      clearTimeout(state.noticeTimer);
      state.noticeTimer = 0;
    }
    $.notice.hidden = true;
  }

  function reportError(what, err) {
    let detail = 'network error';
    if (err && typeof err.message === 'string' && err.message) {
      detail = err.message;
    } else if (typeof err === 'string' && err) {
      detail = err;
    }
    notice(what + ': ' + detail, 'err');
  }

  /* ---------- session + API ---------- */

  function metaToken() {
    const el = document.querySelector('meta[name="groxy-token"]');
    return el ? asString(el.getAttribute('content')) : '';
  }

  function currentToken() {
    return (state.session && state.session.token) || metaToken();
  }

  async function loadSession() {
    const res = await fetch('/api/session', { cache: 'no-store', credentials: 'same-origin' });
    let body = null;
    try {
      body = await res.json();
    } catch (err) {
      body = null;
    }
    if (!res.ok || !body || body.ok !== true || !body.result || typeof body.result !== 'object') {
      const msg = body && typeof body.error === 'string' && body.error ? body.error : 'HTTP ' + res.status;
      throw new Error(msg);
    }
    setSession(body.result);
    return state.session;
  }

  function setSession(raw) {
    const s = raw && typeof raw === 'object' ? raw : {};
    state.session = {
      token: asString(s.token),
      mode: asString(s.mode),
      proxy_addr: asString(s.proxy_addr),
      listen: asString(s.listen),
      settings_path: asString(s.settings_path),
      version: asString(s.version),
    };
    renderSession();
  }

  async function api(path, options) {
    const base = options || {};
    const fetchOpts = {
      method: base.method || 'GET',
      cache: 'no-store',
      credentials: 'same-origin',
      headers: Object.assign({}, base.headers || {}),
      body: base.body,
    };
    const send = (token) => {
      fetchOpts.headers['X-Groxy-Token'] = token;
      return fetch(path, fetchOpts);
    };

    let res = await send(currentToken());
    if (res.status === 401) {
      // Token rotates per process; pull a fresh session and retry exactly once.
      await loadSession();
      res = await send(currentToken());
    }

    let body = null;
    try {
      body = await res.json();
    } catch (err) {
      body = null;
    }
    if (!res.ok || !body || body.ok !== true) {
      const msg = body && typeof body.error === 'string' && body.error ? body.error : 'HTTP ' + res.status;
      throw new Error(msg);
    }
    return body.result;
  }

  /* ---------- header + session rendering ---------- */

  function renderSession() {
    const s = state.session || {};
    const mode = asString(s.mode);
    const proxy = asString(s.proxy_addr);
    const listen = asString(s.listen);
    const settingsPath = asString(s.settings_path);
    const version = asString(s.version);

    $.chipModeVal.textContent = mode || '—';
    $.chipProxyVal.textContent = proxy || '—';
    $.sysMode.textContent = mode || '—';
    $.sysProxy.textContent = proxy || '—';
    $.sysDashboard.textContent = listen || '—';
    $.sysSettings.textContent = settingsPath || 'in-memory settings (persistence off)';
    $.sysVersion.textContent = version || '—';

    const proxyURL = proxy ? 'http://' + proxy : 'http://<proxy-addr>';
    $.trafficEmptyProxy.textContent = proxyURL;
    $.trafficEmptyCurl.textContent = 'curl -x ' + proxyURL + ' http://example.com';

    if (settingsPath) {
      clearNode($.rulesSettings);
      $.rulesSettings.appendChild(document.createTextNode('settings saved to '));
      const code = document.createElement('code');
      code.className = 'code';
      code.textContent = settingsPath;
      $.rulesSettings.appendChild(code);
    } else {
      $.rulesSettings.textContent = 'in-memory settings (persistence off)';
    }
  }

  function renderStats() {
    const s = state.stats || {};
    $.tileRequests.textContent = fmtCount(s.requests_total);
    $.tileRpm.textContent = fmtCount(s.requests_per_min);
    $.tileBytesIn.textContent = humanBytes(s.bytes_in);
    $.tileBytesOut.textContent = humanBytes(s.bytes_out);
    $.tileTunnels.textContent = fmtCount(s.tunnels_active);
    $.tileTunnelsTotal.textContent = fmtCount(s.tunnels_total);
    $.tileBlocked.textContent = fmtCount(s.blocked_total);
    $.tileErrors.textContent = fmtCount(s.errors_total);
    $.tileTunActive.textContent = fmtCount(s.tunnels_active);
    $.tileTunTotal.textContent = fmtCount(s.tunnels_total);
    $.chipActiveVal.textContent = fmtCount(s.inflight);
    $.chipUptimeVal.textContent = fmtUptime(s.uptime_s);
  }

  async function refreshStats() {
    if (state.busy.stats) return;
    state.busy.stats = true;
    try {
      const result = await api('/api/stats');
      if (result && typeof result === 'object') {
        state.stats = result;
        renderStats();
      }
    } catch (err) {
      reportError('stats', err);
    } finally {
      state.busy.stats = false;
    }
  }

  /* ---------- requests feed ---------- */

  function normalizeEvent(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const id = Number(raw.id);
    if (!Number.isFinite(id)) return null;
    return {
      id: id,
      time: asString(raw.time),
      kind: asString(raw.kind),
      method: asString(raw.method),
      host: asString(raw.host),
      path: asString(raw.path),
      status: asNumber(raw.status, 0),
      duration_ms: asNumber(raw.duration_ms, 0),
      bytes_in: asNumber(raw.bytes_in, 0),
      bytes_out: asNumber(raw.bytes_out, 0),
      blocked: raw.blocked === true,
      tunnel_id: asNumber(raw.tunnel_id, 0),
    };
  }

  function matchesFilter(ev) {
    const f = state.filter;
    if (f.kind && ev.kind !== f.kind) return false;
    if (f.status) {
      if (f.status === 'blocked') {
        if (ev.blocked !== true) return false;
      } else if (statusClass(ev.status) !== f.status) {
        return false;
      }
    }
    const q = (f.q || '').trim().toLowerCase();
    if (q) {
      // The API filters host only, but the filter bar promises host-or-path;
      // live rows match both so nothing on-screen slips past the user's query.
      const host = ev.host.toLowerCase();
      const path = ev.path.toLowerCase();
      if (host.indexOf(q) === -1 && path.indexOf(q) === -1) return false;
    }
    return true;
  }

  function filterActive() {
    return Boolean((state.filter.q || '').trim() || state.filter.kind || state.filter.status);
  }

  function buildEventRow(ev) {
    const tr = document.createElement('tr');
    tr.className = 'req-row tone-' + toneOf(ev);
    tr.appendChild(cell('c-time', fmtTime(ev.time)));

    const kindTd = document.createElement('td');
    kindTd.className = 'c-kind';
    const tag = document.createElement('span');
    const kind = ev.kind || 'http';
    const isHttps = kind === 'connect';
    tag.className = 'tag ' + (isHttps ? 'tag-orange' : 'tag-accent');
    tag.textContent = isHttps ? 'HTTPS' : 'HTTP';
    tag.title = isHttps
      ? 'HTTPS tunnel — encrypted end-to-end: host, bytes and time only'
      : 'Plain HTTP request — URL and status visible';
    kindTd.appendChild(tag);
    tr.appendChild(kindTd);

    tr.appendChild(cell('c-method', ev.method ? ev.method.toUpperCase() : '—'));

    const hostTd = cell('c-host', ev.host || '—');
    if (ev.host) hostTd.title = ev.host;
    if (ev.tunnel_id > 0 && state.activeTunnelIds.has(asString(ev.tunnel_id))) {
      const liveTag = document.createElement('span');
      liveTag.className = 'tag tag-live';
      liveTag.textContent = 'LIVE';
      liveTag.title = 'tunnel still open — age and bytes keep counting up';
      hostTd.appendChild(document.createTextNode(' '));
      hostTd.appendChild(liveTag);
    }
    tr.appendChild(hostTd);

    let pathTd;
    if (isHttps) {
      pathTd = cell('c-path is-enc', 'encrypted');
      pathTd.title = 'HTTPS tunnel — the path is encrypted end-to-end and never seen by the proxy';
    } else {
      pathTd = cell('c-path', ev.path || '—');
      if (ev.path) pathTd.title = ev.path;
    }
    tr.appendChild(pathTd);

    const statusTd = cell('c-status', fmtStatus(ev));
    if (ev.blocked) statusTd.title = 'blocked by groxy rule';
    tr.appendChild(statusTd);

    tr.appendChild(cell('c-ms num', fmtMs(ev.duration_ms)));
    tr.appendChild(cell('c-bytes num', humanBytes(ev.bytes_out)));
    return tr;
  }

  function updateTrafficMeta() {
    const count = state.events.length;
    $.trafficEmpty.hidden = count > 0;
    $.trafficCount.textContent = count + (count === 1 ? ' ROW' : ' ROWS');
    const filtered = filterActive();
    $.trafficEmptyTitle.textContent = filtered ? 'NO MATCHING EVENTS' : 'NO TRAFFIC YET';
    $.trafficEmptyDefault.hidden = filtered;
    $.trafficEmptyCurlRow.hidden = filtered;
    $.trafficEmptyFiltered.hidden = !filtered;
  }

  function renderFeed() {
    const body = $.trafficBody;
    clearNode(body);
    const frag = document.createDocumentFragment();
    for (const ev of state.events) frag.appendChild(buildEventRow(ev));
    body.appendChild(frag);
    updateTrafficMeta();
  }

  function syncFilterFromDom() {
    state.filter.q = $.filterQ.value || '';
    state.filter.kind = $.filterKind.value || '';
    state.filter.status = $.filterStatus.value || '';
  }

  async function refreshRequests(opts) {
    const merge = Boolean(opts && opts.merge === true);
    state.reqSeq += 1;
    const seq = state.reqSeq;

    const params = new URLSearchParams();
    params.set('limit', String(REQUEST_LIMIT));
    const q = (state.filter.q || '').trim();
    if (q) params.set('host', q);
    if (state.filter.kind) params.set('kind', state.filter.kind);
    if (state.filter.status) params.set('status', state.filter.status);

    const collect = (result) => {
      const rawItems = result && Array.isArray(result.items) ? result.items : [];
      const list = [];
      for (const raw of rawItems) {
        const ev = normalizeEvent(raw);
        if (ev) list.push(ev);
      }
      return list;
    };

    try {
      const primary = await api('/api/requests?' + params.toString());
      if (seq !== state.reqSeq) return;
      const items = collect(primary);

      if (q) {
        // The API's host param matches Event.Host only, but the filter bar
        // promises host-or-path. The primary call above keeps the contract's
        // host param (and finds host matches deeper than 300 rows); blend in
        // path matches from the same kind/status window fetched without host.
        const poolParams = new URLSearchParams();
        poolParams.set('limit', String(REQUEST_LIMIT));
        if (state.filter.kind) poolParams.set('kind', state.filter.kind);
        if (state.filter.status) poolParams.set('status', state.filter.status);
        const pool = collect(await api('/api/requests?' + poolParams.toString()));
        if (seq !== state.reqSeq) return;
        const needle = q.toLowerCase();
        const seen = new Set(items.map((ev) => ev.id));
        for (const ev of pool) {
          if (seen.has(ev.id)) continue;
          if (ev.host.toLowerCase().indexOf(needle) !== -1 ||
              ev.path.toLowerCase().indexOf(needle) !== -1) {
            seen.add(ev.id);
            items.push(ev);
          }
        }
        items.sort((a, b) => b.id - a.id);
      }

      if (merge) {
        // Resync keeps anything live that arrived past the server's newest id.
        let maxId = 0;
        for (const ev of items) if (ev.id > maxId) maxId = ev.id;
        const newer = state.events.filter((ev) => ev.id > maxId);
        const seen = new Set();
        const combined = [];
        for (const ev of newer.concat(items)) {
          if (seen.has(ev.id)) continue;
          seen.add(ev.id);
          combined.push(ev);
        }
        state.events = combined.slice(0, MAX_ROWS);
      } else {
        state.events = items.slice(0, MAX_ROWS);
      }
      state.eventIds = new Set(state.events.map((ev) => ev.id));
      renderFeed();
    } catch (err) {
      if (seq === state.reqSeq) reportError('requests', err);
    }
  }

  function onLiveEvent(raw) {
    const ev = normalizeEvent(raw);
    if (!ev) return;
    if (state.eventIds.has(ev.id)) {
      // Same id = the server finalized an open tunnel row in place (bytes and
      // duration just became final). Swap the stored event and re-render so
      // the row updates instead of duplicating or being ignored.
      if (ev.tunnel_id > 0) state.activeTunnelIds.delete(asString(ev.tunnel_id));
      const idx = state.events.findIndex((e) => e.id === ev.id);
      if (idx !== -1) {
        state.events[idx] = ev;
        renderFeed();
      }
      return;
    }
    if (!matchesFilter(ev)) return;

    state.eventIds.add(ev.id);
    if (ev.tunnel_id > 0) state.activeTunnelIds.add(asString(ev.tunnel_id));
    state.events.unshift(ev);
    if (state.events.length > MAX_ROWS) {
      state.events.length = MAX_ROWS;
      state.eventIds = new Set(state.events.map((e) => e.id));
    }

    const body = $.trafficBody;
    body.insertBefore(buildEventRow(ev), body.firstChild);
    while (body.children.length > MAX_ROWS) {
      body.removeChild(body.lastChild);
    }
    updateTrafficMeta();
  }

  /* ---------- tunnels ---------- */

  function fmtOpenFor(startedAt) {
    const d = new Date(asString(startedAt));
    if (Number.isNaN(d.getTime())) return '—';
    return fmtUptime((Date.now() - d.getTime()) / 1000);
  }

  function renderTunnels() {
    const body = $.tunnelsBody;
    clearNode(body);
    const rawList = Array.isArray(state.tunnels) ? state.tunnels : [];
    const list = rawList.slice().sort((a, b) =>
      asNumber(b && b.bytes_down, 0) - asNumber(a && a.bytes_down, 0));
    const frag = document.createDocumentFragment();
    for (const raw of list) {
      const t = raw && typeof raw === 'object' ? raw : {};
      const tr = document.createElement('tr');
      tr.className = 'tun-row';

      const host = asString(t.host);
      const hostTd = cell('c-host', host || '—');
      if (host) hostTd.title = host;
      tr.appendChild(hostTd);

      tr.appendChild(cell('c-port', asString(t.port) || '—'));

      const ageTd = cell('c-age num', fmtOpenFor(t.started_at));
      ageTd.title = 'open since ' + fmtTime(t.started_at);
      tr.appendChild(ageTd);

      const rate = state.tunnelRates.get(asString(t.id));
      const rateTd = cell('c-rate num' + (rate && rate.down > 0 ? ' is-busy' : ''),
        rate ? humanBytes(rate.down) + '/s' : '—');
      if (rate) rateTd.title = 'download ' + humanBytes(rate.down) + '/s · upload ' + humanBytes(rate.up) + '/s';
      tr.appendChild(rateTd);

      tr.appendChild(cell('c-up num', humanBytes(t.bytes_up)));
      tr.appendChild(cell('c-down num', humanBytes(t.bytes_down)));
      frag.appendChild(tr);
    }
    body.appendChild(frag);
    $.tunnelsEmpty.hidden = list.length > 0;
    $.tunnelsCount.textContent = list.length + ' OPEN';
  }

  function renderRecent() {
    const body = $.recentBody;
    clearNode(body);
    const list = Array.isArray(state.recent) ? state.recent : [];
    const activeIds = new Set();
    for (const t of (Array.isArray(state.tunnels) ? state.tunnels : [])) {
      if (t && typeof t === 'object' && t.id !== undefined) activeIds.add(asString(t.id));
    }
    const frag = document.createDocumentFragment();
    for (const ev of list) {
      const isLive = ev.tunnel_id > 0 && activeIds.has(asString(ev.tunnel_id));
      const tr = document.createElement('tr');
      tr.className = 'recent-row' + (ev.bytes_out >= LARGE_TRANSFER_BYTES ? ' is-large' : '') +
        (isLive ? ' is-live' : '');
      tr.appendChild(cell('c-closed', fmtTime(ev.time)));
      const hostTd = cell('c-host', ev.host || '—');
      if (ev.host) hostTd.title = ev.host;
      if (isLive) {
        const liveTag = document.createElement('span');
        liveTag.className = 'tag tag-live';
        liveTag.textContent = 'LIVE';
        liveTag.title = 'tunnel still open — bytes and speed keep counting up';
        hostTd.appendChild(document.createTextNode(' '));
        hostTd.appendChild(liveTag);
      }
      tr.appendChild(hostTd);
      tr.appendChild(cell('c-dur num', fmtUptime(ev.duration_ms / 1000)));
      tr.appendChild(cell('c-down num', humanBytes(ev.bytes_out)));
      const speed = ev.duration_ms > 0 ? ev.bytes_out / (ev.duration_ms / 1000) : 0;
      tr.appendChild(cell('c-speed num', speed > 0 ? humanBytes(speed) + '/s' : '—'));
      frag.appendChild(tr);
    }
    body.appendChild(frag);
    $.recentEmpty.hidden = list.length > 0;
    $.recentCount.textContent = list.length > 0 ? list.length + ' BIGGEST' : '0 SHOWN';
  }

  async function refreshTunnels() {
    if (state.busy.tunnels) return;
    state.busy.tunnels = true;
    try {
      const results = await Promise.all([
        api('/api/tunnels'),
        api('/api/requests?kind=connect&limit=' + RECENT_FETCH_ROWS),
      ]);
      const tunnelRes = results[0];
      const recentRes = results[1];
      const active = tunnelRes && Array.isArray(tunnelRes.active) ? tunnelRes.active : [];
      const now = performance.now();
      const rates = new Map();
      const live = new Set();
      for (const raw of active) {
        if (!raw || typeof raw !== 'object') continue;
        const id = asString(raw.id);
        live.add(id);
        const down = asNumber(raw.bytes_down, 0);
        const up = asNumber(raw.bytes_up, 0);
        const prev = state.tunnelSamples.get(id);
        if (prev) {
          const dt = (now - prev.at) / 1000;
          if (dt > 0) {
            rates.set(id, {
              down: Math.max(0, (down - prev.down) / dt),
              up: Math.max(0, (up - prev.up) / dt),
            });
          }
        }
        state.tunnelSamples.set(id, { down: down, up: up, at: now });
      }
      for (const id of Array.from(state.tunnelSamples.keys())) {
        if (!live.has(id)) state.tunnelSamples.delete(id);
      }
      state.tunnelRates = rates;
      state.activeTunnelIds = live;
      state.tunnels = active;

      const rawItems = recentRes && Array.isArray(recentRes.items) ? recentRes.items : [];
      const recent = [];
      for (const raw of rawItems) {
        const ev = normalizeEvent(raw);
        if (ev && ev.kind === 'connect') recent.push(ev);
      }
      recent.sort((a, b) => b.bytes_out - a.bytes_out);
      state.recent = recent.slice(0, RECENT_LIMIT);

      renderTunnels();
      renderRecent();
    } catch (err) {
      reportError('tunnels', err);
    } finally {
      state.busy.tunnels = false;
    }
  }

  // Light refresh of just the id set: lets the TRAFFIC tab tag rows whose
  // tunnel is still open without pulling the whole tunnels panel payload.
  async function refreshActiveTunnels() {
    try {
      const result = await api('/api/tunnels');
      const active = result && Array.isArray(result.active) ? result.active : [];
      const ids = new Set();
      for (const t of active) {
        if (t && typeof t === 'object' && t.id !== undefined) ids.add(asString(t.id));
      }
      state.activeTunnelIds = ids;
    } catch (err) {
      // keep the previous set; the next poll retries
    }
  }

  /* ---------- rules, confirms, actions ---------- */

  function normalizeUaPresets(raw) {
    const out = [];
    for (const it of raw) {
      if (!it || typeof it !== 'object') continue;
      const label = asString(it.label);
      const value = asString(it.value);
      if (label && value) out.push({ label: label, value: value });
    }
    return out;
  }

  function syncUaPresetOptions() {
    const sig = state.uaPresets.map((p) => p.label + '\u0000' + p.value).join('\u0001');
    if (sig === state.uaPresetSig) return;
    state.uaPresetSig = sig;
    clearNode($.uaPreset);
    const addOpt = (value, label) => {
      const opt = document.createElement('option');
      opt.value = value;
      opt.textContent = label;
      $.uaPreset.appendChild(opt);
    };
    addOpt('', 'Passthrough — browser User-Agent');
    for (const p of state.uaPresets) addOpt(p.value, p.label);
    addOpt(UA_CUSTOM, 'Custom…');
  }

  function renderUaControl() {
    syncUaPresetOptions();
    const ua = state.rules.user_agent;
    const match = ua ? state.uaPresets.find((p) => p.value === ua) : null;
    const isCustom = !!ua && !match;
    const want = ua === '' ? '' : (match ? match.value : UA_CUSTOM);
    if (document.activeElement !== $.uaPreset) {
      $.uaPreset.value = want;
    }
    $.uaInput.hidden = !isCustom;
    if (isCustom && document.activeElement !== $.uaInput) {
      $.uaInput.value = ua;
    }
  }

  function applyRules(raw) {
    const r = raw && typeof raw === 'object' ? raw : {};
    const hosts = Array.isArray(r.blocked_hosts) ? r.blocked_hosts : [];
    state.rules = {
      blocked_hosts: hosts.filter((p) => typeof p === 'string'),
      user_agent: asString(r.user_agent),
      paused: r.paused === true,
    };
    // Action results carry only the policy state; keep the preset catalogue
    // already fetched by GET /api/rules unless the payload refreshes it.
    if (Array.isArray(r.ua_presets)) {
      state.uaPresets = normalizeUaPresets(r.ua_presets);
    }
    renderRules();
  }

  async function refreshRules() {
    if (state.busy.rules) return;
    state.busy.rules = true;
    try {
      const result = await api('/api/rules');
      applyRules(result);
    } catch (err) {
      reportError('rules', err);
    } finally {
      state.busy.rules = false;
    }
  }

  function renderRules() {
    const r = state.rules;
    $.chipPaused.hidden = !r.paused;
    $.pauseState.textContent = r.paused ? 'PAUSED' : 'RUNNING';
    $.pauseState.className = 'panel-note ' + (r.paused ? 'is-paused' : 'is-running');
    $.uaState.textContent = r.user_agent ? 'OVERRIDE SET' : 'PASSTHROUGH';
    $.uaState.className = 'panel-note ' + (r.user_agent ? 'is-set' : '');
    renderUaControl();

    const hosts = r.blocked_hosts;
    $.rulesCount.textContent = hosts.length + (hosts.length === 1 ? ' RULE' : ' RULES');
    clearNode($.rulesList);
    const frag = document.createDocumentFragment();
    for (const pattern of hosts) {
      const li = document.createElement('li');
      li.className = 'rule-row';

      const text = document.createElement('span');
      text.className = 'rule-pattern';
      text.textContent = pattern;
      text.title = pattern;

      const actions = document.createElement('span');
      actions.className = 'rule-actions';

      const removeBtn = document.createElement('button');
      removeBtn.type = 'button';
      removeBtn.className = 'btn btn-sm btn-danger btn-remove';
      removeBtn.textContent = 'REMOVE';
      removeBtn.dataset.pattern = pattern;

      const cancelBtn = document.createElement('button');
      cancelBtn.type = 'button';
      cancelBtn.className = 'btn btn-sm btn-ghost btn-cancel';
      cancelBtn.textContent = 'CANCEL';
      cancelBtn.hidden = true;

      removeBtn.addEventListener('click', () => {
        const key = 'remove:' + pattern;
        if (state.confirm.key === key) {
          runAction({ action: 'rules.remove', pattern: pattern });
        } else {
          armConfirm(key);
        }
      });
      cancelBtn.addEventListener('click', disarmConfirm);

      actions.appendChild(removeBtn);
      actions.appendChild(cancelBtn);
      li.appendChild(text);
      li.appendChild(actions);
      frag.appendChild(li);
    }
    $.rulesList.appendChild(frag);
    $.rulesList.hidden = hosts.length === 0;
    $.rulesEmpty.hidden = hosts.length > 0;
    syncConfirmUi();
  }

  function syncConfirmUi() {
    const key = state.confirm.key;
    const busy = state.busy.action;
    const paused = state.rules.paused;

    const pauseKey = paused ? 'resume' : 'pause';
    const pauseArmed = key === pauseKey;
    $.btnPause.textContent = pauseArmed
      ? 'CONFIRM ' + (paused ? 'RESUME' : 'PAUSE')
      : (paused ? 'RESUME PROXY' : 'PAUSE PROXY');
    $.btnPause.classList.toggle('is-armed', pauseArmed);
    $.btnPause.classList.toggle('btn-resume', paused && !pauseArmed);
    $.btnPause.disabled = busy;
    $.btnPauseCancel.hidden = !pauseArmed;
    $.btnPauseCancel.disabled = busy;

    const clearArmed = key === 'clear';
    $.btnClear.textContent = clearArmed ? 'CONFIRM CLEAR' : 'CLEAR LOG';
    $.btnClear.classList.toggle('is-armed', clearArmed);
    $.btnClear.disabled = busy;
    $.btnClearCancel.hidden = !clearArmed;
    $.btnClearCancel.disabled = busy;

    $.btnAddRule.disabled = busy;
    $.btnSaveUa.disabled = busy;
    $.uaPreset.disabled = busy;
    $.uaInput.disabled = busy;

    const rows = $.rulesList.querySelectorAll('.rule-row');
    for (const row of rows) {
      const removeBtn = row.querySelector('.btn-remove');
      const cancelBtn = row.querySelector('.btn-cancel');
      if (!removeBtn || !cancelBtn) continue;
      const pat = removeBtn.dataset.pattern || '';
      const armed = key === 'remove:' + pat;
      removeBtn.textContent = armed ? 'CONFIRM REMOVE' : 'REMOVE';
      removeBtn.classList.toggle('is-armed', armed);
      removeBtn.disabled = busy;
      cancelBtn.hidden = !armed;
      cancelBtn.disabled = busy;
    }
  }

  function armConfirm(key) {
    state.confirm.key = key;
    if (state.confirm.timer) clearTimeout(state.confirm.timer);
    // Two-step confirm auto-reverts so a stray click can never linger armed.
    state.confirm.timer = setTimeout(() => {
      state.confirm.timer = 0;
      state.confirm.key = null;
      syncConfirmUi();
    }, CONFIRM_REVERT_MS);
    syncConfirmUi();
  }

  function disarmConfirm() {
    if (state.confirm.timer) {
      clearTimeout(state.confirm.timer);
      state.confirm.timer = 0;
    }
    state.confirm.key = null;
    syncConfirmUi();
  }

  function announceAction(payload, result) {
    const action = payload.action;
    if (action === 'pause') {
      notice('proxy paused — every proxied request now returns 503', 'ok');
    } else if (action === 'resume') {
      notice('proxy resumed — traffic is flowing again', 'ok');
    } else if (action === 'rules.add') {
      notice('block rule added: ' + payload.pattern, 'ok');
    } else if (action === 'rules.remove') {
      notice('block rule removed: ' + payload.pattern, 'ok');
    } else if (action === 'settings.ua') {
      const ua = typeof payload.user_agent === 'string' ? payload.user_agent.trim() : '';
      notice(ua
        ? 'user-agent override saved'
        : 'user-agent override cleared — the browser User-Agent passes through', 'ok');
    } else if (action === 'log.clear') {
      const cleared = asNumber(result && result.cleared, 0);
      notice('log cleared — ' + fmtCount(cleared) + (cleared === 1 ? ' event removed' : ' events removed'), 'ok');
    } else {
      notice('action ' + action + ' completed', 'ok');
    }
  }

  async function runAction(payload) {
    if (state.busy.action) return false;
    state.busy.action = true;
    syncConfirmUi();
    try {
      const result = await api('/api/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.assign({ confirm: true }, payload)),
      });
      disarmConfirm();
      if (result && typeof result === 'object' && Array.isArray(result.blocked_hosts)) {
        applyRules(result);
      }
      announceAction(payload, result);
      if (payload.action === 'log.clear') {
        state.events = [];
        state.eventIds = new Set();
        renderFeed();
        await Promise.all([refreshRules(), refreshStats(), refreshRequests()]);
      } else {
        await Promise.all([refreshRules(), refreshStats()]);
      }
      return true;
    } catch (err) {
      disarmConfirm();
      reportError('action ' + payload.action, err);
      return false;
    } finally {
      state.busy.action = false;
      syncConfirmUi();
    }
  }

  /* ---------- rules handlers ---------- */

  async function submitAddRule() {
    if (state.busy.action) return;
    const pattern = $.rulePattern.value.trim();
    if (!pattern) {
      notice('enter a block pattern first', 'err');
      $.rulePattern.focus();
      return;
    }
    const ok = await runAction({ action: 'rules.add', pattern: pattern });
    if (ok) {
      $.rulePattern.value = '';
      $.rulePattern.focus();
    } else {
      $.rulePattern.focus();
    }
  }

  function onUaPresetChange() {
    const custom = $.uaPreset.value === UA_CUSTOM;
    $.uaInput.hidden = !custom;
    if (custom) {
      if (!$.uaInput.value) $.uaInput.value = state.rules.user_agent || '';
      $.uaInput.focus();
    }
  }

  async function submitSaveUa() {
    if (state.busy.action) return;
    const sel = $.uaPreset.value;
    let ua;
    if (sel === UA_CUSTOM) {
      ua = $.uaInput.value.trim();
      if (!ua) {
        notice('type a custom user-agent or pick Passthrough', 'err');
        $.uaInput.focus();
        return;
      }
    } else {
      // '' means passthrough; any other value is the chosen preset string.
      ua = sel;
    }
    const ok = await runAction({ action: 'settings.ua', user_agent: ua });
    if (!ok) {
      if (sel === UA_CUSTOM) $.uaInput.focus(); else $.uaPreset.focus();
    }
  }

  function onPauseClick() {
    if (state.busy.action) return;
    if (state.rules.paused) {
      // Resume is the safe direction: no second step.
      runAction({ action: 'resume' });
      return;
    }
    if (state.confirm.key === 'pause') {
      runAction({ action: 'pause' });
    } else {
      armConfirm('pause');
    }
  }

  function onClearClick() {
    if (state.busy.action) return;
    if (state.confirm.key === 'clear') {
      runAction({ action: 'log.clear' });
    } else {
      armConfirm('clear');
    }
  }

  /* ---------- tabs + polling ---------- */

  function refreshTab(name) {
    if (name === 'traffic') {
      refreshStats();
      refreshActiveTunnels().then(() => refreshRequests());
    } else if (name === 'tunnels') {
      refreshStats();
      refreshTunnels();
    } else if (name === 'rules') {
      refreshStats();
      refreshRules();
    } else if (name === 'system') {
      refreshStats();
      loadSession().catch((err) => reportError('session', err));
    }
  }

  function switchTab(name, opts) {
    if (TAB_NAMES.indexOf(name) === -1) return;
    state.tab = name;

    const tabs = document.querySelectorAll('.tab');
    for (const btn of tabs) {
      const on = btn.dataset.tab === name;
      btn.classList.toggle('is-active', on);
      btn.setAttribute('aria-selected', on ? 'true' : 'false');
    }
    const panels = document.querySelectorAll('.tab-panel');
    for (const panel of panels) {
      const on = panel.dataset.panel === name;
      panel.classList.toggle('is-active', on);
      panel.hidden = !on;
    }
    if (!opts || opts.refresh !== false) refreshTab(name);
  }

  function tickStats() {
    if (document.hidden) return;
    refreshStats();
    // Open CONNECT rows are recorded when the tunnel opens; resync while the
    // traffic tab is visible so their byte/age columns keep counting up.
    if (state.tab === 'traffic') {
      refreshActiveTunnels().then(() => refreshRequests({ merge: true }));
    }
  }

  function tickTunnels() {
    if (!document.hidden && state.tab === 'tunnels') refreshTunnels();
  }

  function onVisibility() {
    if (document.hidden) return;
    refreshStats();
    if (state.tab === 'traffic') refreshRequests();
    else refreshTab(state.tab);
  }

  /* ---------- SSE stream (fetch + ReadableStream reader) ---------- */

  function setStreamPhase(phase) {
    const p = phase === 'live' || phase === 'reconnecting' ? phase : 'offline';
    state.stream.phase = p;
    const labels = { live: 'FEED LIVE', reconnecting: 'FEED RECONNECTING', offline: 'FEED OFFLINE' };
    const short = { live: 'LIVE', reconnecting: 'RECONNECTING', offline: 'OFFLINE' };
    $.chipStreamText.textContent = labels[p];
    $.chipStream.className = 'chip chip-stream is-' + p;
    $.sysStream.textContent = short[p];
    $.sysStream.className = 'stream-val is-' + p;
  }

  function scheduleStreamReconnect() {
    if (state.stream.stopped) return;
    state.stream.resyncOnOpen = true;
    const idx = Math.min(state.stream.attempt, STREAM_BACKOFF_MS.length - 1);
    const delay = STREAM_BACKOFF_MS[idx];
    state.stream.attempt += 1;
    if (state.stream.timer) clearTimeout(state.stream.timer);
    setStreamPhase('reconnecting');
    state.stream.timer = setTimeout(() => {
      state.stream.timer = 0;
      connectStream();
    }, delay);
  }

  function findFrameEnd(buffer) {
    const lf = buffer.indexOf('\n\n');
    const crlf = buffer.indexOf('\r\n\r\n');
    if (lf === -1 && crlf === -1) return null;
    if (lf === -1) return { index: crlf, length: 4 };
    if (crlf === -1 || lf < crlf) return { index: lf, length: 2 };
    return { index: crlf, length: 4 };
  }

  function handleSseFrame(raw) {
    if (!raw) return;
    const lines = raw.split('\n');
    let eventName = '';
    const dataLines = [];
    for (let i = 0; i < lines.length; i += 1) {
      let line = lines[i];
      if (line.charAt(line.length - 1) === '\r') line = line.slice(0, -1);
      if (!line || line.charAt(0) === ':') continue;
      const colon = line.indexOf(':');
      const field = colon === -1 ? line : line.slice(0, colon);
      let value = colon === -1 ? '' : line.slice(colon + 1);
      if (value.charAt(0) === ' ') value = value.slice(1);
      if (field === 'event') eventName = value;
      else if (field === 'data') dataLines.push(value);
    }
    if (eventName !== 'request' || dataLines.length === 0) return;
    let parsed = null;
    try {
      parsed = JSON.parse(dataLines.join('\n'));
    } catch (err) {
      parsed = null;
    }
    if (parsed && typeof parsed === 'object') onLiveEvent(parsed);
  }

  async function readStream(body, controller) {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buffer += decoder.decode(chunk.value, { stream: true });
      let sep = findFrameEnd(buffer);
      while (sep !== null) {
        const raw = buffer.slice(0, sep.index);
        buffer = buffer.slice(sep.index + sep.length);
        handleSseFrame(raw);
        sep = findFrameEnd(buffer);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) handleSseFrame(buffer);
  }

  async function connectStream() {
    if (state.stream.stopped) return;
    if (state.stream.timer) {
      clearTimeout(state.stream.timer);
      state.stream.timer = 0;
    }
    if (state.stream.controller) {
      const prev = state.stream.controller;
      state.stream.controller = null;
      try {
        prev.abort();
      } catch (err) {
        /* already closed */
      }
    }
    const controller = new AbortController();
    state.stream.controller = controller;
    if (state.stream.phase !== 'live') setStreamPhase('reconnecting');

    let res;
    try {
      res = await fetch('/api/stream', {
        method: 'GET',
        headers: { 'X-Groxy-Token': currentToken(), Accept: 'text/event-stream' },
        cache: 'no-store',
        credentials: 'same-origin',
        signal: controller.signal,
      });
    } catch (err) {
      if (state.stream.stopped || controller.signal.aborted) return;
      scheduleStreamReconnect();
      return;
    }

    if (res.status === 401) {
      try {
        await loadSession();
      } catch (err) {
        /* keep the old token and retry with backoff */
      }
      if (state.stream.stopped || controller.signal.aborted) return;
      scheduleStreamReconnect();
      return;
    }
    if (!res.ok || !res.body) {
      if (state.stream.stopped || controller.signal.aborted) return;
      scheduleStreamReconnect();
      return;
    }

    state.stream.attempt = 0;
    setStreamPhase('live');
    if (state.stream.resyncOnOpen) {
      // Anything recorded while the stream was down is only in the ring buffer.
      state.stream.resyncOnOpen = false;
      refreshRequests({ merge: true });
      refreshStats();
    }

    try {
      await readStream(res.body, controller);
    } catch (err) {
      /* EOF or abort below decides whether to reconnect */
    }
    if (state.stream.stopped || controller.signal.aborted) return;
    scheduleStreamReconnect();
  }

  function onPageHide() {
    state.stream.stopped = true;
    if (state.stream.timer) {
      clearTimeout(state.stream.timer);
      state.stream.timer = 0;
    }
    if (state.stream.controller) {
      try {
        state.stream.controller.abort();
      } catch (err) {
        /* already closed */
      }
      state.stream.controller = null;
    }
    setStreamPhase('offline');
  }

  /* ---------- event wiring + boot ---------- */

  function onFilterInput() {
    syncFilterFromDom();
    if (state.filterTimer) clearTimeout(state.filterTimer);
    state.filterTimer = setTimeout(() => {
      state.filterTimer = 0;
      refreshRequests();
    }, FILTER_DEBOUNCE_MS);
  }

  function onFilterChange() {
    syncFilterFromDom();
    if (state.filterTimer) {
      clearTimeout(state.filterTimer);
      state.filterTimer = 0;
    }
    refreshRequests();
  }

  function onGlobalKey(e) {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    const target = e.target;
    const tag = target && target.tagName ? String(target.tagName).toUpperCase() : '';
    const typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' ||
      Boolean(target && target.isContentEditable);
    if (typing) {
      if (e.key === 'Escape' && typeof target.blur === 'function') target.blur();
      return;
    }
    if (Object.prototype.hasOwnProperty.call(KEY_TO_TAB, e.key)) {
      switchTab(KEY_TO_TAB[e.key]);
      e.preventDefault();
      return;
    }
    if (e.key === 'r' || e.key === 'R') {
      refreshTab(state.tab);
      e.preventDefault();
      return;
    }
    if (e.key === 'Escape') {
      if (state.confirm.key) disarmConfirm();
      hideNotice();
    }
  }

  function onEnter(fn) {
    return (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        fn();
      }
    };
  }

  function wireEvents() {
    const tabs = document.querySelectorAll('.tab');
    for (const btn of tabs) {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    }

    $.filterQ.addEventListener('input', onFilterInput);
    $.filterKind.addEventListener('change', onFilterChange);
    $.filterStatus.addEventListener('change', onFilterChange);

    $.noticeClose.addEventListener('click', hideNotice);

    $.btnAddRule.addEventListener('click', submitAddRule);
    $.rulePattern.addEventListener('keydown', onEnter(submitAddRule));

    $.btnSaveUa.addEventListener('click', submitSaveUa);
    $.uaPreset.addEventListener('change', onUaPresetChange);
    $.uaInput.addEventListener('keydown', onEnter(submitSaveUa));

    $.btnPause.addEventListener('click', onPauseClick);
    $.btnPauseCancel.addEventListener('click', disarmConfirm);
    $.btnClear.addEventListener('click', onClearClick);
    $.btnClearCancel.addEventListener('click', disarmConfirm);

    window.addEventListener('keydown', onGlobalKey);
    document.addEventListener('visibilitychange', onVisibility);
    window.addEventListener('pagehide', onPageHide);
  }

  function startPolls() {
    setInterval(tickStats, POLL_STATS_MS);
    setInterval(tickTunnels, POLL_TUNNELS_MS);
  }

  async function boot() {
    switchTab('traffic', { refresh: false });
    renderFeed();
    renderStats();
    setStreamPhase('reconnecting');

    try {
      await loadSession();
    } catch (err) {
      reportError('session', err);
    }

    startPolls();
    connectStream();
    await Promise.all([refreshStats(), refreshRules(), refreshRequests()]);
  }

  function init() {
    wireEvents();
    syncConfirmUi();
    boot().catch((err) => reportError('boot', err));
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();

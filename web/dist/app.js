'use strict';

const $ = (id) => document.getElementById(id);
const state = {
  authenticated: false,
  view: 'overview',
  flows: [],
  flowTotal: 0,
  flowLimit: 50,
  flowOffset: 0,
  flowGroupExpanded: {},
  flowGrouping: true,
  recentFlows: [],
  devices: [],
  rules: [],
  status: null,
  settings: {inferDomain: true},
  detail: null,
  drawerTab: 'overview',
  editingRule: null,
  selectedRuleId: null,
  rulesFolderOpen: false,
  loadingRules: false,
  ruleLogs: [],
  ruleLogsRuleId: null,
  ruleLogsTotal: 0,
  ruleLogsError: '',
  loadingRuleLogs: false,
  ruleLogsRequestToken: 0,
  workspaceDirty: false,
  syncingWorkspace: false,
  ws: null,
  reconnectTimer: null,
  statusTimer: null,
  loadingFlows: false,
};

const VIEW_META = {
  overview: ['概览', '网关状态与最近流量'],
  flows: ['网络请求', '查看并分析全部透明代理流量'],
  devices: ['客户端设备', '按源 IP 聚合的局域网设备'],
  rules: ['JS 规则', '自定义请求 / 响应脚本与伪造响应'],
};

const RULE_TEMPLATES = {
  header: `function onRequest(ctx) {
  ctx.request.headers["X-ScriptMitm"] = "1";
  ctx.log("added header to", ctx.request.host);
}`,
  'json-response': `function onResponse(ctx) {
  var type = ctx.response.headers["Content-Type"] || "";
  if (type.indexOf("json") < 0) return;
  var data = ctx.response.json();
  data.scriptmitm = true;
  ctx.response.setJson(data);
}`,
  mock: `function onRequest(ctx) {
  return {
    action: "respond",
    status: 200,
    headers: {"Content-Type": "application/json; charset=utf-8"},
    body: JSON.stringify({mocked: true, path: ctx.request.path})
  };
}`,
  block: `function onRequest(ctx) {
  return {
    action: "respond",
    status: 403,
    headers: {"Content-Type": "text/plain; charset=utf-8"},
    body: "Blocked by ScriptMitm"
  };
}`,
};

const RULE_TEMPLATE_URLS = {
  'jd-loon': '/templates/jd-loon.js',
};

const THEME_STORAGE_KEY = 'scriptmitm.theme';
const FLOW_GROUPING_STORAGE_KEY = 'scriptmitm.flowGrouping';
const themeMedia = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let modalEditor = null;
let workspaceEditor = null;

const SCRIPT_HINT_CONTEXT = {
  ctx: {
    request: {
      method: 'GET',
      url: 'https://example.com/',
      scheme: 'https',
      host: 'example.com',
      port: 443,
      path: '/',
      query: '',
      clientIp: '192.168.0.1',
      headers: {},
      bodyTruncated: false,
      bodySize: 0,
      bodyText: function() {},
      bodyBase64: function() {},
      json: function() {},
      setBody: function() {},
      setBodyBase64: function() {},
      setJson: function() {},
    },
    response: {
      status: 200,
      headers: {},
      bodyTruncated: false,
      bodySize: 0,
      bodyText: function() {},
      bodyBase64: function() {},
      json: function() {},
      setBody: function() {},
      setBodyBase64: function() {},
      setJson: function() {},
    },
    flow: {
      id: '',
      clientIp: '',
      scheme: 'https',
      protocol: 'https',
      host: '',
      port: 443,
      method: 'GET',
    },
    log: function() {},
    stop: function() {},
    respond: function() {},
  },
  onRequest: function(ctx) {},
  onResponse: function(ctx) {},
};

function normalizeTheme(value) {
  return value === 'light' || value === 'dark' || value === 'auto' ? value : 'auto';
}

function readThemePreference() {
  try {
    return normalizeTheme(localStorage.getItem(THEME_STORAGE_KEY));
  } catch (_) {
    return 'auto';
  }
}

function refreshCodeEditors() {
  setTimeout(() => {
    if (modalEditor) modalEditor.refresh();
    if (workspaceEditor) workspaceEditor.refresh();
  }, 0);
}

function applyTheme(preference) {
  const choice = normalizeTheme(preference);
  const resolved = choice === 'auto'
    ? (themeMedia && themeMedia.matches ? 'dark' : 'light')
    : choice;
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
  document.querySelectorAll('[data-theme-select]').forEach(select => {
    select.value = choice;
  });
  refreshCodeEditors();
}

function initTheme() {
  applyTheme(readThemePreference());
  document.querySelectorAll('[data-theme-select]').forEach(select => {
    select.addEventListener('change', () => {
      const choice = normalizeTheme(select.value);
      try {
        localStorage.setItem(THEME_STORAGE_KEY, choice);
      } catch (_) {}
      applyTheme(choice);
    });
  });
  if (themeMedia) {
    const onSystemThemeChange = () => {
      if (readThemePreference() === 'auto') applyTheme('auto');
    };
    if (themeMedia.addEventListener) themeMedia.addEventListener('change', onSystemThemeChange);
    else if (themeMedia.addListener) themeMedia.addListener(onSystemThemeChange);
  }
}

function setupAutoHint(editor) {
  editor.on('inputRead', (cm, change) => {
    if (change.origin !== '+input') return;
    const typed = (change.text || []).join('');
    if (!/[A-Za-z0-9_$."'`]$/.test(typed)) return;
    clearTimeout(cm._scriptmitmHintTimer);
    cm._scriptmitmHintTimer = setTimeout(() => {
      if (!cm.state.completionActive) cm.showHint({completeSingle: false});
    }, 140);
  });
}

function initCodeEditors() {
  if (typeof CodeMirror === 'undefined') return;
  const common = {
    mode: 'javascript',
    lineNumbers: true,
    indentUnit: 2,
    tabSize: 2,
    indentWithTabs: false,
    matchBrackets: true,
    autoCloseBrackets: true,
    spellcheck: false,
    viewportMargin: 20,
    theme: 'scriptmitm',
    hintOptions: {
      completeSingle: false,
      useGlobalScope: true,
      additionalContext: SCRIPT_HINT_CONTEXT,
    },
    extraKeys: {
      'Ctrl-Space': 'autocomplete',
      'Cmd-Space': 'autocomplete',
      'Tab': (cm) => {
        if (cm.somethingSelected()) cm.indentSelection('add');
        else cm.replaceSelection('  ', 'end');
      },
      'Shift-Tab': 'indentLess',
    },
  };
  modalEditor = CodeMirror.fromTextArea($('ruleScript'), common);
  workspaceEditor = CodeMirror.fromTextArea($('ruleWorkspaceScript'), common);
  setupAutoHint(modalEditor);
  setupAutoHint(workspaceEditor);
  workspaceEditor.on('change', () => {
    if (state.syncingWorkspace) return;
    updateWorkspaceDirty();
  });
}

function setEditorValue(editor, textarea, value) {
  const script = String(value == null ? '' : value);
  if (editor) {
    editor.setValue(script);
    editor.clearHistory();
  } else {
    textarea.value = script;
  }
}

function syncWorkspaceEditor(rule) {
  const script = rule ? (rule.script || '') : '';
  if (workspaceEditor) {
    const current = workspaceEditor.getValue();
    if (current === script) {
      state.workspaceDirty = false;
      updateWorkspaceDirty();
      return;
    }
    state.syncingWorkspace = true;
    workspaceEditor.setValue(script);
    workspaceEditor.clearHistory();
    state.syncingWorkspace = false;
  } else {
    $('ruleWorkspaceScript').value = script;
  }
  state.workspaceDirty = false;
  updateWorkspaceDirty();
}

function esc(value) {
  return String(value == null ? '' : value)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function fmtTime(value) {
  if (!value) return '-';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleString('zh-CN', {hour12: false});
}

function fmtShortTime(value) {
  if (!value) return '-';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '-';
  return d.toLocaleTimeString('zh-CN', {hour12: false});
}

function fmtDuration(ms) {
  const n = Number(ms || 0);
  if (n < 1000) return Math.round(n) + ' ms';
  return (n / 1000).toFixed(2) + ' s';
}

function fmtBytes(n) {
  n = Number(n || 0);
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(2) + ' MB';
}

function truncate(value, max) {
  const s = String(value == null ? '' : value);
  return s.length > max ? s.slice(0, max - 1) + '…' : s;
}

function isIPAddress(value) {
  const s = String(value || '').trim().replace(/^\[/, '').replace(/\]$/, '');
  if (!s) return false;
  if (s.includes(':')) return /^[0-9a-f:.]+$/i.test(s);
  const parts = s.split('.');
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

function originDomain(flow) {
  if (!state.settings.inferDomain) return '';
  if (!flow || !isIPAddress(flow.host)) return '';
  const tls = flow.tls || {};
  const clean = value => String(value || '').trim().replace(/\.$/, '');
  const names = [];
  const add = value => {
    const name = clean(value);
    if (!name || isIPAddress(name)) return;
    if (!names.some(existing => existing.toLowerCase() === name.toLowerCase())) names.push(name);
  };
  add(tls.originCommonName);
  if (Array.isArray(tls.originDnsNames)) tls.originDnsNames.forEach(add);
  const domainLike = name => /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i.test(name);
  return names.find(name => !name.includes('*') && domainLike(name)) ||
    names.find(domainLike) || names.find(name => !name.includes('*')) || names[0] || '';
}

function flowDomain(flow) {
  const inferred = originDomain(flow);
  const host = String((flow && flow.host) || '').trim().replace(/\.$/, '');
  return inferred || host || '未知主机';
}

function groupFlows(flows) {
  const groups = [];
  const byKey = new Map();
  (flows || []).forEach(flow => {
    const domain = flowDomain(flow);
    const key = 'g:' + domain.toLowerCase();
    let group = byKey.get(key);
    if (!group) {
      group = {
        key,
        domain,
        inferred: false,
        flows: [],
      };
      byKey.set(key, group);
      groups.push(group);
    }
    if (originDomain(flow)) group.inferred = true;
    group.flows.push(flow);
  });
  return groups;
}

function applySettings(data, options) {
  state.settings = Object.assign({inferDomain: true}, state.settings || {}, data || {});
  const toggle = $('inferDomainToggle');
  if (toggle) toggle.checked = !!state.settings.inferDomain;
  if (options && options.rerender) rerenderDomainViews();
}

async function loadSettings() {
  const data = await api('/api/settings');
  applySettings(data, {rerender: true});
}

function rerenderDomainViews() {
  if (state.view === 'overview') {
    $('recentFlowsBody').innerHTML = state.recentFlows.length
      ? state.recentFlows.map(f => flowRow(f, false)).join('')
      : '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。请确认 iPhone 网关已指向本容器 IP。</td></tr>';
  } else if (state.view === 'flows') {
    renderFlows();
  }
  if (state.detail) {
    $('drawerTitle').textContent = (state.detail.method || '') + ' ' + (originDomain(state.detail) || state.detail.host || '');
    renderDrawer();
  }
  if (state.view === 'rules' && state.selectedRuleId) renderRuleLogs();
}

function statusClass(status) {
  if (status >= 200 && status < 300) return 'ok';
  if (status >= 300 && status < 400) return 'redirect';
  if (status >= 400 && status < 500) return 'client';
  if (status >= 500) return 'server';
  return '';
}

function statusBadge(status) {
  if (!status) return '<span class="badge neutral">—</span>';
  const cls = statusClass(status);
  return `<span class="status-code ${cls}">${esc(status)}</span>`;
}

function methodBadge(method) {
  const m = String(method || '').toUpperCase();
  const kind = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'].includes(m) ? m.toLowerCase() : 'other';
  return `<span class="method-badge ${kind}">${esc(m || '—')}</span>`;
}

function flagsHtml(flow) {
  const parts = [];
  if (flow.shortCircuited) parts.push('<span class="badge purple">伪造</span>');
  if (flow.passthrough) parts.push('<span class="badge warn">透传</span>');
  if (flow.error) parts.push('<span class="badge bad">错误</span>');
  if (flow.ruleHits && flow.ruleHits.length && !flow.shortCircuited) {
    parts.push(`<span class="badge info">规则 ${flow.ruleHits.length}</span>`);
  }
  if (!parts.length) parts.push('<span class="muted">—</span>');
  return parts.join(' ');
}

function flowGroupRow(group, columnCount) {
  const expanded = !!state.flowGroupExpanded[group.key];
  const latest = group.flows[0] || {};
  const clients = new Set(group.flows.map(f => f.clientIp).filter(Boolean));
  const errorCount = group.flows.filter(f => f.error).length;
  const ruleCount = group.flows.filter(f => f.ruleHits && f.ruleHits.length).length;
  const passthroughCount = group.flows.filter(f => f.passthrough).length;
  const badges = [];
  if (errorCount) badges.push(`<span class="badge bad">错误 ${errorCount}</span>`);
  if (ruleCount) badges.push(`<span class="badge info">规则 ${ruleCount}</span>`);
  if (passthroughCount) badges.push(`<span class="badge warn">透传 ${passthroughCount}</span>`);
  const clientLabel = clients.size === 1
    ? [...clients][0]
    : (clients.size > 1 ? `${clients.size} 台设备` : '');
  const meta = [`最近 ${fmtShortTime(latest.timestamp)}`, clientLabel].filter(Boolean).join(' · ');
  return `<tr class="flow-group-row ${expanded ? 'expanded' : ''}" data-flow-group="${esc(group.key)}" tabindex="0" role="button" aria-expanded="${expanded}">
    <td colspan="${columnCount}">
      <div class="flow-group-content">
        <span class="flow-group-chevron" aria-hidden="true">${expanded ? '▾' : '▸'}</span>
        <span class="flow-group-domain">${esc(group.domain)}</span>
        <span class="flow-group-count">${group.flows.length}</span>
        ${group.inferred ? '<span class="badge neutral">证书推断</span>' : ''}
        ${badges.join(' ')}
        <span class="flow-group-meta">${esc(meta)}</span>
      </div>
    </td>
  </tr>`;
}

function flowRow(flow, includeRuleHits, grouped) {
  const path = (flow.path || '/') + (flow.url && flow.url.includes('?') && !flow.path.includes('?') ? '?' + flow.url.split('?')[1] : '');
  const inferred = originDomain(flow);
  const hostTitle = inferred || flow.host || '—';
  const hostOrigin = inferred ? `<div class="host-origin">${esc(flow.host || '')} · 证书推断</div>` : '';
  const hostCell = grouped
    ? `<td class="host-cell"><div class="path-name grouped-path">${esc(truncate(path, 140))}</div>${hostOrigin}</td>`
    : `<td class="host-cell"><div class="host-name ${inferred ? 'inferred' : ''}">${esc(hostTitle)}</div>${hostOrigin}<div class="path-name">${esc(truncate(path, 120))}</div></td>`;
  const ruleCell = includeRuleHits
    ? `<td>${flow.ruleHits && flow.ruleHits.length ? esc(flow.ruleHits.map(h => h.ruleName).join(', ')) : '<span class="muted">—</span>'}</td>`
    : '';
  return `<tr data-flow-id="${esc(flow.id)}" class="flow-row${grouped ? ' flow-child-row' : ''}">
    <td class="time-cell">${esc(fmtShortTime(flow.timestamp))}</td>
    <td class="mono">${esc(flow.clientIp || '—')}</td>
    <td>${methodBadge(flow.method)}</td>
    ${hostCell}
    <td>${statusBadge(flow.status)}</td>
    <td class="nowrap">${esc(fmtDuration(flow.durationMs))}</td>
    ${ruleCell}
    <td>${flagsHtml(flow)}</td>
  </tr>`;
}

function toast(message, kind) {
  const el = $('toast');
  el.textContent = message;
  el.className = 'toast ' + (kind || '');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add('hidden'), 3200);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制到剪贴板', 'good');
  } catch (err) {
    toast('复制失败: ' + err.message, 'bad');
  }
}

async function api(path, options) {
  const opts = Object.assign({credentials: 'same-origin'}, options || {});
  opts.headers = Object.assign({}, opts.headers || {});
  if (opts.body && typeof opts.body !== 'string') {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, opts);
  if (res.status === 401) {
    showLogin();
    throw new Error('登录已失效，请重新登录');
  }
  const text = await res.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch (_) { data = text; }
  }
  if (!res.ok) {
    const message = data && data.error ? data.error : (typeof data === 'string' && data ? data : `请求失败 (${res.status})`);
    throw new Error(message);
  }
  return data;
}

function showLogin() {
  state.authenticated = false;
  closeWebSocket();
  clearInterval(state.statusTimer);
  $('appView').classList.add('hidden');
  $('loginView').classList.remove('hidden');
  $('loginPassword').value = '';
  $('loginPassword').focus();
}

function showApp(session) {
  state.authenticated = true;
  $('loginView').classList.add('hidden');
  $('appView').classList.remove('hidden');
  $('currentUser').textContent = (session && session.user) || 'admin';
  loadSettings().catch(() => {});
  connectWebSocket();
  switchView(state.view);
  clearInterval(state.statusTimer);
  state.statusTimer = setInterval(() => {
    if (state.authenticated) loadStatus().catch(() => {});
  }, 15000);
}
function switchView(view) {
  if (!VIEW_META[view]) view = 'overview';
  state.view = view;
  $('pageTitle').textContent = VIEW_META[view][0];
  $('pageSubtitle').textContent = VIEW_META[view][1];
  document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === view));
  ['overview', 'flows', 'devices', 'rules'].forEach(name => {
    $('view-' + name).classList.toggle('hidden', name !== view);
  });
  if (view === 'overview') {
    Promise.all([loadStatus(), loadRecentFlows()]).catch(err => toast(err.message, 'error'));
  } else if (view === 'flows') {
    loadFlows().catch(err => toast(err.message, 'error'));
  } else if (view === 'devices') {
    loadDevices().catch(err => toast(err.message, 'error'));
  } else if (view === 'rules') {
    loadRules().catch(err => toast(err.message, 'error'));
  }
}

async function loadStatus() {
  const data = await api('/api/status');
  state.status = data;
  if (data.settings) applySettings(data.settings, {rerender: true});
  $('versionLabel').textContent = 'v' + (data.version || '0.1.0');
  $('statFlows').textContent = data.flowCount || 0;
  $('statDevices').textContent = data.deviceCount || 0;
  $('statRules').textContent = data.ruleCount || 0;
  $('statClients').textContent = data.wsClients || 0;
  const network = data.network || {};
  $('sidebarGateway').textContent = network.containerIp || '192.168.0.200';
  const nft = $('nftBadge');
  if (network.nftables) {
    nft.textContent = 'nftables 已启用';
    nft.className = 'badge good';
  } else {
    nft.textContent = 'nftables 未启用';
    nft.className = 'badge warn';
  }
  const intercept = Array.isArray(network.interceptClients) ? network.interceptClients.join(', ') : (network.interceptClients || '');
  $('networkInfo').innerHTML = infoItems([
    ['容器 IP', network.containerIp],
    ['容器网卡', network.lanIface],
    ['局域网段', network.lanSubnet],
    ['上游网关', network.gatewayIp],
    ['拦截客户端', intercept],
    ['HTTP / HTTPS 端口', (network.httpListen || '-') + ' / ' + (network.httpsListen || '-')],
  ]);
  const uptime = formatUptime(data.uptimeSeconds || 0);
  $('runtimeInfo').innerHTML = infoItems([
    ['运行时间', uptime],
    ['上游证书校验', '强制校验'],
    ['失败透传', network.passthroughOnFailure ? '开启' : '关闭'],
    ['严格网络初始化', network.strictNetworkSetup ? '开启' : '关闭'],
    ['最大请求体', fmtBytes(data.maxBodyBytes)],
    ['最大解压体', fmtBytes(data.maxDecompressed)],
    ['控制台账号', data.adminUser],
    ['Web 监听', network.webListen],
  ]);

  const certMode = data.certMode || 'rootca';
  const certBadge = $('certModeBadge');
  const certActions = $('certificateActions');
  if (certMode === 'rootca') {
    certBadge.textContent = 'Root CA 模式';
    certBadge.className = 'badge good';
    $('certModeDescription').textContent = '按 SNI 动态签发普通叶证书；iPhone 安装并完全信任 Root CA 后可正常解密普通 HTTPS。';
    $('certificateInfo').innerHTML = infoItems([
      ['证书模式', 'Root CA 动态签发'],
      ['CA 名称', data.caSubject || '-'],
      ['SHA-256 指纹', data.caFingerprint || '-'],
      ['生效时间', formatDateTime(data.caNotBefore)],
      ['到期时间', formatDateTime(data.caNotAfter)],
      ['上游证书校验', '强制校验'],
    ]);
    certActions.classList.toggle('hidden', !data.caFingerprint);
  } else {
    certBadge.textContent = '畸形叶证书';
    certBadge.className = 'badge warn';
    $('certModeDescription').textContent = '当前使用 CVE-2026-114015 畸形叶证书链，无需安装 Root CA；严格 TLS 客户端可能拒绝连接。';
    $('certificateInfo').innerHTML = infoItems([
      ['证书模式', '畸形叶证书链'],
      ['上游证书校验', '强制校验'],
      ['客户端兼容性', '部分 App 会提示 TLS / 安全连接失败'],
      ['建议', '切换 CERT_MODE=rootca 并安装 Root CA'],
    ]);
    certActions.classList.add('hidden');
  }
}

function infoItems(items) {
  return items.map(([label, value]) =>
    `<div><dt>${esc(label)}</dt><dd>${esc(value == null || value === '' ? '-' : value)}</dd></div>`
  ).join('');
}

function formatDateTime(value) {
  if (!value) return '-';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString('zh-CN', {
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', hour12: false,
  });
}

function formatUptime(seconds) {
  seconds = Math.max(0, Math.floor(Number(seconds) || 0));
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (d) return `${d}天 ${h}小时 ${m}分`;
  if (h) return `${h}小时 ${m}分`;
  if (m) return `${m}分 ${s}秒`;
  return `${s}秒`;
}

async function loadRecentFlows() {
  const data = await api('/api/flows?limit=12&offset=0');
  state.recentFlows = data.items || [];
  $('recentFlowsBody').innerHTML = state.recentFlows.length
    ? state.recentFlows.map(f => flowRow(f, false)).join('')
    : '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。请确认 iPhone 网关已指向本容器 IP。</td></tr>';
}

function flowFilterParams() {
  const params = new URLSearchParams();
  params.set('limit', String(state.flowLimit));
  params.set('offset', String(state.flowOffset));
  const values = {
    q: $('flowQuery').value.trim(),
    host: $('flowHost').value.trim(),
    client: $('flowClient').value.trim(),
    method: $('flowMethod').value,
    status: $('flowStatus').value,
  };
  Object.entries(values).forEach(([key, value]) => { if (value) params.set(key, value); });
  return params;
}

async function loadFlows() {
  if (state.loadingFlows) return;
  state.loadingFlows = true;
  try {
    const data = await api('/api/flows?' + flowFilterParams().toString());
    state.flows = data.items || [];
    state.flowTotal = data.total || 0;
    renderFlows();
  } finally {
    state.loadingFlows = false;
  }
}

function setFlowGrouping(enabled, persist) {
  state.flowGrouping = !!enabled;
  const toggle = $('flowGroupingToggle');
  if (toggle) toggle.checked = state.flowGrouping;
  if (persist) {
    try {
      localStorage.setItem(FLOW_GROUPING_STORAGE_KEY, state.flowGrouping ? '1' : '0');
    } catch (_) {}
  }
  renderFlows();
}

function setAllFlowGroupsExpanded(expanded) {
  if (!state.flowGrouping) return;
  groupFlows(state.flows).forEach(group => {
    state.flowGroupExpanded[group.key] = !!expanded;
  });
  renderFlows();
}

function toggleFlowGroup(key) {
  if (!state.flowGrouping) return;
  state.flowGroupExpanded[key] = !state.flowGroupExpanded[key];
  renderFlows();
}

function renderFlows() {
  const groupButtonsDisabled = !state.flowGrouping || !state.flows.length;
  $('flowGroupsExpandAll').disabled = groupButtonsDisabled;
  $('flowGroupsCollapseAll').disabled = groupButtonsDisabled;
  if (!state.flows.length) {
    $('flowsBody').innerHTML = '<tr><td colspan="8" class="empty-cell">没有符合筛选条件的请求</td></tr>';
    $('flowCountLabel').textContent = `共 ${state.flowTotal} 条记录`;
  } else if (!state.flowGrouping) {
    $('flowsBody').innerHTML = state.flows.map(f => flowRow(f, true)).join('');
    $('flowCountLabel').textContent = `共 ${state.flowTotal} 条记录 · 当前页 ${state.flows.length} 条`;
  } else {
    const groups = groupFlows(state.flows);
    $('flowsBody').innerHTML = groups.map(group => {
      const expanded = !!state.flowGroupExpanded[group.key];
      const rows = expanded ? group.flows.map(f => flowRow(f, true, true)).join('') : '';
      return flowGroupRow(group, 8) + rows;
    }).join('');
    $('flowCountLabel').textContent = `共 ${state.flowTotal} 条记录 · 当前页 ${groups.length} 个域名分组`;
  }
  const pages = Math.max(1, Math.ceil(state.flowTotal / state.flowLimit));
  const page = Math.floor(state.flowOffset / state.flowLimit) + 1;
  $('pageInfo').textContent = `第 ${page} / ${pages} 页`;
  $('prevPageButton').disabled = state.flowOffset <= 0;
  $('nextPageButton').disabled = state.flowOffset + state.flowLimit >= state.flowTotal;
}

function resetFlowFilters() {
  $('flowQuery').value = '';
  $('flowHost').value = '';
  $('flowClient').value = '';
  $('flowMethod').value = '';
  $('flowStatus').value = '';
  state.flowOffset = 0;
  loadFlows().catch(err => toast(err.message, 'error'));
}

async function clearFlows() {
  if (!confirm('确定清空全部请求记录吗？该操作不可恢复。')) return;
  try {
    await api('/api/flows', {method: 'DELETE'});
    state.flows = [];
    state.recentFlows = [];
    state.flowTotal = 0;
    state.flowOffset = 0;
    state.flowGroupExpanded = {};
    renderFlows();
    $('recentFlowsBody').innerHTML = '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。</td></tr>';
    await loadStatus();
    toast('请求记录已清空');
  } catch (err) {
    toast(err.message, 'error');
  }
}

async function loadDevices() {
  const data = await api('/api/devices');
  state.devices = data.items || [];
  $('devicesBody').innerHTML = state.devices.length
    ? state.devices.map(deviceRow).join('')
    : '<tr><td colspan="7" class="empty-cell">暂无客户端设备记录</td></tr>';
}

function deviceRow(device) {
  const hosts = (device.hosts || []).map(h => `<span class="badge neutral">${esc(h)}</span>`).join(' ');
  const uas = (device.userAgents || []).map(ua => `<span title="${esc(ua)}">${esc(truncate(ua, 48))}</span>`).join('<br>');
  return `<tr>
    <td class="mono"><strong>${esc(device.clientIp)}</strong></td>
    <td>${esc(device.requests || 0)}</td>
    <td>${device.errors ? `<span class="status-code server">${esc(device.errors)}</span>` : '0'}</td>
    <td>${esc(device.intercepted || 0)} / ${esc(device.passthrough || 0)}</td>
    <td class="time-cell">${esc(fmtTime(device.lastSeen))}</td>
    <td>${hosts || '<span class="muted">—</span>'}</td>
    <td class="mono">${uas || '<span class="muted">—</span>'}</td>
  </tr>`;
}

async function openFlow(id) {
  $('drawerOverlay').classList.remove('hidden');
  $('drawerTitle').textContent = '加载中…';
  $('drawerSubtitle').textContent = id;
  $('drawerContent').innerHTML = '<div class="muted">正在读取 Flow 详情…</div>';
  state.drawerTab = 'overview';
  updateDrawerTabs();
  try {
    state.detail = await api('/api/flows/' + encodeURIComponent(id));
    $('drawerTitle').textContent = (state.detail.method || '') + ' ' + (originDomain(state.detail) || state.detail.host || '');
    $('drawerSubtitle').textContent = state.detail.url || '';
    renderDrawer();
  } catch (err) {
    $('drawerTitle').textContent = '读取失败';
    $('drawerContent').innerHTML = `<div class="empty-cell">${esc(err.message)}</div>`;
  }
}

function closeDrawer() {
  $('drawerOverlay').classList.add('hidden');
  state.detail = null;
}

function updateDrawerTabs() {
  document.querySelectorAll('#drawerTabs .tab').forEach(el => {
    el.classList.toggle('active', el.dataset.tab === state.drawerTab);
  });
}

function renderDrawer() {
  const f = state.detail;
  if (!f) return;
  updateDrawerTabs();
  if (state.drawerTab === 'overview') {
    const tls = f.tls || {};
    const inferred = originDomain(f);
    const originDns = Array.isArray(tls.originDnsNames) ? tls.originDnsNames.join(', ') : '';
    $('drawerContent').innerHTML = `<dl class="detail-grid">
      ${detailRow('Flow ID', f.id)}
      ${detailRow('时间', fmtTime(f.timestamp))}
      ${detailRow('客户端', `${f.clientIp || '-'}${f.clientPort ? ':' + f.clientPort : ''}`)}
      ${detailRow('请求', `${f.method || '-'} ${f.url || ''}`)}
      ${detailRow('协议', f.protocol || f.scheme || '-')}
      ${detailRow('状态码', f.status || '-')}
      ${detailRow('耗时', fmtDuration(f.durationMs))}
      ${detailRow('结果', f.shortCircuited ? '脚本直接伪造响应' : (f.passthrough ? 'TLS 失败透传' : '透明代理拦截'))}
      ${detailRow('Host / SNI', tls.serverName || f.host || '-')}
      ${detailRow('证书推断域名', inferred || '-')}
      ${detailRow('上游证书 CN', tls.originCommonName || '-')}
      ${detailRow('上游证书 SAN', originDns || '-')}
      ${detailRow('错误', f.error || '-')}
    </dl>`;
    return;
  }
  if (state.drawerTab === 'request') {
    $('drawerContent').innerHTML = renderRequestTab(f);
    return;
  }
  if (state.drawerTab === 'response') {
    $('drawerContent').innerHTML = renderResponseTab(f);
    return;
  }
  $('drawerContent').innerHTML = renderTlsRulesTab(f);
}

function detailRow(label, value) {
  return `<dt>${esc(label)}</dt><dd>${esc(value == null || value === '' ? '-' : value)}</dd>`;
}

function headersTable(headers) {
  const entries = [];
  Object.keys(headers || {}).sort().forEach(key => {
    const values = Array.isArray(headers[key]) ? headers[key] : [headers[key]];
    values.forEach(value => entries.push([key, value]));
  });
  if (!entries.length) return '<div class="muted">无请求头</div>';
  return `<table class="header-table"><tbody>${entries.map(([k, v]) =>
    `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('')}</tbody></table>`;
}

function bodyMeta(size, truncated, kind) {
  return `<div class="body-meta">
    <span class="badge neutral">${esc(kind || 'Body')}</span>
    <span class="muted">${esc(fmtBytes(size))}</span>
    ${truncated ? '<span class="badge warn">已截断</span>' : ''}
    <button class="btn ghost small copy-body-button" type="button" data-copy-kind="${esc(kind || '')}">复制</button>
  </div>`;
}

function renderRequestTab(f) {
  const body = decodeBody(f.requestBody);
  return `<h3 class="section-title">请求头</h3>${headersTable(f.requestHeaders)}
    <h3 class="section-title">请求体</h3>
    ${bodyMeta(f.requestBodySize || 0, f.requestBodyTruncated, 'request')}
    <pre class="body-box">${esc(body.display)}</pre>`;
}

function renderResponseTab(f) {
  const body = decodeBody(f.responseBody);
  return `<h3 class="section-title">响应头</h3>${headersTable(f.responseHeaders)}
    <h3 class="section-title">响应体</h3>
    ${bodyMeta(f.responseBodySize || 0, f.responseBodyTruncated, 'response')}
    <pre class="body-box">${esc(body.display)}</pre>`;
}

function renderTlsRulesTab(f) {
  const tls = f.tls || {};
  const hits = f.ruleHits || [];
  const hitHtml = hits.length ? hits.map(hit => `<div class="rule-hit">
    <div class="rule-hit-head">
      <strong>${esc(hit.ruleName || hit.ruleId)}</strong>
      <span><span class="badge info">${esc(hit.phase)}</span> <span class="badge neutral">${esc(hit.action)}</span> <span class="muted">${esc(fmtDuration(hit.durationMs))}</span></span>
    </div>
    ${hit.error ? `<div class="badge bad" style="margin-top:8px">${esc(hit.error)}</div>` : ''}
    ${hit.logs && hit.logs.length ? `<pre class="rule-hit-logs">${esc(hit.logs.join('\n'))}</pre>` : ''}
  </div>`).join('') : '<div class="muted">没有规则命中</div>';
  const originDns = Array.isArray(tls.originDnsNames) ? tls.originDnsNames.join(', ') : '';
  return `<h3 class="section-title">TLS 信息</h3>
    <dl class="detail-grid">
      ${detailRow('SNI', tls.serverName)}
      ${detailRow('协议版本', tls.version)}
      ${detailRow('密码套件', tls.cipherSuite)}
      ${detailRow('ALPN', tls.alpn)}
      ${detailRow('上游证书数', tls.originCerts)}
      ${detailRow('上游证书 CN', tls.originCommonName)}
      ${detailRow('上游证书 SAN', originDns)}
      ${detailRow('上游校验', '已启用')}
    </dl>
    <h3 class="section-title">规则命中（${hits.length}）</h3>${hitHtml}`;
}

function base64ToBytes(value) {
  if (!value) return new Uint8Array(0);
  try {
    const raw = atob(value);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    return bytes;
  } catch (_) {
    return new Uint8Array(0);
  }
}

function decodeBody(value) {
  const bytes = base64ToBytes(value);
  if (!bytes.length) return {display: '(空)', bytes, text: ''};
  let text = '';
  let isText = true;
  try {
    text = new TextDecoder('utf-8', {fatal: true}).decode(bytes);
    if (text.includes('\u0000')) isText = false;
  } catch (_) {
    isText = false;
  }
  if (!isText) {
    const lines = [];
    for (let offset = 0; offset < bytes.length; offset += 16) {
      const chunk = bytes.slice(offset, offset + 16);
      const hex = Array.from(chunk).map(b => b.toString(16).padStart(2, '0')).join(' ');
      const ascii = Array.from(chunk).map(b => b >= 32 && b < 127 ? String.fromCharCode(b) : '.').join('');
      lines.push(offset.toString(16).padStart(8, '0') + '  ' + hex.padEnd(47, ' ') + '  ' + ascii);
    }
    return {display: lines.join('\n'), bytes, text: ''};
  }
  let pretty = text;
  const trimmed = text.trim();
  if ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try { pretty = JSON.stringify(JSON.parse(text), null, 2); } catch (_) {}
  }
  return {display: pretty, bytes, text};
}
function ruleMatchSummary(rule) {
  const m = rule.match || {};
  const parts = [];
  if (m.host) parts.push('host=' + m.host);
  if (m.hostRegex) parts.push('hostRegex=' + m.hostRegex);
  if (m.methods && m.methods.length) parts.push('methods=' + m.methods.join(','));
  if (m.pathRegex) parts.push('pathRegex=' + m.pathRegex);
  if (m.clientCidrs && m.clientCidrs.length) parts.push('clients=' + m.clientCidrs.join(','));
  return parts.length ? parts.join(' · ') : '匹配全部请求';
}

function updateRulesFolderVisibility() {
  const folder = $('rulesFolder');
  const button = $('rulesNavButton');
  folder.classList.toggle('hidden', !state.rulesFolderOpen);
  button.setAttribute('aria-expanded', state.rulesFolderOpen ? 'true' : 'false');
}

function ruleFileName(rule) {
  const name = String(rule && rule.name || '未命名规则').trim() || '未命名规则';
  return name.toLowerCase().endsWith('.js') ? name : name + '.js';
}

function selectedRule() {
  return state.rules.find(rule => rule.id === state.selectedRuleId) || null;
}

function renderRules(options) {
  options = options || {};
  updateRulesFolderVisibility();
  const folder = $('rulesFolder');
  if (state.loadingRules && !state.rules.length) {
    folder.innerHTML = '<div class="rules-folder-empty">加载中…</div>';
  } else if (!state.rules.length) {
    folder.innerHTML = '<div class="rules-folder-empty">暂无规则文件</div>';
  } else {
    folder.innerHTML = `<div class="rules-folder-label">
        <span class="folder-icon">▾</span>
        <span>rules/</span>
        <span class="folder-count">${state.rules.length}</span>
      </div>` + state.rules.map(rule => {
      const active = rule.id === state.selectedRuleId;
      const enabled = !!rule.enabled;
      return `<button class="rule-file ${active ? 'active' : ''} ${enabled ? '' : 'disabled'}" type="button" data-rule-id="${esc(rule.id)}" title="${esc(rule.name || '未命名规则')}" ${active ? 'aria-current="true"' : ''}>
        <span class="rule-file-icon">JS</span>
        <span class="rule-file-name">${esc(ruleFileName(rule))}</span>
        <span class="rule-file-state ${enabled ? 'enabled' : ''}" title="${enabled ? '已启用' : '已停用'}"></span>
      </button>`;
    }).join('');
  }

  const rule = selectedRule();
  const empty = $('rulesEmptyState');
  const workspace = $('rulesWorkspace');
  if (!rule) {
    empty.classList.remove('hidden');
    empty.innerHTML = `<div class="empty-cell">${state.loadingRules ? '正在加载规则…' : '还没有 JS 规则。点击“新建规则”开始编写。'}</div>`;
    workspace.classList.add('hidden');
    if (options.syncEditor !== false) syncWorkspaceEditor(null);
    updateWorkspaceDirty();
    renderRuleLogs();
    return;
  }

  empty.classList.add('hidden');
  workspace.classList.remove('hidden');
  $('ruleWorkspaceTitle').textContent = rule.name || '未命名规则';
  const enabled = !!rule.enabled;
  const badge = $('ruleWorkspaceEnabledBadge');
  badge.className = 'badge ' + (enabled ? 'good' : 'neutral');
  badge.textContent = enabled ? '已启用' : '已停用';
  $('ruleWorkspaceEnabled').checked = enabled;
  const timeoutLabel = rule.timeoutMs ? `${esc(rule.timeoutMs)} ms` : '默认超时';
  $('ruleWorkspaceMeta').innerHTML = `
    <span class="badge info">优先级 ${esc(rule.priority || 0)}</span>
    <span class="badge neutral">${timeoutLabel}</span>
    <span class="badge purple">${esc(ruleMatchSummary(rule))}</span>`;

  if (options.syncEditor !== false) syncWorkspaceEditor(rule);
  updateWorkspaceDirty();
  renderRuleLogs();
  if (state.view === 'rules') refreshCodeEditors();
}

function updateWorkspaceDirty() {
  const rule = selectedRule();
  const current = workspaceEditor ? workspaceEditor.getValue() : $('ruleWorkspaceScript').value;
  const dirty = !!rule && current !== (rule.script || '');
  state.workspaceDirty = dirty;
  const status = $('ruleEditorDirty');
  status.textContent = dirty ? '有未保存修改' : '已同步';
  status.className = 'pane-status ' + (dirty ? 'dirty' : 'muted');
  $('ruleWorkspaceSaveButton').disabled = !dirty || !current.trim();
  $('ruleWorkspaceEditButton').disabled = !rule;
  $('ruleWorkspaceDeleteButton').disabled = !rule;
}

function flowHasRuleHit(flow, ruleId) {
  return !!(flow && ruleId && Array.isArray(flow.ruleHits) &&
    flow.ruleHits.some(hit => hit.ruleId === ruleId));
}

function ruleLogEntries(ruleId) {
  const entries = [];
  (state.ruleLogs || []).forEach(flow => {
    (flow.ruleHits || []).forEach(hit => {
      if (hit.ruleId === ruleId) entries.push({flow, hit});
    });
  });
  return entries;
}

function ruleLogEntryHtml(entry) {
  const flow = entry.flow || {};
  const hit = entry.hit || {};
  const host = originDomain(flow) || flow.host || '—';
  const path = (flow.path || '/') + (flow.url && flow.url.includes('?') && !String(flow.path || '').includes('?') ? '?' + flow.url.split('?')[1] : '');
  const phase = hit.phase === 'response' ? '响应阶段' : '请求阶段';
  const action = hit.action || 'pass';
  const logs = Array.isArray(hit.logs) ? hit.logs : [];
  return `<article class="rule-log-entry ${hit.error ? 'has-error' : ''}" data-flow-id="${esc(flow.id || '')}" tabindex="0" role="button">
    <div class="rule-log-head">
      <div class="rule-log-request">
        ${methodBadge(flow.method)}
        <span class="rule-log-host">${esc(host)}</span>
        <span class="rule-log-path">${esc(truncate(path, 120))}</span>
      </div>
      <time class="rule-log-time">${esc(fmtShortTime(flow.timestamp))}</time>
    </div>
    <div class="rule-log-meta">
      <span class="badge info">${phase}</span>
      <span class="badge neutral">${esc(action)}</span>
      <span class="muted">${esc(fmtDuration(hit.durationMs))}</span>
      <span class="muted">${esc(flow.clientIp || '')}</span>
      <span class="muted">状态 ${esc(flow.status || '—')}</span>
    </div>
    ${hit.error ? `<div class="rule-log-error">${esc(hit.error)}</div>` : ''}
    ${logs.length ? `<pre class="rule-log-output">${esc(logs.join('\n'))}</pre>` : '<div class="rule-log-output muted">无 ctx.log 输出</div>'}
  </article>`;
}

function renderRuleLogs() {
  const summary = $('ruleLogsSummary');
  const list = $('ruleLogsList');
  const rule = selectedRule();
  if (!rule) {
    summary.textContent = '';
    list.innerHTML = '<div class="rule-logs-placeholder">选择规则文件后查看运行日志</div>';
    return;
  }
  if (state.loadingRuleLogs && state.ruleLogsRuleId === rule.id) {
    summary.textContent = '加载中…';
  } else if (state.ruleLogsError) {
    summary.textContent = '加载失败';
  } else {
    const entries = ruleLogEntries(rule.id);
    const suffix = state.ruleLogsTotal > state.ruleLogs.length ? ` · 共 ${state.ruleLogsTotal} 个请求` : '';
    summary.textContent = `${entries.length} 条命中${suffix}`;
  }
  if (state.ruleLogsError) {
    list.innerHTML = `<div class="rule-log-empty">日志加载失败：${esc(state.ruleLogsError)}</div>`;
    return;
  }
  const entries = ruleLogEntries(rule.id);
  if (!entries.length) {
    list.innerHTML = state.loadingRuleLogs
      ? '<div class="rule-log-empty">正在加载该规则的运行日志…</div>'
      : '<div class="rule-log-empty">还没有命中记录。规则执行后，ctx.log() 输出会显示在这里。</div>';
    return;
  }
  list.innerHTML = entries.map(ruleLogEntryHtml).join('');
}

async function loadRuleLogs(ruleId, options) {
  options = options || {};
  if (!ruleId) {
    state.ruleLogs = [];
    state.ruleLogsRuleId = null;
    state.ruleLogsError = '';
    state.loadingRuleLogs = false;
    renderRuleLogs();
    return;
  }
  if (!options.force && state.loadingRuleLogs && state.ruleLogsRuleId === ruleId) return;
  const token = ++state.ruleLogsRequestToken;
  if (state.ruleLogsRuleId !== ruleId) state.ruleLogs = [];
  state.ruleLogsRuleId = ruleId;
  state.ruleLogsError = '';
  state.loadingRuleLogs = true;
  renderRuleLogs();
  try {
    const data = await api('/api/flows?limit=200&offset=0&ruleId=' + encodeURIComponent(ruleId));
    if (token !== state.ruleLogsRequestToken || state.selectedRuleId !== ruleId) return;
    state.ruleLogs = data.items || [];
    state.ruleLogsTotal = Number(data.total) || 0;
  } catch (err) {
    if (token !== state.ruleLogsRequestToken || state.selectedRuleId !== ruleId) return;
    state.ruleLogsError = err.message || '未知错误';
  } finally {
    if (token === state.ruleLogsRequestToken && state.selectedRuleId === ruleId) {
      state.loadingRuleLogs = false;
      renderRuleLogs();
    }
  }
}

function selectRule(id) {
  if (!state.rules.some(rule => rule.id === id)) return;
  const changed = state.selectedRuleId !== id;
  state.selectedRuleId = id;
  if (changed) {
    state.workspaceDirty = false;
    state.ruleLogs = [];
    state.ruleLogsRuleId = null;
    state.ruleLogsTotal = 0;
    state.ruleLogsError = '';
    renderRules({syncEditor: true});
    loadRuleLogs(id, {force: true}).catch(() => {});
  } else {
    renderRules({syncEditor: false});
  }
  if (workspaceEditor) setTimeout(() => workspaceEditor.focus(), 0);
}

async function loadRules(options) {
  options = options || {};
  state.loadingRules = true;
  if (state.view === 'rules' && !state.rules.length) renderRules({syncEditor: false});
  try {
    const data = await api('/api/rules');
    state.rules = data.items || [];
    const previousId = state.selectedRuleId;
    if (!state.rules.some(rule => rule.id === state.selectedRuleId)) {
      state.selectedRuleId = state.rules.length ? state.rules[0].id : null;
    }
    const selectionChanged = previousId !== state.selectedRuleId;
    const shouldSync = options.syncEditor !== undefined
      ? options.syncEditor
      : (selectionChanged || !state.workspaceDirty);
    state.loadingRules = false;
    renderRules({syncEditor: shouldSync});
    if (!state.selectedRuleId) {
      state.ruleLogs = [];
      state.ruleLogsRuleId = null;
      state.ruleLogsTotal = 0;
      renderRuleLogs();
    } else if (selectionChanged || state.ruleLogsRuleId !== state.selectedRuleId || options.refreshLogs) {
      await loadRuleLogs(state.selectedRuleId, {force: true});
    }
  } finally {
    if (state.loadingRules) {
      state.loadingRules = false;
      renderRules({syncEditor: options.syncEditor !== false && !state.workspaceDirty});
    }
  }
}

function openRuleModal(rule) {
  state.editingRule = rule ? Object.assign({}, rule) : null;
  $('ruleModalTitle').textContent = rule ? '编辑规则' : '新建规则';
  $('ruleName').value = rule ? (rule.name || '') : '';
  $('rulePriority').value = rule ? (rule.priority || 100) : 100;
  $('ruleEnabled').checked = rule ? !!rule.enabled : true;
  $('ruleTimeout').value = rule ? (rule.timeoutMs || 0) : 0;
  const m = rule && rule.match ? rule.match : {};
  $('ruleHost').value = m.host || '';
  $('ruleHostRegex').value = m.hostRegex || '';
  $('ruleMethods').value = (m.methods || []).join(', ');
  $('rulePathRegex').value = m.pathRegex || '';
  $('ruleClients').value = (m.clientCidrs || []).join(', ');
  setEditorValue(modalEditor, $('ruleScript'), rule ? (rule.script || '') : RULE_TEMPLATES.header);
  $('ruleTemplate').value = '';
  $('testStatus').textContent = '';
  $('testResult').classList.add('hidden');
  $('testResult').textContent = '';
  $('ruleModal').classList.remove('hidden');
  if (modalEditor) modalEditor.refresh();
  $('ruleName').focus();
}

function closeRuleModal() {
  $('ruleModal').classList.add('hidden');
  state.editingRule = null;
}

function splitList(value) {
  return String(value || '').split(',').map(v => v.trim()).filter(Boolean);
}

function parseHeaderLines(text) {
  const out = {};
  String(text || '').split(/\r?\n/).forEach(line => {
    const index = line.indexOf(':');
    if (index <= 0) return;
    const key = line.slice(0, index).trim();
    const value = line.slice(index + 1).trim();
    if (key) out[key] = value;
  });
  return out;
}

function ruleFromForm() {
  const base = state.editingRule || {};
  const script = modalEditor ? modalEditor.getValue() : $('ruleScript').value;
  return {
    id: base.id || '',
    name: $('ruleName').value.trim(),
    enabled: $('ruleEnabled').checked,
    priority: parseInt($('rulePriority').value, 10) || 100,
    timeoutMs: Math.max(0, parseInt($('ruleTimeout').value, 10) || 0),
    match: {
      host: $('ruleHost').value.trim(),
      hostRegex: $('ruleHostRegex').value.trim(),
      methods: splitList($('ruleMethods').value).map(v => v.toUpperCase()),
      pathRegex: $('rulePathRegex').value.trim(),
      clientCidrs: splitList($('ruleClients').value),
    },
    script,
  };
}

async function saveRule(event) {
  event.preventDefault();
  const rule = ruleFromForm();
  if (!rule.name) { toast('请填写规则名称', 'error'); return; }
  if (!rule.script.trim()) { toast('脚本不能为空', 'error'); return; }
  $('ruleSaveButton').disabled = true;
  try {
    let saved;
    if (state.editingRule && state.editingRule.id) {
      saved = await api('/api/rules/' + encodeURIComponent(state.editingRule.id), {method: 'PUT', body: rule});
      toast('规则已更新');
    } else {
      saved = await api('/api/rules', {method: 'POST', body: rule});
      toast('规则已创建');
    }
    if (saved && saved.id) state.selectedRuleId = saved.id;
    state.rulesFolderOpen = true;
    state.workspaceDirty = false;
    closeRuleModal();
    await Promise.all([loadRules({syncEditor: true}), loadStatus()]);
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    $('ruleSaveButton').disabled = false;
  }
}

async function saveWorkspaceRule() {
  const rule = selectedRule();
  if (!rule) return;
  const script = workspaceEditor ? workspaceEditor.getValue() : $('ruleWorkspaceScript').value;
  if (!script.trim()) { toast('脚本不能为空', 'error'); return; }
  const updated = Object.assign({}, rule, {script: script});
  $('ruleWorkspaceSaveButton').disabled = true;
  try {
    const saved = await api('/api/rules/' + encodeURIComponent(rule.id), {method: 'PUT', body: updated});
    const index = state.rules.findIndex(item => item.id === rule.id);
    if (index >= 0) state.rules[index] = saved || updated;
    state.workspaceDirty = false;
    renderRules({syncEditor: true});
    toast('脚本已保存');
  } catch (err) {
    toast(err.message, 'error');
    updateWorkspaceDirty();
  }
}

async function toggleRule(id, enabled) {
  const rule = state.rules.find(item => item.id === id);
  if (!rule) return;
  const updated = Object.assign({}, rule, {enabled: enabled});
  try {
    const saved = await api('/api/rules/' + encodeURIComponent(id), {method: 'PUT', body: updated});
    const index = state.rules.findIndex(item => item.id === id);
    if (index >= 0) state.rules[index] = saved || updated;
    renderRules({syncEditor: !state.workspaceDirty});
    toast(enabled ? '规则已启用' : '规则已停用');
  } catch (err) {
    renderRules({syncEditor: !state.workspaceDirty});
    toast(err.message, 'error');
  }
}

async function deleteRule(id) {
  const rule = state.rules.find(item => item.id === id);
  if (!rule || !confirm(`确定删除规则“${rule.name}”吗？`)) return;
  try {
    await api('/api/rules/' + encodeURIComponent(id), {method: 'DELETE'});
    if (state.selectedRuleId === id) {
      state.selectedRuleId = null;
      state.workspaceDirty = false;
      state.ruleLogs = [];
      state.ruleLogsRuleId = null;
      state.ruleLogsTotal = 0;
    }
    await Promise.all([loadRules({syncEditor: true, refreshLogs: true}), loadStatus()]);
    toast('规则已删除');
  } catch (err) {
    toast(err.message, 'error');
  }
}

function setTestResult(result) {
  const preview = Object.assign({}, result);
  if (result.requestBody) preview.requestBody = decodeBody(result.requestBody).display;
  if (result.responseBody) preview.responseBody = decodeBody(result.responseBody).display;
  $('testResult').textContent = JSON.stringify(preview, null, 2);
  $('testResult').classList.remove('hidden');
}

async function runRuleTest() {
  const rule = ruleFromForm();
  const phase = $('testPhase').value;
  const hostInput = $('testHost').value.trim();
  const pathInput = $('testPath').value.trim() || '/';
  const urlInput = $('testUrl').value.trim();
  let url = urlInput;
  let host = hostInput;
  let path = pathInput;
  let query = '';
  if (url) {
    try {
      const parsed = new URL(url);
      if (!host) host = parsed.hostname;
      if (!path) path = parsed.pathname;
      query = parsed.search.replace(/^\?/, '');
    } catch (_) {}
  }
  if (!url) url = 'https://' + (host || 'example.com') + (path.startsWith('/') ? path : '/' + path);
  const method = ($('testMethod').value.trim() || 'GET').toUpperCase();
  const payload = {
    rule,
    phase,
    request: {
      method,
      url,
      scheme: url.startsWith('http://') ? 'http' : 'https',
      host,
      port: url.startsWith('http://') ? 80 : 443,
      path,
      query,
      clientIp: $('testClientIp').value.trim(),
      headers: parseHeaderLines($('testRequestHeaders').value),
      body: $('testRequestBody').value,
    },
    response: {
      status: parseInt($('testResponseStatus').value, 10) || 200,
      headers: parseHeaderLines($('testResponseHeaders').value),
      body: $('testResponseBody').value,
    },
  };
  $('testStatus').textContent = '运行中…';
  $('testResult').classList.add('hidden');
  try {
    const result = await api('/api/rules/test', {method: 'POST', body: payload});
    $('testStatus').textContent = result.error ? '执行完成（有错误）' : (result.matched ? '执行完成' : '未匹配条件');
    setTestResult(result);
  } catch (err) {
    $('testStatus').textContent = '测试失败';
    $('testResult').textContent = err.message;
    $('testResult').classList.remove('hidden');
  }
}
function setWSBadge(connected, text) {
  const badge = $('wsBadge');
  badge.className = 'badge ' + (connected ? 'good' : 'warn');
  badge.innerHTML = `<span class="dot"></span>${esc(text || (connected ? '实时已连接' : '实时重连中'))}`;
}

function closeWebSocket() {
  if (state.reconnectTimer) {
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;
  }
  if (state.ws) {
    const ws = state.ws;
    state.ws = null;
    try { ws.close(); } catch (_) {}
  }
}

function connectWebSocket() {
  closeWebSocket();
  if (!state.authenticated) return;
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const ws = new WebSocket(`${protocol}//${location.host}/api/events`);
  state.ws = ws;
  ws.onopen = () => setWSBadge(true, '实时已连接');
  ws.onmessage = (event) => {
    try {
      const message = JSON.parse(event.data);
      handleRealtimeEvent(message.type, message.data);
    } catch (_) {}
  };
  ws.onerror = () => setWSBadge(false, '连接异常');
  ws.onclose = () => {
    if (state.ws !== ws) return;
    state.ws = null;
    setWSBadge(false, '实时重连中');
    if (state.authenticated) {
      state.reconnectTimer = setTimeout(connectWebSocket, 3000);
    }
  };
}

let statusRefreshTimer = null;
let flowsRefreshTimer = null;
let ruleLogsRefreshTimer = null;

function scheduleStatusRefresh() {
  clearTimeout(statusRefreshTimer);
  statusRefreshTimer = setTimeout(() => {
    if (state.authenticated) loadStatus().catch(() => {});
  }, 700);
}

function scheduleFlowsRefresh() {
  clearTimeout(flowsRefreshTimer);
  flowsRefreshTimer = setTimeout(() => {
    if (state.authenticated && state.view === 'flows') {
      loadFlows().catch(() => {});
    }
  }, 350);
}

function scheduleRuleLogsRefresh() {
  clearTimeout(ruleLogsRefreshTimer);
  ruleLogsRefreshTimer = setTimeout(() => {
    if (state.authenticated && state.view === 'rules' && state.selectedRuleId) {
      loadRuleLogs(state.selectedRuleId, {force: true}).catch(() => {});
    }
  }, 500);
}

function handleRealtimeEvent(type, data) {
  if (type === 'settings_changed' && data) {
    applySettings(data, {rerender: true});
    return;
  }
  if (type === 'flow' && data) {
    state.recentFlows.unshift(data);
    if (state.recentFlows.length > 12) state.recentFlows.pop();
    if (state.view === 'overview') {
      $('recentFlowsBody').innerHTML = state.recentFlows.length
        ? state.recentFlows.map(f => flowRow(f, false)).join('')
        : '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。</td></tr>';
    }
    if (state.view === 'flows') {
      scheduleFlowsRefresh();
    }
    if (state.view === 'rules' && state.selectedRuleId && flowHasRuleHit(data, state.selectedRuleId)) {
      scheduleRuleLogsRefresh();
    }
    scheduleStatusRefresh();
    return;
  }
  if (type === 'flows_cleared') {
    state.flows = [];
    state.recentFlows = [];
    state.flowTotal = 0;
    state.flowOffset = 0;
    state.flowGroupExpanded = {};
    if (state.view === 'flows') renderFlows();
    if (state.view === 'overview') {
      $('recentFlowsBody').innerHTML = '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。</td></tr>';
    }
    if (state.selectedRuleId) {
      state.ruleLogs = [];
      state.ruleLogsTotal = 0;
      state.ruleLogsError = '';
      renderRuleLogs();
    }
    scheduleStatusRefresh();
    return;
  }
  if (type === 'rules_changed') {
    if (state.view === 'rules') {
      loadRules({syncEditor: !state.workspaceDirty}).catch(() => {});
    }
    scheduleStatusRefresh();
  }
}

function bindEvents() {
  $('loginForm').addEventListener('submit', async (event) => {
    event.preventDefault();
    const error = $('loginError');
    error.classList.add('hidden');
    $('loginButton').disabled = true;
    $('loginButton').textContent = '登录中…';
    try {
      const session = await api('/api/login', {
        method: 'POST',
        body: {username: $('loginUser').value.trim(), password: $('loginPassword').value},
      });
      showApp(session);
    } catch (err) {
      error.textContent = err.message;
      error.classList.remove('hidden');
    } finally {
      $('loginButton').disabled = false;
      $('loginButton').textContent = '登录控制台';
    }
  });

  $('logoutButton').addEventListener('click', async () => {
    try { await api('/api/logout', {method: 'POST'}); } catch (_) {}
    showLogin();
  });

  $('inferDomainToggle').addEventListener('change', async (event) => {
    const toggle = event.target;
    const next = toggle.checked;
    toggle.disabled = true;
    try {
      const data = await api('/api/settings', {method: 'PUT', body: {inferDomain: next}});
      applySettings(data, {rerender: true});
      toast(next ? '已开启推断域名' : '已关闭推断域名');
    } catch (err) {
      toggle.checked = !next;
      toast(err.message, 'error');
    } finally {
      toggle.disabled = false;
    }
  });

  $('rulesNavButton').addEventListener('click', () => {
    const alreadyViewingRules = state.view === 'rules';
    state.rulesFolderOpen = alreadyViewingRules ? !state.rulesFolderOpen : true;
    switchView('rules');
    updateRulesFolderVisibility();
  });
  document.querySelectorAll('.nav-item:not(#rulesNavButton)').forEach(button => {
    button.addEventListener('click', () => switchView(button.dataset.view));
  });
  document.querySelectorAll('[data-go-view]').forEach(button => {
    button.addEventListener('click', () => switchView(button.dataset.goView));
  });

  $('refreshButton').addEventListener('click', () => {
    const jobs = [loadStatus()];
    if (state.view === 'overview') jobs.push(loadRecentFlows());
    if (state.view === 'flows') jobs.push(loadFlows());
    if (state.view === 'devices') jobs.push(loadDevices());
    if (state.view === 'rules') jobs.push(loadRules({refreshLogs: true}));
    Promise.all(jobs).then(() => toast('已刷新')).catch(err => toast(err.message, 'error'));
  });

  $('flowFilterForm').addEventListener('submit', (event) => {
    event.preventDefault();
    state.flowOffset = 0;
    loadFlows().catch(err => toast(err.message, 'error'));
  });
  $('flowResetButton').addEventListener('click', resetFlowFilters);
  $('clearFlowsButton').addEventListener('click', clearFlows);
  const flowGroupingToggle = $('flowGroupingToggle');
  let flowGroupingEnabled = true;
  try {
    const savedGrouping = localStorage.getItem(FLOW_GROUPING_STORAGE_KEY);
    flowGroupingEnabled = savedGrouping !== '0' && savedGrouping !== 'false';
  } catch (_) {}
  state.flowGrouping = flowGroupingEnabled;
  flowGroupingToggle.checked = flowGroupingEnabled;
  flowGroupingToggle.addEventListener('change', (event) => {
    setFlowGrouping(event.target.checked, true);
    toast(event.target.checked ? '已开启域名分组' : '已关闭域名分组');
  });
  $('flowGroupsExpandAll').addEventListener('click', () => setAllFlowGroupsExpanded(true));
  $('flowGroupsCollapseAll').addEventListener('click', () => setAllFlowGroupsExpanded(false));
  $('prevPageButton').addEventListener('click', () => {
    state.flowOffset = Math.max(0, state.flowOffset - state.flowLimit);
    loadFlows().catch(err => toast(err.message, 'error'));
  });
  $('nextPageButton').addEventListener('click', () => {
    if (state.flowOffset + state.flowLimit < state.flowTotal) {
      state.flowOffset += state.flowLimit;
      loadFlows().catch(err => toast(err.message, 'error'));
    }
  });

  const openFlowFromEvent = (event) => {
    const row = event.target.closest('tr[data-flow-id]');
    if (row) openFlow(row.dataset.flowId);
  };
  const toggleFlowGroupFromEvent = (event) => {
    const groupRow = event.target.closest('tr[data-flow-group]');
    if (!groupRow) return false;
    toggleFlowGroup(groupRow.dataset.flowGroup);
    return true;
  };
  $('recentFlowsBody').addEventListener('click', openFlowFromEvent);
  $('flowsBody').addEventListener('click', (event) => {
    if (!toggleFlowGroupFromEvent(event)) openFlowFromEvent(event);
  });
  $('flowsBody').addEventListener('keydown', (event) => {
    if (event.key !== 'Enter' && event.key !== ' ') return;
    if (toggleFlowGroupFromEvent(event)) event.preventDefault();
  });

  $('drawerClose').addEventListener('click', closeDrawer);
  $('drawerOverlay').addEventListener('click', (event) => {
    if (event.target === $('drawerOverlay')) closeDrawer();
  });
  $('drawerTabs').addEventListener('click', (event) => {
    const tab = event.target.closest('.tab');
    if (!tab || !state.detail) return;
    state.drawerTab = tab.dataset.tab;
    renderDrawer();
  });
  $('drawerContent').addEventListener('click', (event) => {
    const button = event.target.closest('.copy-body-button');
    if (!button || !state.detail) return;
    const kind = button.dataset.copyKind;
    const raw = kind === 'request' ? state.detail.requestBody : state.detail.responseBody;
    const decoded = decodeBody(raw);
    copyText(decoded.text || decoded.display);
  });

  $('newRuleButton').addEventListener('click', () => openRuleModal(null));
  $('ruleModalClose').addEventListener('click', closeRuleModal);
  $('ruleCancelButton').addEventListener('click', closeRuleModal);
  $('ruleModal').addEventListener('click', (event) => {
    if (event.target === $('ruleModal')) closeRuleModal();
  });
  $('ruleTemplate').addEventListener('change', () => {
    const key = $('ruleTemplate').value;
    if (!key) return;
    if (RULE_TEMPLATES[key]) {
      setEditorValue(modalEditor, $('ruleScript'), RULE_TEMPLATES[key]);
      return;
    }
    const url = RULE_TEMPLATE_URLS[key];
    if (!url) return;
    fetch(url, {cache: 'no-store'})
      .then(response => {
        if (!response.ok) throw new Error('模板加载失败: HTTP ' + response.status);
        return response.text();
      })
      .then(text => {
        if ($('ruleTemplate').value === key) {
          setEditorValue(modalEditor, $('ruleScript'), text);
        }
      })
      .catch(err => toast(err.message || '模板加载失败', 'error'));
  });
  $('ruleForm').addEventListener('submit', saveRule);
  $('runRuleTestButton').addEventListener('click', runRuleTest);

  $('rulesFolder').addEventListener('click', (event) => {
    const button = event.target.closest('.rule-file[data-rule-id]');
    if (button) selectRule(button.dataset.ruleId);
  });
  $('ruleWorkspaceEnabled').addEventListener('change', (event) => {
    if (state.selectedRuleId) toggleRule(state.selectedRuleId, event.target.checked);
  });
  $('ruleWorkspaceSaveButton').addEventListener('click', saveWorkspaceRule);
  $('ruleWorkspaceEditButton').addEventListener('click', () => {
    const rule = selectedRule();
    if (!rule) return;
    const draft = Object.assign({}, rule, {
      script: workspaceEditor ? workspaceEditor.getValue() : $('ruleWorkspaceScript').value,
    });
    openRuleModal(draft);
  });
  $('ruleWorkspaceDeleteButton').addEventListener('click', () => {
    if (state.selectedRuleId) deleteRule(state.selectedRuleId);
  });
  $('ruleLogsRefreshButton').addEventListener('click', () => {
    if (state.selectedRuleId) loadRuleLogs(state.selectedRuleId, {force: true}).catch(err => toast(err.message, 'error'));
  });
  const openFlowFromRuleLog = (event) => {
    if (event.type === 'keydown' && event.key !== 'Enter' && event.key !== ' ') return;
    const entry = event.target.closest('.rule-log-entry[data-flow-id]');
    if (!entry || !entry.dataset.flowId) return;
    if (event.type === 'keydown') event.preventDefault();
    openFlow(entry.dataset.flowId);
  };
  $('ruleLogsList').addEventListener('click', openFlowFromRuleLog);
  $('ruleLogsList').addEventListener('keydown', openFlowFromRuleLog);

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (!$('ruleModal').classList.contains('hidden')) closeRuleModal();
    else if (!$('drawerOverlay').classList.contains('hidden')) closeDrawer();
  });
}

async function init() {
  initTheme();
  initCodeEditors();
  bindEvents();
  try {
    const session = await api('/api/session');
    if (session && session.authenticated) showApp(session);
    else showLogin();
  } catch (_) {
    showLogin();
  }
}

document.addEventListener('DOMContentLoaded', init);
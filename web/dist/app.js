'use strict';

const $ = (id) => document.getElementById(id);
const state = {
  authenticated: false,
  view: 'overview',
  flows: [],
  flowTotal: 0,
  flowLimit: 50,
  flowOffset: 0,
  recentFlows: [],
  devices: [],
  rules: [],
  status: null,
  detail: null,
  drawerTab: 'overview',
  editingRule: null,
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

function flowRow(flow, includeRuleHits) {
  const path = (flow.path || '/') + (flow.url && flow.url.includes('?') && !flow.path.includes('?') ? '?' + flow.url.split('?')[1] : '');
  const inferred = originDomain(flow);
  const hostTitle = inferred || flow.host || '—';
  const hostOrigin = inferred ? `<div class="host-origin">${esc(flow.host || '')} · 证书推断</div>` : '';
  const ruleCell = includeRuleHits
    ? `<td>${flow.ruleHits && flow.ruleHits.length ? esc(flow.ruleHits.map(h => h.ruleName).join(', ')) : '<span class="muted">—</span>'}</td>`
    : '';
  return `<tr data-flow-id="${esc(flow.id)}" class="flow-row">
    <td class="time-cell">${esc(fmtShortTime(flow.timestamp))}</td>
    <td class="mono">${esc(flow.clientIp || '—')}</td>
    <td>${methodBadge(flow.method)}</td>
    <td class="host-cell"><div class="host-name ${inferred ? 'inferred' : ''}">${esc(hostTitle)}</div>${hostOrigin}<div class="path-name">${esc(truncate(path, 120))}</div></td>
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
}

function infoItems(items) {
  return items.map(([label, value]) =>
    `<div><dt>${esc(label)}</dt><dd>${esc(value == null || value === '' ? '-' : value)}</dd></div>`
  ).join('');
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

function renderFlows() {
  $('flowsBody').innerHTML = state.flows.length
    ? state.flows.map(f => flowRow(f, true)).join('')
    : '<tr><td colspan="8" class="empty-cell">没有符合筛选条件的请求</td></tr>';
  $('flowCountLabel').textContent = `共 ${state.flowTotal} 条记录`;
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

async function loadRules() {
  const data = await api('/api/rules');
  state.rules = data.items || [];
  renderRules();
}

function renderRules() {
  const list = $('rulesList');
  if (!state.rules.length) {
    list.innerHTML = '<div class="panel"><div class="empty-cell">还没有 JS 规则。点击“新建规则”开始编写。</div></div>';
    return;
  }
  list.innerHTML = state.rules.map(rule => {
    const enabled = !!rule.enabled;
    return `<article class="rule-card ${enabled ? '' : 'disabled'}" data-rule-id="${esc(rule.id)}">
      <div class="rule-card-head">
        <div>
          <div class="rule-title-line">
            <strong>${esc(rule.name || '未命名规则')}</strong>
            <span class="badge ${enabled ? 'good' : 'neutral'}">${enabled ? '已启用' : '已停用'}</span>
            <span class="badge info">优先级 ${esc(rule.priority)}</span>
            <span class="badge neutral">${esc(rule.timeoutMs || 0)} ms</span>
          </div>
          <div class="rule-meta"><span class="badge purple">${esc(ruleMatchSummary(rule))}</span></div>
        </div>
        <div class="rule-actions">
          <label class="switch" title="启用 / 停用">
            <input type="checkbox" data-rule-toggle="${esc(rule.id)}" ${enabled ? 'checked' : ''}>
            <span></span>
          </label>
          <button class="btn ghost small" data-rule-action="edit" data-rule-id="${esc(rule.id)}">编辑</button>
          <button class="btn danger small" data-rule-action="delete" data-rule-id="${esc(rule.id)}">删除</button>
        </div>
      </div>
      <pre class="rule-script-preview">${esc(rule.script || '')}</pre>
    </article>`;
  }).join('');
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
  $('ruleScript').value = rule ? (rule.script || '') : RULE_TEMPLATES.header;
  $('ruleTemplate').value = '';
  $('testStatus').textContent = '';
  $('testResult').classList.add('hidden');
  $('testResult').textContent = '';
  $('ruleModal').classList.remove('hidden');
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
    script: $('ruleScript').value,
  };
}

async function saveRule(event) {
  event.preventDefault();
  const rule = ruleFromForm();
  if (!rule.name) { toast('请填写规则名称', 'error'); return; }
  if (!rule.script.trim()) { toast('脚本不能为空', 'error'); return; }
  $('ruleSaveButton').disabled = true;
  try {
    if (state.editingRule && state.editingRule.id) {
      await api('/api/rules/' + encodeURIComponent(state.editingRule.id), {method: 'PUT', body: rule});
      toast('规则已更新');
    } else {
      await api('/api/rules', {method: 'POST', body: rule});
      toast('规则已创建');
    }
    closeRuleModal();
    await Promise.all([loadRules(), loadStatus()]);
  } catch (err) {
    toast(err.message, 'error');
  } finally {
    $('ruleSaveButton').disabled = false;
  }
}

async function toggleRule(id, enabled) {
  const rule = state.rules.find(item => item.id === id);
  if (!rule) return;
  const updated = Object.assign({}, rule, {enabled: enabled});
  try {
    await api('/api/rules/' + encodeURIComponent(id), {method: 'PUT', body: updated});
    rule.enabled = enabled;
    renderRules();
    toast(enabled ? '规则已启用' : '规则已停用');
  } catch (err) {
    renderRules();
    toast(err.message, 'error');
  }
}

async function deleteRule(id) {
  const rule = state.rules.find(item => item.id === id);
  if (!rule || !confirm(`确定删除规则“${rule.name}”吗？`)) return;
  try {
    await api('/api/rules/' + encodeURIComponent(id), {method: 'DELETE'});
    await Promise.all([loadRules(), loadStatus()]);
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

function handleRealtimeEvent(type, data) {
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
    scheduleStatusRefresh();
    return;
  }
  if (type === 'flows_cleared') {
    state.flows = [];
    state.recentFlows = [];
    state.flowTotal = 0;
    state.flowOffset = 0;
    if (state.view === 'flows') renderFlows();
    if (state.view === 'overview') {
      $('recentFlowsBody').innerHTML = '<tr><td colspan="7" class="empty-cell">还没有捕获到请求。</td></tr>';
    }
    scheduleStatusRefresh();
    return;
  }
  if (type === 'rules_changed') {
    if (state.view === 'rules') loadRules().catch(() => {});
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

  document.querySelectorAll('.nav-item').forEach(button => {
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
    if (state.view === 'rules') jobs.push(loadRules());
    Promise.all(jobs).then(() => toast('已刷新')).catch(err => toast(err.message, 'error'));
  });

  $('flowFilterForm').addEventListener('submit', (event) => {
    event.preventDefault();
    state.flowOffset = 0;
    loadFlows().catch(err => toast(err.message, 'error'));
  });
  $('flowResetButton').addEventListener('click', resetFlowFilters);
  $('clearFlowsButton').addEventListener('click', clearFlows);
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
  $('recentFlowsBody').addEventListener('click', openFlowFromEvent);
  $('flowsBody').addEventListener('click', openFlowFromEvent);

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
    if (key && RULE_TEMPLATES[key]) $('ruleScript').value = RULE_TEMPLATES[key];
  });
  $('ruleForm').addEventListener('submit', saveRule);
  $('runRuleTestButton').addEventListener('click', runRuleTest);
  $('rulesList').addEventListener('click', (event) => {
    const button = event.target.closest('[data-rule-action]');
    if (!button) return;
    const id = button.dataset.ruleId;
    const rule = state.rules.find(item => item.id === id);
    if (button.dataset.ruleAction === 'edit' && rule) openRuleModal(rule);
    if (button.dataset.ruleAction === 'delete') deleteRule(id);
  });
  $('rulesList').addEventListener('change', (event) => {
    const input = event.target.closest('[data-rule-toggle]');
    if (input) toggleRule(input.dataset.ruleToggle, input.checked);
  });

  document.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    if (!$('ruleModal').classList.contains('hidden')) closeRuleModal();
    else if (!$('drawerOverlay').classList.contains('hidden')) closeDrawer();
  });
}

async function init() {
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
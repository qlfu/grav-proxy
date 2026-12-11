import {
  classifyConnectivityResult,
  deriveNetMode,
  describeSourceItem,
  hasRemoteSource,
  isDirectEndpointInput,
  isMultiNodeSource,
  resolveNetModeRequest,
  splitSources
} from './sources.js';

const app = () => window.go && window.go.main && window.go.main.App;
const rt = () => window.runtime;

const NET_MODE_DESC = {
  off: 'Браузеры и Windows не изменяются — работают только патчи AI-приложений',
  pac: 'Локальный PAC без прав админа (AI-сервисы и GitHub в браузере, без конфликта с внешним VPN)',
  vpn: 'Виртуальный адаптер Wintun для всех приложений (браузеры, YouTube, Discord, игры) · права UAC запросятся автоматически'
};

const state = {
  mode: 'vless',
  theme: 'auto',
  sdUrl: 'smartdns://auto',
  netMode: 'pac',
  savedNonVpnNetMode: 'pac',
  pacMode: 'browser',
  pacPort: 28081,
  vpnMode: 'ru-blocked',
  isAdmin: false,
  claudeScheme: 'bearer',
  busy: false,
  availUpdate: null,
  installed: false,
  pacRunning: false,
  paused: false,
  savedSubUrl: '',
  savedEndpointUrl: '',
  selectedNodeRaw: '',
  pinnedNode: false,
  nodes: [],
  nodesSource: '',
  initialized: false
};

const MAX_LOG_LINES = 400;
let logLines = [];
let logFlushScheduled = false;
let nodeListReqId = 0;
let agPreviewTimer = null;
const themeMediaQuery = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
let themeMediaListenerAttached = false;

const $ = (id) => document.getElementById(id);

function flushLog() {
  logFlushScheduled = false;
  const pre = $('txt-log');
  if (!pre) return;
  pre.textContent = logLines.join('\n');
  pre.scrollTop = pre.scrollHeight;
}

function appendLog(line) {
  const text = String(line || '');
  logLines.push(text);
  if (logLines.length > MAX_LOG_LINES) {
    logLines.splice(0, logLines.length - MAX_LOG_LINES);
  }
  if (!logFlushScheduled) {
    logFlushScheduled = true;
    requestAnimationFrame(flushLog);
  }
  const clean = text.trim();
  if (clean) $('txt-last-log').textContent = clean;
}

function clearLog() {
  logLines = [];
  logFlushScheduled = false;
  const pre = $('txt-log');
  if (pre) pre.textContent = '';
  $('txt-last-log').textContent = 'Журнал пуст';
}

function resetStepsAndProgress() {
  document.querySelectorAll('.step-row').forEach((row) => {
    row.setAttribute('data-state', 'idle');
    const stEl = row.querySelector('.step-status');
    if (stEl) stEl.textContent = '';
  });
  $('prog-bar').style.width = '0%';
}

function formatUptime(sec) {
  const s = Math.max(0, Math.floor(Number(sec) || 0));
  if (s < 60) return `${s}с`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}м ${s % 60}с`;
  const h = Math.floor(m / 60);
  return `${h}ч ${m % 60}м`;
}

function setBusy(v) {
  state.busy = v;
  ['btn-install', 'btn-test', 'btn-repatch', 'btn-detect-happ', 'btn-detect-blook', 'btn-detect-all', 'btn-scan-nodes', 'btn-test-stability', 'sel-node', 'btn-test-sd', 'btn-repick', 'btn-pause', 'btn-update-rulesets', 'btn-elevate-vpn', 'btn-update', 'btn-oc-reset-side', 'txt-ag-launch-path', 'btn-ag-browse-dir', 'btn-ag-browse-file', 'btn-ag-clear', 'chk-ag-auto-confirm'].forEach((id) => {
    const el = $(id);
    if (el) el.disabled = v;
  });
  document.querySelectorAll('[data-mode], [data-sd-url], [data-net-mode], [data-pac-mode], [data-vpn-mode]').forEach((b) => {
    b.disabled = v;
  });
  const uninstallBtn = $('btn-uninstall');
  if (uninstallBtn) uninstallBtn.disabled = v || !state.installed;
  const ocResetBtn = $('btn-oc-reset');
  if (ocResetBtn) ocResetBtn.disabled = v || !state.installed || state.paused;
  updateNetRoutingUI();
}

function onSystemThemeChange() {
  if (state.theme === 'auto') {
    applyTheme('auto');
  }
}

function applyTheme(theme) {
  const chosen = theme || 'auto';
  state.theme = chosen;
  if (chosen === 'auto' && themeMediaQuery && !themeMediaListenerAttached) {
    themeMediaQuery.addEventListener('change', onSystemThemeChange);
    themeMediaListenerAttached = true;
  }
  let effective = chosen;
  if (effective === 'auto') {
    if (themeMediaQuery && themeMediaQuery.matches) {
      effective = 'dark';
    } else if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
      effective = 'light';
    } else {
      effective = 'dark';
    }
  }
  document.body.setAttribute('data-theme', effective);
  document.querySelectorAll('[data-theme-btn]').forEach((b) => {
    b.classList.toggle('active', b.dataset.themeBtn === chosen);
  });
}

function setEndpointDisplay(kind, sourceTag, text) {
  const dot = $('dot-endpoint');
  dot.className = 'dot' + (kind ? ' ' + kind : '');
  $('txt-source-tag').textContent = sourceTag || '';
  $('txt-endpoint-status').textContent = text || '';
}

function setMode(mode) {
  state.mode = mode === 'smartdns' ? 'smartdns' : 'vless';
  document.querySelectorAll('[data-mode]').forEach((b) => b.classList.toggle('active', b.dataset.mode === state.mode));
  $('panel-vless').classList.toggle('hidden', state.mode !== 'vless');
  $('panel-smartdns').classList.toggle('hidden', state.mode !== 'smartdns');
  updateComponentCounter();
  updateEndpointSummary();
}

function setSmartDnsPreset(urlVal) {
  document.querySelectorAll('[data-sd-url]').forEach((b) => b.classList.toggle('active', b.dataset.sdUrl === urlVal));
  const inp = $('txt-smartdns');
  if (urlVal === 'custom') {
    inp.classList.remove('hidden');
    inp.focus();
  } else {
    state.sdUrl = urlVal;
    inp.classList.add('hidden');
  }
  updateEndpointSummary();
}

function appendSourcesToInput(items) {
  const cur = splitSources($('txt-vless').value);
  const merged = splitSources([...cur, ...(items || [])].join('\n'));
  const added = merged.length - cur.length;
  $('txt-vless').value = merged.join('\n');
  return { merged, added };
}

function getSourceInput() {
  return splitSources($('txt-vless').value).join('\n');
}

function updateNodePickerVisibility() {
  const picker = $('panel-node-picker');
  if (!picker) return;
  const typed = getSourceInput();
  const isMulti = isMultiNodeSource(typed);
  const show = state.mode === 'vless' && isMulti;
  picker.classList.toggle('hidden', !show);
  if (state.mode !== 'vless') {
    return;
  }
  if (!isMulti) {
    if (state.nodes.length > 0 || state.pinnedNode || state.selectedNodeRaw) {
      state.pinnedNode = false;
      state.selectedNodeRaw = '';
      state.nodesSource = '';
      renderNodeOptions([]);
    }
    return;
  }
  if (state.nodesSource && state.nodesSource !== typed) {
    state.pinnedNode = false;
    state.selectedNodeRaw = '';
    state.nodesSource = '';
    renderNodeOptions([]);
  }
}

function updateEndpointSummary() {
  updateNodePickerVisibility();
  if (state.mode === 'smartdns') {
    const isCustom = !$('txt-smartdns').classList.contains('hidden');
    const val = isCustom ? $('txt-smartdns').value.trim() : state.sdUrl;
    if (!val || /^smartdns:\/\/auto$/i.test(val) || /^auto$/i.test(val)) {
      setEndpointDisplay('ok', 'SmartDNS', 'Автоподбор (DNS-AI, GeoHide EU/US, MalwDNS, CommonNet)');
    } else {
      const inner = val.replace(/^smartdns:\/\//i, '').trim();
      let proto = 'DNS';
      if (/^tls:\/\//i.test(inner)) proto = 'DoT';
      else if (/^https?:\/\//i.test(inner)) proto = 'DoH';
      else if (/^udp:\/\//i.test(inner)) proto = 'UDP';
      const host = inner.replace(/^(?:tls|udp|https?):\/\//i, '').split(/[/?#]/)[0];
      setEndpointDisplay('ok', 'SmartDNS', `${host || inner} · ${proto} / SmartDNS`);
    }
    return;
  }

  const items = splitSources($('txt-vless').value);
  if (items.length === 0) {
    setEndpointDisplay('', 'Happ / Blook', 'Нажмите Happ / Blook / Все или вставьте ключи и подписки построчно');
  } else if (items.length > 1) {
    const labels = items.map(describeSourceItem);
    setEndpointDisplay('ok', `Пул (${items.length})`, labels.join(' + '));
  } else {
    const typed = items[0];
    if (/^blook:\/\/auto$/i.test(typed)) {
      setEndpointDisplay('ok', 'Blook VPN', 'Автоподбор зарубежных узлов из Blook VPN (XHTTP)');
    } else if (/^vless:\/\//i.test(typed)) {
      const host = (typed.split('@')[1] || '').split(/[/?#]/)[0];
      setEndpointDisplay('ok', 'VLESS', host ? `Ключ: ${host}` : 'VLESS-ключ указан');
    } else if (isDirectEndpointInput(typed)) {
      setEndpointDisplay('ok', 'Прокси', typed);
    } else if (/^https?:\/\//i.test(typed)) {
      setEndpointDisplay('ok', 'Подписка', typed);
    } else {
      setEndpointDisplay('warn', 'Проверка', 'Ожидается vless://, подписка https://, blook://auto или socks5://');
    }
  }
}

function selectExecTab(name) {
  const isSteps = name === 'steps';
  $('btn-tab-steps').classList.toggle('active', isSteps);
  $('btn-tab-log').classList.toggle('active', !isSteps);
  $('panel-steps').classList.toggle('hidden', !isSteps);
  $('panel-log').classList.toggle('hidden', isSteps);
}

function loadSavedNetPrefs() {
  try {
    const raw = localStorage.getItem('gravproxy.netPrefs');
    if (!raw) return null;
    const obj = JSON.parse(raw);
    if (obj && typeof obj === 'object') {
      return {
        pacMode: obj.pacMode === 'system' ? 'system' : 'browser',
        youtubePac: !!obj.youtubePac,
        nonVpnNetMode: obj.nonVpnNetMode === 'off' ? 'off' : 'pac'
      };
    }
  } catch {}
  return null;
}

function persistNetPrefs() {
  if (!state.initialized) return;
  try {
    const ytChk = $('chk-youtube-pac');
    localStorage.setItem('gravproxy.netPrefs', JSON.stringify({
      pacMode: state.pacMode,
      youtubePac: !!(ytChk && ytChk.checked),
      nonVpnNetMode: state.savedNonVpnNetMode === 'off' ? 'off' : 'pac'
    }));
  } catch {}
}

function getResolvedNetState() {
  const ytChk = $('chk-youtube-pac');
  return resolveNetModeRequest({
    netMode: state.netMode,
    mode: state.mode,
    pacMode: state.pacMode,
    youtubePac: ytChk ? ytChk.checked : false,
    vpnMode: state.vpnMode,
    savedNonVpnMode: state.savedNonVpnNetMode
  });
}

function setNetMode(mode) {
  const next = mode === 'vpn' || mode === 'pac' || mode === 'off' ? mode : 'off';
  if (next === 'vpn' && state.mode === 'smartdns') return;
  state.netMode = next;
  if (next === 'pac' || next === 'off') {
    state.savedNonVpnNetMode = next;
  }
  persistNetPrefs();
  updateComponentCounter();
}

function setPacMode(mode) {
  state.pacMode = mode === 'system' ? 'system' : 'browser';
  persistNetPrefs();
  updateNetRoutingUI();
}

function setVpnMode(mode) {
  state.vpnMode = mode === 'global' ? 'global' : 'ru-blocked';
  updateNetRoutingUI();
}

function updateNetRoutingUI() {
  const isSmartDns = state.mode === 'smartdns';
  const resolved = getResolvedNetState();
  const eff = resolved.effectiveNetMode;

  document.querySelectorAll('[data-net-mode]').forEach((b) => {
    const m = b.dataset.netMode;
    const isActive = m === eff;
    const isVpnBlocked = m === 'vpn' && isSmartDns;
    b.classList.toggle('active', isActive);
    b.setAttribute('aria-pressed', String(isActive));
    b.disabled = state.busy || isVpnBlocked;
    if (m === 'vpn') {
      b.title = isVpnBlocked
        ? 'Недоступно в режиме SmartDNS — переключитесь на VLESS / Happ / Blook'
        : NET_MODE_DESC.vpn;
    }
  });

  const desc = $('txt-net-mode-desc');
  if (desc) desc.textContent = NET_MODE_DESC[eff] || NET_MODE_DESC.off;

  const pacPanel = $('panel-net-pac');
  if (pacPanel) {
    pacPanel.classList.toggle('hidden', eff !== 'pac');
    pacPanel.querySelectorAll('[data-pac-mode]').forEach((b) => {
      const isActive = b.dataset.pacMode === state.pacMode;
      b.classList.toggle('active', isActive);
      b.setAttribute('aria-pressed', String(isActive));
      b.disabled = state.busy;
    });
  }

  const ytChk = $('chk-youtube-pac');
  const ytLbl = $('lbl-youtube-pac');
  const ytTxt = $('txt-youtube-pac-label');
  if (ytChk && ytLbl) {
    const ytBlocked = isSmartDns;
    ytChk.disabled = ytBlocked || state.busy;
    ytLbl.classList.toggle('disabled', ytBlocked);
    if (ytTxt) {
      ytTxt.textContent = ytBlocked
        ? 'YouTube (недоступно в SmartDNS)'
        : 'YouTube в браузере';
    }
  }

  const vpnPanel = $('panel-net-vpn');
  if (vpnPanel) {
    vpnPanel.classList.toggle('hidden', eff !== 'vpn' || isSmartDns);
    vpnPanel.querySelectorAll('[data-vpn-mode]').forEach((b) => {
      const isActive = b.dataset.vpnMode === state.vpnMode;
      b.classList.toggle('active', isActive);
      b.setAttribute('aria-pressed', String(isActive));
      b.disabled = state.busy;
    });
  }

  const uacHint = $('txt-vpn-uac-hint');
  if (uacHint) {
    uacHint.classList.toggle('hidden', state.isAdmin);
  }
}

function updateComponentCounter() {
  updateNetRoutingUI();
  const resolved = getResolvedNetState();
  const appIds = ['chk-tray', 'chk-ag', 'chk-oc', 'chk-claude'];
  const cnt = appIds.filter((id) => $(id)?.checked).length + (resolved.effectiveNetMode !== 'off' ? 1 : 0);
  $('txt-comp-count').textContent = `${cnt} / 5`;
  $('panel-claude-inputs').classList.toggle('hidden', !$('chk-claude').checked);
}

function formatNodeOptionLabel(n) {
  const icon = n.stability === 'stable' ? '●' : (n.stability === 'cut60s' ? '✕' : '○');
  const parts = [`${icon} ${n.name || n.server}`];
  if (n.latencyMs > 0) parts.push(`${n.latencyMs} ms`);
  if (n.stability === 'stable') parts.push('стабильный >68с');
  else if (n.stability === 'cut60s') parts.push('обрыв 60с');
  else if (n.probed && n.googleClean) parts.push('чистый');
  else if (n.probed && !n.reachable) parts.push('недоступен');
  if (n.country && !String(n.name || '').toLowerCase().includes(n.country.toLowerCase())) {
    parts.push(n.country);
  }
  return parts.join(' · ');
}

function renderNodeOptions(nodes) {
  state.nodes = Array.isArray(nodes) ? nodes : [];
  const sel = $('sel-node');
  if (!sel) return;
  sel.replaceChildren();

  const autoOpt = document.createElement('option');
  autoOpt.value = '';
  const bestStable = state.nodes.find((n) => n.stability === 'stable');
  autoOpt.textContent = bestStable
    ? `★ Авто (лучший стабильный: ${bestStable.name || bestStable.server})`
    : '★ Авто (лучший стабильный узел)';
  sel.appendChild(autoOpt);

  let foundPinned = false;
  for (const n of state.nodes) {
    const opt = document.createElement('option');
    opt.value = n.raw || '';
    opt.textContent = formatNodeOptionLabel(n);
    if (state.pinnedNode && state.selectedNodeRaw && n.raw === state.selectedNodeRaw) {
      foundPinned = true;
    }
    sel.appendChild(opt);
  }
  if (state.pinnedNode && state.selectedNodeRaw && !foundPinned) {
    const host = (state.selectedNodeRaw.split('@')[1] || '').split(/[/?#]/)[0] || 'Выбранный узел';
    const opt = document.createElement('option');
    opt.value = state.selectedNodeRaw;
    opt.textContent = `● ${host} (закреплён)`;
    sel.appendChild(opt);
  }
  sel.value = (state.pinnedNode && state.selectedNodeRaw) ? state.selectedNodeRaw : '';
}

async function refreshNodeList(probeGeo) {
  if (!app()) return { ok: false, count: 0, error: 'backend unavailable' };
  if (state.mode !== 'vless') return { ok: true, count: 0, error: null };
  const reqId = ++nodeListReqId;
  const sourceSnapshot = getSourceInput();
  if (!isMultiNodeSource(sourceSnapshot)) {
    state.nodesSource = '';
    renderNodeOptions([]);
    updateNodePickerVisibility();
    return { ok: true, count: 0, error: null };
  }
  try {
    const list = await app().ListNodes(sourceSnapshot, !!probeGeo);
    if (reqId !== nodeListReqId || getSourceInput() !== sourceSnapshot) {
      return { ok: false, count: 0, error: 'stale' };
    }
    if (Array.isArray(list) && list.length > 0) {
      state.nodesSource = sourceSnapshot;
      renderNodeOptions(list);
      const stableCnt = list.filter((n) => n.stability === 'stable').length;
      const cutCnt = list.filter((n) => n.stability === 'cut60s').length;
      if (probeGeo) {
        setEndpointDisplay('ok', 'Узлы', `Загружено ${list.length} · стабильных: ${stableCnt}${cutCnt ? `, обрыв 60с: ${cutCnt}` : ''}`);
      }
      return { ok: true, count: list.length, error: null };
    }
    state.nodesSource = sourceSnapshot;
    renderNodeOptions([]);
    if (probeGeo) {
      setEndpointDisplay('warn', 'Узлы', 'Узлы не найдены');
    }
    return { ok: true, count: 0, error: null };
  } catch (e) {
    if (reqId !== nodeListReqId || getSourceInput() !== sourceSnapshot) {
      return { ok: false, count: 0, error: 'stale' };
    }
    if (probeGeo) appendLog('Ошибка: ' + e);
    return { ok: false, count: 0, error: String(e) };
  }
}

function renderAgLaunchPreview(preview, rawPath) {
  const clearBtn = $('btn-ag-clear');
  const hint = $('txt-ag-launch-hint');
  const trimmed = String(rawPath || '').trim();
  if (clearBtn) clearBtn.classList.toggle('hidden', !trimmed);
  if (!hint) return;
  hint.className = 'ag-launch-hint';
  if (!trimmed) {
    const exeName = preview && preview.resolvedExe ? preview.resolvedExe.split(/[\\/]/).pop() : '';
    hint.textContent = exeName ? `Авто: ${exeName}` : '';
    hint.title = (preview && preview.resolvedExe) || '';
    return;
  }
  if (preview && preview.ok) {
    const exeName = (preview.resolvedExe || trimmed).split(/[\\/]/).pop();
    hint.className = 'ag-launch-hint ok';
    hint.textContent = (preview.isWrapper && preview.autoConfirm)
      ? `→ ${exeName} (авто «1»)`
      : `→ ${exeName}`;
    hint.title = preview.resolvedExe || trimmed;
    return;
  }
  if (preview && preview.error) {
    hint.className = 'ag-launch-hint warn';
    hint.textContent = preview.error;
    hint.title = preview.error;
    return;
  }
  hint.textContent = '';
  hint.title = '';
}

async function syncAgLaunchConfig(saveToDisk) {
  const input = $('txt-ag-launch-path');
  const chk = $('chk-ag-auto-confirm');
  const rawPath = input ? input.value.trim() : '';
  const autoConfirm = chk ? !!chk.checked : true;
  if (!app()) {
    renderAgLaunchPreview(null, rawPath);
    return;
  }
  try {
    const preview = saveToDisk
      ? await app().SaveAntigravityLaunchConfig(rawPath, autoConfirm)
      : await app().ResolveAntigravityLaunchPreview(rawPath, autoConfirm);
    if (saveToDisk && input && preview && typeof preview.path === 'string' && rawPath !== '') {
      input.value = preview.path;
    }
    renderAgLaunchPreview(preview, input ? input.value : rawPath);
  } catch {
    renderAgLaunchPreview(null, rawPath);
  }
}

function hydrateAgLaunchControls(cfg) {
  const input = $('txt-ag-launch-path');
  const chk = $('chk-ag-auto-confirm');
  if (input) input.value = (cfg && cfg.antigravityLaunchPath) || '';
  if (chk) chk.checked = !cfg || cfg.antigravityAutoConfirm !== false;
  syncAgLaunchConfig(false);
}

function collectRequest() {
  const isCustom = !$('txt-smartdns').classList.contains('hidden');
  const sdUrl = isCustom ? $('txt-smartdns').value.trim() : state.sdUrl;
  const typed = $('txt-vless').value.trim();
  const preservedSub = (state.savedSubUrl && (!typed || typed === state.savedEndpointUrl)) ? state.savedSubUrl : '';
  const net = getResolvedNetState();
  const agPath = $('txt-ag-launch-path') ? $('txt-ag-launch-path').value.trim() : '';
  const agAuto = $('chk-ag-auto-confirm') ? !!$('chk-ag-auto-confirm').checked : true;
  return {
    mode: state.mode,
    endpointInput: typed,
    subscriptionUrl: preservedSub,
    selectedNodeRaw: state.selectedNodeRaw,
    pinnedNode: state.pinnedNode,
    smartDnsUrl: sdUrl,
    tray: $('chk-tray').checked,
    antigravity: $('chk-ag').checked,
    antigravityLaunchPath: agPath,
    antigravityLaunchPathSet: true,
    antigravityAutoConfirm: agAuto,
    antigravityAutoConfirmSet: true,
    browserPac: net.browserPac,
    youtubePac: net.youtubePac,
    vpnTun: net.vpnTun,
    vpnMode: net.vpnMode,
    pacMode: net.pacMode,
    openCode: $('chk-oc').checked,
    claudeDesktop: $('chk-claude').checked,
    claudeApiKey: $('txt-claude-key').value.trim(),
    claudeBaseUrl: $('txt-claude-base').value.trim(),
    claudeScheme: state.claudeScheme
  };
}

function updateStepRow(key, stepState, text) {
  if (!key) return;
  const escaped = (typeof CSS !== 'undefined' && typeof CSS.escape === 'function')
    ? CSS.escape(String(key))
    : String(key).replace(/["\\]/g, '\\$&');
  const row = document.querySelector(`.step-row[data-step="${escaped}"]`);
  if (!row) return;
  row.setAttribute('data-state', stepState || 'idle');
  const stEl = row.querySelector('.step-status');
  if (stEl) stEl.textContent = text || '';
}

function applyLiveStatus(st) {
  if (!st) return;
  state.installed = !!st.installed;
  state.pacRunning = !!st.pacRunning;
  state.paused = !!st.paused;
  const uninstallBtn = $('btn-uninstall');
  if (uninstallBtn) uninstallBtn.disabled = state.busy || !state.installed;
  const ocResetBtn = $('btn-oc-reset');
  if (ocResetBtn) ocResetBtn.disabled = state.busy || !state.installed || state.paused;

  const dot = $('dot-install-state');
  const txt = $('txt-install-state');
  if (st.paused) {
    dot.className = 'sq-dot warn';
    txt.textContent = 'На паузе';
  } else if (st.proxyRunning) {
    dot.className = 'sq-dot ok';
    txt.textContent = st.uptimeSec > 0 ? `Прокси активен · ${formatUptime(st.uptimeSec)}` : 'Прокси активен';
  } else if (st.installed) {
    dot.className = 'sq-dot warn';
    txt.textContent = 'Установлен (остановлен)';
  } else {
    dot.className = 'sq-dot';
    txt.textContent = 'Не установлен';
  }

  const pauseBtn = $('btn-pause');
  if (pauseBtn) {
    pauseBtn.classList.toggle('hidden', !st.pacRunning);
    pauseBtn.textContent = st.paused ? 'Возобновить' : 'Пауза';
  }

  const nodeEl = $('txt-active-node');
  if (nodeEl) {
    let label = st.activeNode || (st.proxyRunning ? (st.mode || 'активен') : '—');
    let tip = label;
    if (st.activeStability === 'stable') {
      label = '● ' + label;
      tip += ' (стабильный >68с)';
    } else if (st.activeStability === 'cut60s') {
      label = '✕ ' + label;
      tip += ' (обрыв тихих стримов на 60с — выберите стабильный узел)';
    }
    nodeEl.textContent = label;
    nodeEl.title = tip;
  }
  const repickBtn = $('btn-repick');
  if (repickBtn) {
    const allowRepick = st.canRepick !== false;
    repickBtn.classList.toggle('hidden', !(st.proxyRunning && !st.paused && st.pacRunning && allowRepick));
  }

  const ocPort = Number(st.openCodePort) > 0 ? Number(st.openCodePort) : 28082;
  const ocEnabled = st.openCodeEnabled !== undefined ? !!st.openCodeEnabled : !!$('chk-oc')?.checked;
  const ocPanel = $('panel-oc-actions');
  const ocChk = $('chk-oc');
  if (ocPanel) ocPanel.classList.toggle('hidden', ocChk ? !ocChk.checked : !ocEnabled);
  const ocResetSideBtn = $('btn-oc-reset-side');
  if (ocResetSideBtn) ocResetSideBtn.classList.toggle('hidden', !st.installed || !ocEnabled || !!st.paused);
  const ocSum = $('txt-oc-summary');
  if (ocSum) {
    if (st.openCodeRunning && st.openCodeEndpoint) {
      const ipSuffix = st.openCodeExitIp ? ` · ${st.openCodeExitIp}` : '';
      ocSum.textContent = `127.0.0.1:${ocPort} · ${st.openCodeEndpoint}${ipSuffix}`;
      ocSum.className = 'ag-launch-hint ok';
      ocSum.title = ocSum.textContent;
    } else {
      ocSum.textContent = `Порт 127.0.0.1:${ocPort}`;
      ocSum.className = 'ag-launch-hint';
      ocSum.title = '';
    }
  }
  const ocRow = $('row-oc-node');
  const ocNodeEl = $('txt-oc-node');
  if (ocRow && ocNodeEl) {
    const showOCRow = ocEnabled && !!st.installed;
    ocRow.classList.toggle('hidden', !showOCRow);
    if (showOCRow) {
      const label = st.openCodeRunning
        ? `${st.openCodeEndpoint || 'активен'}${st.openCodeExitIp ? ' · ' + st.openCodeExitIp : ''} (:${ocPort})`
        : (st.paused ? 'На паузе' : `Порт :${ocPort}`);
      ocNodeEl.textContent = label;
      ocNodeEl.title = label;
    }
  }

  const tunKnown = typeof st.tunActive === 'boolean' && typeof st.trayAdmin === 'boolean';
  const pacDot = $('dot-pac-state');
  const pacTxt = $('txt-pac-state');
  if (pacDot && pacTxt) {
    if (st.tunActive) {
      pacDot.className = 'sq-dot ok';
      pacTxt.textContent = st.vpnMode === 'global' ? 'Через TUN (Весь мир)' : 'Через TUN (РФ-обход)';
    } else if (st.vpnTun) {
      pacDot.className = (st.paused || !tunKnown) ? 'sq-dot' : 'sq-dot warn';
      pacTxt.textContent = 'Без прокси (нужен TUN)';
    } else {
      switch (st.pacState) {
        case 'browser':
          pacDot.className = 'sq-dot ok';
          pacTxt.textContent = st.youtubePac ? `Браузеры + YT (:${state.pacPort})` : `Браузеры (:${state.pacPort})`;
          break;
        case 'ok':
          pacDot.className = 'sq-dot ok';
          pacTxt.textContent = st.youtubePac ? `WinINet + YT (:${state.pacPort})` : `WinINet (:${state.pacPort})`;
          break;
        case 'external':
          pacDot.className = 'sq-dot warn';
          pacTxt.textContent = 'Внешний прокси / VPN';
          break;
        case 'missing':
          pacDot.className = 'sq-dot err';
          pacTxt.textContent = 'Не применён';
          break;
        default:
          pacDot.className = 'sq-dot';
          pacTxt.textContent = 'Отключён';
      }
    }
  }
  const vpnRow = $('row-vpn-state');
  const vpnDot = $('dot-vpn-state');
  const vpnTxt = $('txt-vpn-state');
  const elevBtn = $('btn-elevate-vpn');
  const showVpn = !!(st.vpnTun || st.tunActive);
  if (vpnRow && vpnDot && vpnTxt) {
    vpnRow.classList.toggle('hidden', !showVpn);
    if (showVpn) {
      const modeLbl = st.vpnMode === 'global' ? 'Весь мир' : 'РФ-обход';
      const rsLbl = st.rulesetsTotal > 0 ? ` · ${st.rulesetsReady || 0}/${st.rulesetsTotal} .srs` : '';
      if (st.paused) {
        vpnDot.className = 'sq-dot warn';
        vpnTxt.textContent = 'На паузе';
      } else if (st.tunActive) {
        vpnDot.className = 'sq-dot ok';
        vpnTxt.textContent = `Активен (${modeLbl}${rsLbl})`;
      } else if (!tunKnown) {
        vpnDot.className = 'sq-dot';
        vpnTxt.textContent = st.proxyRunning ? 'Проверка...' : 'Не запущен';
      } else if (st.proxyRunning && st.pacRunning && !st.trayAdmin) {
        vpnDot.className = 'sq-dot warn';
        vpnTxt.textContent = 'Нужен UAC';
      } else {
        vpnDot.className = 'sq-dot warn';
        vpnTxt.textContent = 'Не запущен';
      }
      if (elevBtn) {
        const showElevate = !!(tunKnown && !st.tunActive && !st.paused && st.vpnTun);
        elevBtn.classList.toggle('hidden', !showElevate);
      }
    } else if (elevBtn) {
      elevBtn.classList.add('hidden');
    }
  }
  const rsBadge = $('txt-rulesets-badge');
  if (rsBadge) {
    const rsTotal = Number(st.rulesetsTotal) || 0;
    const rsReady = Number(st.rulesetsReady) || 0;
    const showBadge = rsTotal > 0 && (rsReady > 0 || showVpn);
    if (showBadge) {
      rsBadge.textContent = `списки: ${rsReady}/${rsTotal}`;
      rsBadge.classList.remove('hidden');
    } else {
      rsBadge.textContent = '';
      rsBadge.classList.add('hidden');
    }
  }
  $('btn-install').textContent = st.installed ? 'Обновить' : 'Установить';
}

function refreshSidebarState(st) {
  state.installed = !!st.installed;
  state.isAdmin = !!st.isAdmin;
  updateNetRoutingUI();
  const pacPort = Number(st.config?.pacPort);
  state.pacPort = (Number.isFinite(pacPort) && pacPort > 0) ? pacPort : 28081;
  const proxyPort = Number(st.config?.proxyPort);
  const portEl = $('txt-local-port');
  if (portEl) {
    portEl.textContent = `127.0.0.1:${(Number.isFinite(proxyPort) && proxyPort > 0) ? proxyPort : 28080}`;
  }
  const ocPort = Number(st.config?.openCodeProxyPort);
  const resolvedOcPort = (Number.isFinite(ocPort) && ocPort > 0) ? ocPort : 28082;
  const pacOkState = st.config?.pacMode === 'browser' ? 'browser' : 'ok';
  applyLiveStatus({
    installed: st.installed,
    proxyRunning: st.proxyRunning,
    pacRunning: st.pacRunning,
    activeNode: st.activeEndpoint || '',
    openCodeEnabled: !!st.config?.components?.openCode,
    openCodePort: resolvedOcPort,
    openCodeRunning: !!st.openCodeRunning,
    openCodeEndpoint: st.openCodeEndpoint || '',
    mode: st.config?.mode || '',
    canRepick: st.config?.mode === 'smartdns' || !!st.config?.subscriptionUrl,
    pacState: st.config?.components?.browserPac ? (st.pacRunning ? pacOkState : 'missing') : 'off',
    youtubePac: !!(st.config?.components?.youtubePac && st.config?.mode !== 'smartdns'),
    vpnTun: !!(st.config?.components?.vpnTun && st.config?.mode !== 'smartdns'),
    vpnMode: st.config?.vpnMode || 'ru-blocked',
    rulesetsReady: st.rulesetsReady || 0,
    rulesetsTotal: st.rulesetsTotal || 0
  });
  $('txt-target-path').textContent = st.shortDataDir || 'AppData\\Local\\GravProxy';
}

async function init() {
  try {
    if (rt()) {
      rt().EventsOn('log:line', (line) => appendLog(line));
      rt().EventsOn('status:live', (st) => applyLiveStatus(st));
      rt().EventsOn('progress:update', (p) => {
        if (p) {
          const rawPct = Number(p.percent);
          const pct = Number.isFinite(rawPct) ? Math.max(0, Math.min(100, rawPct)) : 0;
          $('prog-bar').style.width = `${pct}%`;
          $('txt-progress-header').textContent = p.header || '';
        }
      });
      rt().EventsOn('step:update', (s) => {
        if (s && s.key) updateStepRow(s.key, s.state, s.text);
      });
      rt().EventsOn('update:progress', (p) => {
        if (p) {
          const rawDl = p.downloadedBytes !== null && p.downloadedBytes !== '' ? Number(p.downloadedBytes) : NaN;
          const rawTotal = p.totalBytes !== null && p.totalBytes !== '' ? Number(p.totalBytes) : NaN;
          const rawPct = p.percent !== null && p.percent !== '' ? Number(p.percent) : NaN;
          const rawSpeed = p.speedKbps !== null && p.speedKbps !== '' ? Number(p.speedKbps) : NaN;
          const dlBytes = Number.isFinite(rawDl) && rawDl >= 0 ? rawDl : 0;
          const totalBytes = Number.isFinite(rawTotal) && rawTotal > 0 ? rawTotal : 0;
          const pct = Number.isFinite(rawPct) ? Math.max(0, Math.min(100, Math.round(rawPct))) : 0;
          const speedKbps = Number.isFinite(rawSpeed) && rawSpeed >= 0 ? Math.round(rawSpeed) : 0;
          const mb = (dlBytes / 1048576).toFixed(1);
          const tot = totalBytes > 0 ? `/ ${(totalBytes / 1048576).toFixed(1)} МБ` : 'МБ';
          $('prog-bar').style.width = `${pct}%`;
          $('txt-progress-header').textContent = `${pct}% · ${mb} ${tot}`;
          $('txt-last-log').textContent = `Загрузка: ${mb} ${tot} (${speedKbps} КБ/с)`;
        }
      });
    }

    document.querySelectorAll('[data-theme-btn]').forEach((b) => b.addEventListener('click', () => {
      applyTheme(b.dataset.themeBtn);
      app()?.SaveTheme(b.dataset.themeBtn);
    }));
    $('btn-minimize')?.addEventListener('click', () => rt()?.WindowMinimise());
    $('btn-close')?.addEventListener('click', () => rt()?.Quit());

    document.querySelectorAll('[data-mode]').forEach((b) => b.addEventListener('click', () => {
      if (state.busy) return;
      setMode(b.dataset.mode);
    }));
    document.querySelectorAll('[data-sd-url]').forEach((b) => b.addEventListener('click', () => {
      if (state.busy) return;
      setSmartDnsPreset(b.dataset.sdUrl);
    }));
    document.querySelectorAll('[data-net-mode]').forEach((b) => b.addEventListener('click', () => {
      if (state.busy) return;
      setNetMode(b.dataset.netMode);
    }));
    document.querySelectorAll('[data-pac-mode]').forEach((b) => b.addEventListener('click', () => {
      if (state.busy) return;
      setPacMode(b.dataset.pacMode);
    }));
    document.querySelectorAll('[data-vpn-mode]').forEach((b) => b.addEventListener('click', () => {
      if (state.busy) return;
      setVpnMode(b.dataset.vpnMode);
    }));
    $('txt-vless').addEventListener('input', updateEndpointSummary);
    $('txt-smartdns').addEventListener('input', updateEndpointSummary);

    ['chk-tray', 'chk-ag', 'chk-oc', 'chk-claude'].forEach((id) => {
      $(id)?.addEventListener('change', updateComponentCounter);
    });
    $('txt-ag-launch-path')?.addEventListener('input', () => {
      if (agPreviewTimer) clearTimeout(agPreviewTimer);
      agPreviewTimer = setTimeout(() => { syncAgLaunchConfig(false); }, 120);
    });
    $('txt-ag-launch-path')?.addEventListener('change', () => {
      if (agPreviewTimer) {
        clearTimeout(agPreviewTimer);
        agPreviewTimer = null;
      }
      syncAgLaunchConfig(true);
    });
    $('chk-ag-auto-confirm')?.addEventListener('change', () => {
      syncAgLaunchConfig(true);
    });
    $('btn-ag-browse-dir')?.addEventListener('click', async () => {
      if (state.busy || !app()) return;
      try {
        const picked = await app().BrowseAntigravityLaunchDir($('txt-ag-launch-path')?.value.trim() || '');
        if (picked && $('txt-ag-launch-path')) {
          $('txt-ag-launch-path').value = picked;
          await syncAgLaunchConfig(true);
        }
      } catch (e) {
        appendLog('Ошибка выбора папки: ' + e);
      }
    });
    $('btn-ag-browse-file')?.addEventListener('click', async () => {
      if (state.busy || !app()) return;
      try {
        const picked = await app().BrowseAntigravityLaunchFile($('txt-ag-launch-path')?.value.trim() || '');
        if (picked && $('txt-ag-launch-path')) {
          $('txt-ag-launch-path').value = picked;
          await syncAgLaunchConfig(true);
        }
      } catch (e) {
        appendLog('Ошибка выбора файла: ' + e);
      }
    });
    $('btn-ag-clear')?.addEventListener('click', async () => {
      if (state.busy || !$('txt-ag-launch-path')) return;
      $('txt-ag-launch-path').value = '';
      await syncAgLaunchConfig(true);
    });
    $('chk-youtube-pac')?.addEventListener('change', () => {
      persistNetPrefs();
      updateNetRoutingUI();
    });

    $('btn-update-rulesets')?.addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Обновление списков...';
      try {
        const res = await app().UpdateRuleSets();
        $('txt-progress-header').textContent = res && res.ok ? 'Списки обновлены' : 'С замечаниями';
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-elevate-vpn')?.addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Запуск TUN VPN...';
      try {
        const res = typeof app().EnableElevatedTUN === 'function'
          ? await app().EnableElevatedTUN()
          : await app().RequestElevation();
        if (res && res.message) {
          appendLog((res.ok ? '  [OK] ' : '  [WARN] UAC: ') + res.message);
        }
        let tunUp = false;
        try {
          const live = await app().GetLiveStatus();
          if (live) {
            applyLiveStatus(live);
            tunUp = !!live.tunActive;
          }
        } catch {}
        if (res && res.ok) {
          $('txt-progress-header').textContent = tunUp ? 'TUN VPN активен' : 'Готово';
        } else {
          $('txt-progress-header').textContent = 'С замечаниями';
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-claude-scheme').addEventListener('click', () => {
      state.claudeScheme = state.claudeScheme === 'bearer' ? 'x-api-key' : 'bearer';
      $('btn-claude-scheme').textContent = state.claudeScheme === 'bearer' ? 'Схема: Bearer' : 'Схема: x-api-key';
    });

    $('btn-tab-steps').addEventListener('click', () => selectExecTab('steps'));
    $('btn-tab-log').addEventListener('click', () => selectExecTab('log'));
    $('btn-log-preview').addEventListener('click', () => selectExecTab('log'));
    $('btn-clear-log').addEventListener('click', () => {
      clearLog();
    });
    const runOpenCodeReset = async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Сброс OpenCode...';
      try {
        const res = await app().ResetOpenCodeLimit();
        $('txt-progress-header').textContent = res && res.ok ? 'OpenCode перезапущен' : 'Ошибка сброса';
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    };
    $('btn-oc-reset')?.addEventListener('click', runOpenCodeReset);
    $('btn-oc-reset-side')?.addEventListener('click', runOpenCodeReset);
    $('chk-oc')?.addEventListener('change', () => {
      const enabled = !!$('chk-oc')?.checked;
      $('panel-oc-actions')?.classList.toggle('hidden', !enabled);
    });

    $('btn-repick').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      $('txt-progress-header').textContent = 'Подбор узла...';
      try {
        const res = await app().RepickNode();
        $('txt-progress-header').textContent = res && res.ok ? 'Готово' : 'Ошибка подбора';
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });
    $('btn-pause').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      try {
        const res = await app().TogglePause();
        if (res && !res.ok && res.message) appendLog('Ошибка: ' + res.message);
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });
    $('btn-copy-log').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(logLines.join('\n') || $('txt-log').textContent);
        $('btn-copy-log').textContent = 'Скопировано';
        setTimeout(() => { $('btn-copy-log').textContent = 'Копировать'; }, 1400);
      } catch {}
    });
    $('btn-open-folder').addEventListener('click', () => app()?.OpenDataFolder());

    $('sel-node').addEventListener('change', async () => {
      const sel = $('sel-node');
      const prevPinned = state.pinnedNode;
      const prevSelected = state.selectedNodeRaw;
      const prevVal = (prevPinned && prevSelected) ? prevSelected : '';
      const val = sel.value;
      if (state.busy) {
        sel.value = prevVal;
        return;
      }
      state.selectedNodeRaw = val;
      state.pinnedNode = !!val;
      if (!app() || !state.pacRunning) return;
      setBusy(true);
      $('txt-progress-header').textContent = val ? 'Переключение узла...' : 'Подбор стабильного узла...';
      let switched = false;
      try {
        const res = await app().SelectNode(val, !!val);
        if (!res || !res.ok) {
          state.selectedNodeRaw = prevSelected;
          state.pinnedNode = prevPinned;
          sel.value = prevVal;
          $('txt-progress-header').textContent = 'Ошибка';
        } else {
          switched = true;
          $('txt-progress-header').textContent = 'Готово';
        }
        try {
          const live = await app().GetLiveStatus();
          if (live) applyLiveStatus(live);
        } catch {}
      } catch (e) {
        if (!switched) {
          state.selectedNodeRaw = prevSelected;
          state.pinnedNode = prevPinned;
          sel.value = prevVal;
        }
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-scan-nodes').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Проверка узлов...';
      try {
        const res = await refreshNodeList(true);
        if (!res || !res.ok) {
          $('txt-progress-header').textContent = 'Ошибка';
        } else if (res.count === 0) {
          $('txt-progress-header').textContent = 'Узлы не найдены';
        } else {
          $('txt-progress-header').textContent = 'Готово';
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-test-stability').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Тест 68с...';
      const reqId = ++nodeListReqId;
      const sourceSnapshot = getSourceInput();
      try {
        const list = await app().TestNodesStability(sourceSnapshot);
        if (reqId === nodeListReqId && getSourceInput() === sourceSnapshot && Array.isArray(list) && list.length > 0) {
          state.nodesSource = sourceSnapshot;
          renderNodeOptions(list);
        }
        try {
          const live = await app().GetLiveStatus();
          if (live) applyLiveStatus(live);
        } catch {}
        $('txt-progress-header').textContent = (Array.isArray(list) && list.length > 0) ? 'Готово' : 'Ошибка';
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-detect-happ').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      try {
        const res = await app().DetectHapp();
        const found = [];
        if (Array.isArray(res.subUrls) && res.subUrls.length) {
          found.push(...res.subUrls.filter((u) => u && !/^blook:\/\//i.test(u)));
        }
        if (!found.length && res.subUrl) found.push(res.subUrl);
        if (!found.length && res.endpointUrl) found.push(res.endpointUrl);

        if (found.length > 0) {
          const { merged, added } = appendSourcesToInput(found);
          updateEndpointSummary();
          if (merged.length === 1) {
            const tag = /^blook:\/\//i.test(found[0]) ? 'Blook VPN' : 'Happ';
            setEndpointDisplay('ok', tag, `Найдено (${res.source})`);
          } else {
            setEndpointDisplay('ok', `Пул (${merged.length})`, added > 0 ? `Добавлен Happ (${res.source})` : `Happ уже в списке (${merged.length} ист.)`);
          }
          if (isMultiNodeSource($('txt-vless').value)) {
            await refreshNodeList(false);
          }
        } else if (res.encryptedOnly) {
          setEndpointDisplay('warn', 'Happ', 'subs.db зашифрован — нажмите Blook или вставьте ключ вручную');
        } else {
          setEndpointDisplay('warn', 'Happ', 'Конфигурация Happ не найдена');
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-detect-blook').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      try {
        const res = await app().DetectBlook();
        if (res && res.subUrl) {
          const { merged, added } = appendSourcesToInput([res.subUrl]);
          updateEndpointSummary();
          if (merged.length === 1) {
            setEndpointDisplay('ok', 'Blook VPN', `Найдено узлов: ${res.blookNodeCount} (sync-keys.json)`);
          } else {
            setEndpointDisplay('ok', `Пул (${merged.length})`, added > 0 ? `Добавлен Blook VPN (${res.blookNodeCount} узлов)` : `Blook VPN уже в списке (${merged.length} ист.)`);
          }
          await refreshNodeList(false);
        } else {
          setEndpointDisplay('warn', 'Blook VPN', 'Конфигурация Blook VPN (sync-keys.json) не найдена');
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-detect-all').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      try {
        const res = await app().DetectAllSources();
        const found = (res && Array.isArray(res.sources)) ? res.sources : [];
        if (found.length > 0) {
          const { merged } = appendSourcesToInput(found);
          updateEndpointSummary();
          const parts = [];
          if (res.happFound) parts.push('Happ');
          if (res.blookAvailable) parts.push(`Blook (${res.blookNodeCount})`);
          setEndpointDisplay('ok', `Пул (${merged.length})`, `Объединены: ${parts.join(' + ') || 'все источники'}`);
          if (isMultiNodeSource($('txt-vless').value)) {
            await refreshNodeList(false);
          }
        } else if (res && res.encryptedOnly) {
          setEndpointDisplay('warn', 'Источники', 'Happ зашифрован и Blook не найден — вставьте ссылки вручную');
        } else {
          setEndpointDisplay('warn', 'Источники', 'Ни Happ, ни Blook VPN не найдены');
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-test-sd').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Проверка DNS...';
      try {
        const isCustom = !$('txt-smartdns').classList.contains('hidden');
        const target = isCustom ? $('txt-smartdns').value.trim() : state.sdUrl;
        const res = await app().TestSmartDNS(target);
        appendLog('== Проверка SmartDNS');
        (res.results || []).forEach((r) => {
          appendLog(`  ${r.name}: score=${r.score} AG=${r.agOk} NB=${r.notebookOk} Gem=${r.geminiOk} Claude=${r.anthOk} (${r.latencyMs} ms)`);
        });
        if (res.ok) {
          setEndpointDisplay('ok', 'SmartDNS OK', res.summary);
          $('txt-progress-header').textContent = 'SmartDNS OK';
        } else {
          setEndpointDisplay('err', 'Ошибка DNS', res.error || 'Не отвечает');
          $('txt-progress-header').textContent = 'Ошибка DNS';
        }
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-install').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      clearLog();
      resetStepsAndProgress();
      selectExecTab('steps');
      try {
        const res = await app().Install(collectRequest());
        $('txt-progress-header').textContent = res.ok ? 'Готово' : 'С замечаниями';
        if (!res.ok) selectExecTab('log');
        const st = await app().GetInitialState();
        const cfg = (st && st.config) || {};
        state.savedSubUrl = cfg.subscriptionUrl || '';
        state.savedEndpointUrl = cfg.endpointUrl || '';
        state.pinnedNode = !!cfg.pinnedNode;
        state.selectedNodeRaw = state.pinnedNode ? (cfg.endpointUrl || '') : '';
        if (res && res.ok) {
          if (cfg.pacMode) state.pacMode = cfg.pacMode === 'system' ? 'system' : 'browser';
          if (cfg.vpnMode) state.vpnMode = cfg.vpnMode === 'global' ? 'global' : 'ru-blocked';
          if (!(state.mode === 'smartdns' && state.netMode === 'vpn')) {
            const syncedNet = deriveNetMode(cfg);
            state.netMode = syncedNet;
            if (syncedNet === 'pac' || syncedNet === 'off') {
              state.savedNonVpnNetMode = syncedNet;
            }
          }
        }
        ++nodeListReqId;
        const cfgSource = splitSources(cfg.subscriptionUrl || cfg.endpointUrl || '').join('\n');
        state.nodesSource = cfgSource || ((st.nodes && st.nodes.length) ? getSourceInput() : '');
        renderNodeOptions(st.nodes || []);
        updateNodePickerVisibility();
        if (state.mode === 'vless' && isMultiNodeSource($('txt-vless').value) && hasRemoteSource($('txt-vless').value)) {
          refreshNodeList(false);
        }
        updateComponentCounter();
        hydrateAgLaunchControls(cfg);
        refreshSidebarState(st);
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-repatch').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      try {
        const res = await app().Repatch(collectRequest());
        $('txt-progress-header').textContent = res.ok ? 'Готово' : 'С замечаниями';
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-test').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      $('txt-progress-header').textContent = 'Проверка...';
      try {
        const items = await app().RunConnectivityTest();
        $('txt-progress-header').textContent = classifyConnectivityResult(items);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-uninstall').addEventListener('click', async () => {
      if (state.busy || !app()) return;
      setBusy(true);
      resetStepsAndProgress();
      selectExecTab('log');
      try {
        const res = await app().Uninstall();
        $('txt-progress-header').textContent = res.ok ? 'Удалено' : 'С замечаниями';
        const st = await app().GetInitialState();
        const cfg = (st && st.config) || {};
        state.savedSubUrl = cfg.subscriptionUrl || '';
        state.savedEndpointUrl = cfg.endpointUrl || '';
        state.pinnedNode = !!cfg.pinnedNode;
        state.selectedNodeRaw = state.pinnedNode ? (cfg.endpointUrl || '') : '';
        ++nodeListReqId;
        const cfgSource = splitSources(cfg.subscriptionUrl || cfg.endpointUrl || '').join('\n');
        state.nodesSource = cfgSource || ((st.nodes && st.nodes.length) ? getSourceInput() : '');
        renderNodeOptions(st.nodes || []);
        updateNodePickerVisibility();
        if (state.mode === 'vless' && isMultiNodeSource($('txt-vless').value) && hasRemoteSource($('txt-vless').value)) {
          refreshNodeList(false);
        }
        updateComponentCounter();
        hydrateAgLaunchControls(cfg);
        refreshSidebarState(st);
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch (e) {
        appendLog('Ошибка: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    $('btn-update').addEventListener('click', async () => {
      if (!state.availUpdate || state.busy || !app()) return;
      setBusy(true);
      selectExecTab('log');
      try {
        const res = await app().DownloadAndApplyUpdate(state.availUpdate);
        if (res && res.ok === false) {
          $('txt-progress-header').textContent = 'Ошибка';
        } else {
          $('txt-progress-header').textContent = 'Перезапуск...';
        }
      } catch (e) {
        appendLog('  [FAIL] Ошибка обновления: ' + e);
        $('txt-progress-header').textContent = 'Ошибка';
      } finally {
        setBusy(false);
      }
    });

    if (app()) {
      const st = await app().GetInitialState();
      const cfg = (st && st.config) || {};
      const comps = cfg.components || {};
      applyTheme(cfg.theme);
      $('version-label').textContent = `Установщик · v${st.version}`;

      const loadedMode = cfg.mode === 'smartdns' ? 'smartdns' : 'vless';
      const loadedVpnMode = cfg.vpnMode === 'global' ? 'global' : 'ru-blocked';

      state.savedSubUrl = cfg.subscriptionUrl || '';
      state.savedEndpointUrl = cfg.endpointUrl || '';
      state.pinnedNode = !!cfg.pinnedNode;
      state.selectedNodeRaw = state.pinnedNode ? (cfg.endpointUrl || '') : '';
      if (cfg.subscriptionUrl) $('txt-vless').value = cfg.subscriptionUrl;
      else if (cfg.endpointUrl) $('txt-vless').value = cfg.endpointUrl;
      else if (st.happDiscovery?.subUrl) $('txt-vless').value = st.happDiscovery.subUrl;
      else if (st.happDiscovery?.endpointUrl) $('txt-vless').value = st.happDiscovery.endpointUrl;
      const cfgSource = splitSources(cfg.subscriptionUrl || cfg.endpointUrl || '').join('\n');
      state.nodesSource = cfgSource || ((st.nodes && st.nodes.length) ? getSourceInput() : '');
      renderNodeOptions(st.nodes || []);

      $('chk-tray').checked = !!comps.tray;
      $('chk-ag').checked = !!comps.antigravity;
      hydrateAgLaunchControls(cfg);
      const loadedNetMode = deriveNetMode(cfg);
      const storedPrefs = loadSavedNetPrefs();
      const loadedPacMode = cfg.pacMode === 'system'
        ? 'system'
        : (cfg.pacMode === 'browser' ? 'browser' : (storedPrefs ? storedPrefs.pacMode : 'browser'));
      state.netMode = loadedNetMode;
      if (loadedNetMode === 'vpn') {
        state.savedNonVpnNetMode = storedPrefs ? storedPrefs.nonVpnNetMode : 'pac';
        $('chk-youtube-pac').checked = storedPrefs ? !!storedPrefs.youtubePac : false;
      } else {
        state.savedNonVpnNetMode = loadedNetMode;
        $('chk-youtube-pac').checked = !!comps.youtubePac;
      }
      state.pacMode = loadedPacMode;
      state.vpnMode = loadedVpnMode;
      $('chk-oc').checked = !!comps.openCode;
      $('panel-oc-actions')?.classList.toggle('hidden', !comps.openCode);
      $('chk-claude').checked = !!comps.claudeDesktop;
      $('txt-claude-base').value = cfg.claudeBaseUrl || '';
      state.claudeScheme = cfg.claudeAuthScheme || 'bearer';
      $('btn-claude-scheme').textContent = state.claudeScheme === 'bearer' ? 'Схема: Bearer' : 'Схема: x-api-key';

      setMode(loadedMode);

      const savedSd = cfg.smartDnsUrl || 'smartdns://auto';
      const matching = Array.from(document.querySelectorAll('[data-sd-url]')).find((b) => b.dataset.sdUrl.toLowerCase() === savedSd.toLowerCase());
      if (matching) {
        setSmartDnsPreset(matching.dataset.sdUrl);
      } else {
        setSmartDnsPreset('custom');
        $('txt-smartdns').value = savedSd.replace(/^smartdns:\/\//i, '');
      }

      state.initialized = true;
      updateComponentCounter();
      updateEndpointSummary();
      if (state.mode === 'vless' && isMultiNodeSource($('txt-vless').value) && ((!st.nodes || st.nodes.length === 0) || hasRemoteSource($('txt-vless').value))) {
        refreshNodeList(false);
      }
      refreshSidebarState(st);
      try {
        const live = await app().GetLiveStatus();
        if (live) applyLiveStatus(live);
      } catch {}

      if (st.bypassWarnings && st.bypassWarnings.length) {
        st.bypassWarnings.forEach((w) => appendLog('  [WARN] ' + w));
      }

      try {
        const upd = await app().CheckUpdates();
        if (upd && upd.isNewer) {
          state.availUpdate = upd;
          $('btn-update').textContent = `Обновление ${upd.tag}`;
          $('btn-update').classList.remove('hidden');
        }
      } catch {}
    } else {
      applyTheme('auto');
      updateComponentCounter();
      updateEndpointSummary();
      const dot = $('dot-install-state');
      const txt = $('txt-install-state');
      if (dot) dot.className = 'sq-dot err';
      if (txt) txt.textContent = 'Нет связи';
      setEndpointDisplay('err', 'Ошибка', 'Нет связи с бэкендом GravProxy');
    }
  } catch (err) {
    appendLog('Ошибка инициализации: ' + err);
    const dot = $('dot-install-state');
    const txt = $('txt-install-state');
    if (dot) dot.className = 'sq-dot err';
    if (txt) txt.textContent = 'Ошибка загрузки';
    setEndpointDisplay('err', 'Ошибка', 'Не удалось загрузить конфигурацию');
    const ph = $('txt-progress-header');
    if (ph) ph.textContent = 'Ошибка';
  }
}

window.addEventListener('DOMContentLoaded', init);

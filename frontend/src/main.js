const app = () => window.go && window.go.main && window.go.main.App;
const rt = () => window.runtime;

const state = {
  mode: 'vless',
  sdUrl: 'smartdns://auto',
  pacMode: 'browser',
  vpnMode: 'ru-blocked',
  isAdmin: false,
  claudeScheme: 'bearer',
  busy: false,
  availUpdate: null,
  installed: false,
  pacRunning: false,
  savedSubUrl: '',
  savedEndpointUrl: '',
  selectedNodeRaw: '',
  pinnedNode: false,
  nodes: [],
  nodesSource: ''
};

const MAX_LOG_LINES = 400;
let logLines = [];
let logFlushScheduled = false;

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
  ['btn-install', 'btn-test', 'btn-repatch', 'btn-detect-happ', 'btn-detect-blook', 'btn-detect-all', 'btn-scan-nodes', 'btn-test-stability', 'sel-node', 'btn-test-sd', 'btn-repick', 'btn-pause', 'btn-update-rulesets', 'btn-elevate-vpn'].forEach((id) => {
    const el = $(id);
    if (el) el.disabled = v;
  });
  const uninstallBtn = $('btn-uninstall');
  if (uninstallBtn) uninstallBtn.disabled = v || !state.installed;
  updateYouTubePacState();
  updateVpnTunState();
}

function applyTheme(theme) {
  let effective = theme || 'auto';
  if (effective === 'auto') {
    effective = window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.body.setAttribute('data-theme', effective);
  document.querySelectorAll('[data-theme-btn]').forEach((b) => {
    b.classList.toggle('active', b.dataset.themeBtn === (theme || 'auto'));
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
  updateYouTubePacState();
  updateVpnTunState();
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

function splitSources(raw) {
  const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const out = [];
  const seen = new Set();
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    for (const semi of line.split(';')) {
      const part = semi.trim();
      if (!part) continue;
      for (const token of part.split(/\s+(?=(?:vless|https?|blook|socks5?|smartdns|tls):\/\/)/i)) {
        let s = token.trim();
        if (!s || s.startsWith('#')) continue;
        if (/^blook:\/\/auto$/i.test(s)) s = 'blook://auto';
        if (seen.has(s)) continue;
        seen.add(s);
        out.push(s);
      }
    }
  }
  return out;
}

function appendSourcesToInput(items) {
  const cur = splitSources($('txt-vless').value);
  const merged = splitSources([...cur, ...(items || [])].join('\n'));
  const added = merged.length - cur.length;
  $('txt-vless').value = merged.join('\n');
  return { merged, added };
}

function isDirectEndpointInput(typed) {
  const v = (typed || '').trim();
  if (!v) return false;
  if (/^(vless|socks5?|smartdns|tls):\/\//i.test(v)) return true;
  if (/^http:\/\//i.test(v)) {
    try {
      const u = new URL(v);
      return !u.pathname || u.pathname === '/';
    } catch {
      return false;
    }
  }
  return false;
}

function isMultiNodeSource(typed) {
  const items = splitSources(typed);
  if (items.length > 1) return true;
  if (items.length === 1) {
    const v = items[0];
    if (isDirectEndpointInput(v)) return false;
    return /^blook:\/\/auto$/i.test(v) || /^https?:\/\//i.test(v);
  }
  return false;
}

function hasRemoteSource(typed) {
  return splitSources(typed).some((v) => !/^blook:\/\/auto$/i.test(v) && !isDirectEndpointInput(v) && /^https?:\/\//i.test(v));
}

function describeSourceItem(s) {
  if (/^blook:\/\/auto$/i.test(s)) return 'Blook';
  if (/^vless:\/\//i.test(s)) {
    const host = (s.split('@')[1] || '').split(/[/?#]/)[0];
    return host ? `Ключ (${host})` : 'VLESS';
  }
  if (isDirectEndpointInput(s)) return 'Прокси';
  if (/^https?:\/\//i.test(s)) {
    try {
      return new URL(s).hostname.replace(/^www\./, '');
    } catch {
      return 'Подписка';
    }
  }
  return s;
}

function updateNodePickerVisibility() {
  const picker = $('panel-node-picker');
  if (!picker) return;
  const typed = splitSources($('txt-vless').value).join('\n');
  const show = state.mode === 'vless' && isMultiNodeSource(typed);
  picker.classList.toggle('hidden', !show);
  if (!show) {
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
    if (!val || val === 'smartdns://auto') {
      setEndpointDisplay('ok', 'SmartDNS', 'Автоподбор (DNS-AI, GeoHide EU/US, MalwDNS, CommonNet)');
    } else {
      const host = val.replace(/^smartdns:\/\//i, '').replace(/^https?:\/\//i, '').split('/')[0];
      setEndpointDisplay('ok', 'SmartDNS', `${host} · DoH / SmartDNS`);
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

function setPacMode(mode) {
  state.pacMode = mode === 'system' ? 'system' : 'browser';
  document.querySelectorAll('[data-pac-mode]').forEach((b) => b.classList.toggle('active', b.dataset.pacMode === state.pacMode));
}

function setVpnMode(mode) {
  state.vpnMode = mode === 'global' ? 'global' : 'ru-blocked';
  document.querySelectorAll('[data-vpn-mode]').forEach((b) => b.classList.toggle('active', b.dataset.vpnMode === state.vpnMode));
}

function updateVpnTunState() {
  const chk = $('chk-vpn-tun');
  const lbl = $('lbl-vpn-tun');
  const desc = $('txt-vpn-tun-desc');
  const panel = $('panel-vpn-mode');
  if (!chk || !lbl || !panel) return;
  const blocked = state.mode === 'smartdns';
  chk.disabled = blocked || state.busy;
  lbl.classList.toggle('disabled', blocked);
  panel.classList.toggle('hidden', blocked || !chk.checked);
  if (desc) {
    desc.textContent = blocked
      ? 'Недоступно в режиме SmartDNS — переключитесь на VLESS / Happ / Blook'
      : 'Виртуальный сетевой адаптер Wintun для всех приложений (Discord, игры, браузеры) по спискам Re-filter и itdog · требует UAC';
  }
}

function updateYouTubePacState() {
  const chk = $('chk-youtube-pac');
  const lbl = $('lbl-youtube-pac');
  const txt = $('txt-youtube-pac-label');
  if (!chk || !lbl) return;
  const blocked = state.mode === 'smartdns' || !$('chk-pac').checked;
  chk.disabled = blocked || state.busy;
  lbl.classList.toggle('disabled', blocked);
  if (txt) {
    txt.textContent = state.mode === 'smartdns'
      ? 'YouTube в браузере (недоступно в SmartDNS)'
      : 'YouTube в браузере (только VLESS / прокси)';
  }
}

function updateComponentCounter() {
  const ids = ['chk-tray', 'chk-ag', 'chk-pac', 'chk-vpn-tun', 'chk-oc', 'chk-claude'];
  const cnt = ids.filter((id) => $(id).checked).length;
  $('txt-comp-count').textContent = `${cnt} / 6`;
  $('panel-pac-mode').classList.toggle('hidden', !$('chk-pac').checked);
  $('panel-claude-inputs').classList.toggle('hidden', !$('chk-claude').checked);
  updateYouTubePacState();
  updateVpnTunState();
}

function formatNodeOptionLabel(n) {
  const icon = n.stability === 'stable' ? '●' : (n.stability === 'cut60s' ? '✕' : '○');
  const parts = [`${icon} ${n.name || n.server}`];
  if (n.latencyMs > 0) parts.push(`${n.latencyMs} ms`);
  if (n.stability === 'stable') parts.push('стабильный >65с');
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
  sel.innerHTML = '';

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
  if (!app()) return;
  const src = splitSources($('txt-vless').value).join('\n');
  if (!isMultiNodeSource(src)) {
    state.nodesSource = '';
    renderNodeOptions([]);
    updateNodePickerVisibility();
    return;
  }
  try {
    const list = await app().ListNodes(src, !!probeGeo);
    if (Array.isArray(list) && list.length > 0) {
      state.nodesSource = src;
      renderNodeOptions(list);
      const stableCnt = list.filter((n) => n.stability === 'stable').length;
      const cutCnt = list.filter((n) => n.stability === 'cut60s').length;
      if (probeGeo) {
        setEndpointDisplay('ok', 'Узлы', `Загружено ${list.length} · стабильных: ${stableCnt}${cutCnt ? `, обрыв 60с: ${cutCnt}` : ''}`);
      }
    }
  } catch (e) {
    if (probeGeo) appendLog('Ошибка: ' + e);
  }
}

function collectRequest() {
  const isCustom = !$('txt-smartdns').classList.contains('hidden');
  const sdUrl = isCustom ? $('txt-smartdns').value.trim() : state.sdUrl;
  const typed = $('txt-vless').value.trim();
  const preservedSub = (state.savedSubUrl && (!typed || typed === state.savedEndpointUrl)) ? state.savedSubUrl : '';
  return {
    mode: state.mode,
    endpointInput: typed,
    subscriptionUrl: preservedSub,
    selectedNodeRaw: state.selectedNodeRaw,
    pinnedNode: state.pinnedNode,
    smartDnsUrl: sdUrl,
    tray: $('chk-tray').checked,
    antigravity: $('chk-ag').checked,
    browserPac: $('chk-pac').checked,
    youtubePac: $('chk-youtube-pac').checked,
    vpnTun: $('chk-vpn-tun').checked,
    vpnMode: state.vpnMode,
    pacMode: state.pacMode,
    openCode: $('chk-oc').checked,
    claudeDesktop: $('chk-claude').checked,
    claudeApiKey: $('txt-claude-key').value.trim(),
    claudeBaseUrl: $('txt-claude-base').value.trim(),
    claudeScheme: state.claudeScheme
  };
}

function updateStepRow(key, stepState, text) {
  const row = document.querySelector(`.step-row[data-step="${key}"]`);
  if (!row) return;
  row.setAttribute('data-state', stepState || 'idle');
  const stEl = row.querySelector('.step-status');
  if (stEl) stEl.textContent = text || '';
}

function applyLiveStatus(st) {
  if (!st) return;
  state.installed = !!st.installed;
  state.pacRunning = !!st.pacRunning;
  const uninstallBtn = $('btn-uninstall');
  if (uninstallBtn) uninstallBtn.disabled = state.busy || !state.installed;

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
      tip += ' (стабильный >65с)';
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

  const pacDot = $('dot-pac-state');
  const pacTxt = $('txt-pac-state');
  if (pacDot && pacTxt) {
    switch (st.pacState) {
      case 'browser':
        pacDot.className = 'sq-dot ok';
        pacTxt.textContent = st.youtubePac ? 'Браузеры + YT (:28081)' : 'Браузеры (:28081)';
        break;
      case 'ok':
        pacDot.className = 'sq-dot ok';
        pacTxt.textContent = st.youtubePac ? 'WinINet + YT (:28081)' : 'WinINet (:28081)';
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
  const vpnRow = $('row-vpn-state');
  const vpnDot = $('dot-vpn-state');
  const vpnTxt = $('txt-vpn-state');
  const elevBtn = $('btn-elevate-vpn');
  if (vpnRow && vpnDot && vpnTxt) {
    const showVpn = !!(st.vpnTun || st.tunActive);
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
      } else if (st.proxyRunning && !st.trayAdmin) {
        vpnDot.className = 'sq-dot warn';
        vpnTxt.textContent = 'Нужен UAC';
      } else {
        vpnDot.className = 'sq-dot warn';
        vpnTxt.textContent = 'Не запущен';
      }
      if (elevBtn) {
        elevBtn.classList.toggle('hidden', !!(st.tunActive || st.paused || state.isAdmin));
      }
    }
  }
  const rsBadge = $('txt-rulesets-badge');
  if (rsBadge && st.rulesetsTotal > 0) {
    rsBadge.textContent = `списки: ${st.rulesetsReady || 0}/${st.rulesetsTotal}`;
  }
  $('btn-install').textContent = st.installed ? 'Обновить' : 'Установить';
}

function refreshSidebarState(st) {
  state.installed = !!st.installed;
  state.isAdmin = !!st.isAdmin;
  const pacOkState = st.config?.pacMode === 'browser' ? 'browser' : 'ok';
  applyLiveStatus({
    installed: st.installed,
    proxyRunning: st.proxyRunning,
    pacRunning: st.pacRunning,
    activeNode: st.activeEndpoint || '',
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
  if (rt()) {
    rt().EventsOn('log:line', (line) => appendLog(line));
    rt().EventsOn('status:live', (st) => applyLiveStatus(st));
    rt().EventsOn('progress:update', (p) => {
      if (p) {
        $('prog-bar').style.width = `${p.percent || 0}%`;
        $('txt-progress-header').textContent = p.header || '';
      }
    });
    rt().EventsOn('step:update', (s) => {
      if (s && s.key) updateStepRow(s.key, s.state, s.text);
    });
    rt().EventsOn('update:progress', (p) => {
      if (p) {
        const mb = (p.downloadedBytes / 1048576).toFixed(1);
        const tot = p.totalBytes > 0 ? `/ ${(p.totalBytes / 1048576).toFixed(1)} МБ` : 'МБ';
        $('prog-bar').style.width = `${p.percent || 0}%`;
        $('txt-progress-header').textContent = `${p.percent}% · ${mb} ${tot}`;
        $('txt-last-log').textContent = `Загрузка: ${mb} ${tot} (${p.speedKbps} КБ/с)`;
      }
    });
  }

  document.querySelectorAll('[data-theme-btn]').forEach((b) => b.addEventListener('click', () => {
    applyTheme(b.dataset.themeBtn);
    app()?.SaveTheme(b.dataset.themeBtn);
  }));
  $('btn-minimize').addEventListener('click', () => rt()?.WindowMinimise());
  $('btn-close').addEventListener('click', () => rt()?.Quit());

  document.querySelectorAll('[data-mode]').forEach((b) => b.addEventListener('click', () => setMode(b.dataset.mode)));
  document.querySelectorAll('[data-sd-url]').forEach((b) => b.addEventListener('click', () => setSmartDnsPreset(b.dataset.sdUrl)));
  document.querySelectorAll('[data-pac-mode]').forEach((b) => b.addEventListener('click', () => setPacMode(b.dataset.pacMode)));
  document.querySelectorAll('[data-vpn-mode]').forEach((b) => b.addEventListener('click', () => setVpnMode(b.dataset.vpnMode)));
  $('txt-vless').addEventListener('input', updateEndpointSummary);
  $('txt-smartdns').addEventListener('input', updateEndpointSummary);

  ['chk-tray', 'chk-ag', 'chk-pac', 'chk-vpn-tun', 'chk-oc', 'chk-claude'].forEach((id) => {
    $(id).addEventListener('change', updateComponentCounter);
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
    } finally {
      setBusy(false);
    }
  });

  $('btn-elevate-vpn')?.addEventListener('click', async () => {
    if (state.busy || !app()) return;
    try {
      const res = await app().RequestElevation();
      if (res && !res.ok && res.message) appendLog('  [WARN] UAC: ' + res.message);
    } catch (e) {
      appendLog('Ошибка: ' + e);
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
    const val = $('sel-node').value;
    state.selectedNodeRaw = val;
    state.pinnedNode = !!val;
    if (state.busy || !app() || !state.pacRunning) return;
    setBusy(true);
    $('txt-progress-header').textContent = val ? 'Переключение узла...' : 'Подбор стабильного узла...';
    try {
      const res = await app().SelectNode(val, !!val);
      $('txt-progress-header').textContent = res && res.ok ? 'Готово' : 'Ошибка';
      const live = await app().GetLiveStatus();
      if (live) applyLiveStatus(live);
    } catch (e) {
      appendLog('Ошибка: ' + e);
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
      await refreshNodeList(true);
      $('txt-progress-header').textContent = 'Готово';
    } finally {
      setBusy(false);
    }
  });

  $('btn-test-stability').addEventListener('click', async () => {
    if (state.busy || !app()) return;
    setBusy(true);
    selectExecTab('log');
    $('txt-progress-header').textContent = 'Тест 68с...';
    try {
      const src = splitSources($('txt-vless').value).join('\n');
      const list = await app().TestNodesStability(src);
      if (Array.isArray(list) && list.length > 0) {
        state.nodesSource = src;
        renderNodeOptions(list);
      }
      const live = await app().GetLiveStatus();
      if (live) applyLiveStatus(live);
      $('txt-progress-header').textContent = 'Готово';
    } catch (e) {
      appendLog('Ошибка: ' + e);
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
      state.savedSubUrl = st.config.subscriptionUrl || '';
      state.savedEndpointUrl = st.config.endpointUrl || '';
      state.pinnedNode = !!st.config.pinnedNode;
      state.selectedNodeRaw = state.pinnedNode ? (st.config.endpointUrl || '') : '';
      state.nodesSource = (st.nodes && st.nodes.length) ? splitSources($('txt-vless').value).join('\n') : '';
      renderNodeOptions(st.nodes || []);
      updateNodePickerVisibility();
      if (isMultiNodeSource($('txt-vless').value) && hasRemoteSource($('txt-vless').value)) {
        refreshNodeList(false);
      }
      refreshSidebarState(st);
      const live = await app().GetLiveStatus();
      if (live) applyLiveStatus(live);
    } catch (e) {
      appendLog('Ошибка: ' + e);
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
      await app().RunConnectivityTest();
      $('txt-progress-header').textContent = 'Готово';
    } catch (e) {
      appendLog('Ошибка: ' + e);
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
      state.savedSubUrl = st.config.subscriptionUrl || '';
      state.savedEndpointUrl = st.config.endpointUrl || '';
      state.pinnedNode = !!st.config.pinnedNode;
      state.selectedNodeRaw = state.pinnedNode ? (st.config.endpointUrl || '') : '';
      state.nodesSource = (st.nodes && st.nodes.length) ? splitSources($('txt-vless').value).join('\n') : '';
      renderNodeOptions(st.nodes || []);
      updateNodePickerVisibility();
      if (isMultiNodeSource($('txt-vless').value) && hasRemoteSource($('txt-vless').value)) {
        refreshNodeList(false);
      }
      refreshSidebarState(st);
      const live = await app().GetLiveStatus();
      if (live) applyLiveStatus(live);
    } catch (e) {
      appendLog('Ошибка: ' + e);
    } finally {
      setBusy(false);
    }
  });

  $('btn-update').addEventListener('click', async () => {
    if (!state.availUpdate || state.busy) return;
    setBusy(true);
    selectExecTab('log');
    try {
      await app().DownloadAndApplyUpdate(state.availUpdate);
    } catch (e) {
      appendLog('  [FAIL] Ошибка обновления: ' + e);
    } finally {
      setBusy(false);
    }
  });

  if (app()) {
    const st = await app().GetInitialState();
    applyTheme(st.config.theme);
    $('version-label').textContent = `Установщик · v${st.version}`;
    if (st.config.mode === 'smartdns') setMode('smartdns');
    else setMode('vless');

    state.savedSubUrl = st.config.subscriptionUrl || '';
    state.savedEndpointUrl = st.config.endpointUrl || '';
    state.pinnedNode = !!st.config.pinnedNode;
    state.selectedNodeRaw = state.pinnedNode ? (st.config.endpointUrl || '') : '';
    if (st.config.subscriptionUrl) $('txt-vless').value = st.config.subscriptionUrl;
    else if (st.config.endpointUrl) $('txt-vless').value = st.config.endpointUrl;
    else if (st.happDiscovery?.subUrl) $('txt-vless').value = st.happDiscovery.subUrl;
    else if (st.happDiscovery?.endpointUrl) $('txt-vless').value = st.happDiscovery.endpointUrl;
    state.nodesSource = (st.nodes && st.nodes.length) ? splitSources($('txt-vless').value).join('\n') : '';
    renderNodeOptions(st.nodes || []);
    if (isMultiNodeSource($('txt-vless').value) && ((!st.nodes || st.nodes.length === 0) || hasRemoteSource($('txt-vless').value))) {
      refreshNodeList(false);
    }

    const savedSd = st.config.smartDnsUrl || 'smartdns://auto';
    const matching = Array.from(document.querySelectorAll('[data-sd-url]')).find((b) => b.dataset.sdUrl.toLowerCase() === savedSd.toLowerCase());
    if (matching) {
      setSmartDnsPreset(matching.dataset.sdUrl);
    } else {
      setSmartDnsPreset('custom');
      $('txt-smartdns').value = savedSd.replace(/^smartdns:\/\//i, '');
    }

    $('chk-tray').checked = st.config.components.tray;
    $('chk-ag').checked = st.config.components.antigravity;
    $('chk-pac').checked = st.config.components.browserPac;
    $('chk-youtube-pac').checked = !!st.config.components.youtubePac;
    $('chk-vpn-tun').checked = !!st.config.components.vpnTun;
    setPacMode(st.config.pacMode || 'browser');
    setVpnMode(st.config.vpnMode || 'ru-blocked');
    $('chk-oc').checked = st.config.components.openCode;
    $('chk-claude').checked = st.config.components.claudeDesktop;
    $('txt-claude-base').value = st.config.claudeBaseUrl || '';
    state.claudeScheme = st.config.claudeAuthScheme || 'bearer';
    $('btn-claude-scheme').textContent = state.claudeScheme === 'bearer' ? 'Схема: Bearer' : 'Схема: x-api-key';

    updateComponentCounter();
    updateEndpointSummary();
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
  }
}

window.addEventListener('DOMContentLoaded', init);

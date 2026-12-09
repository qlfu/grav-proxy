const SCHEME_BOUNDARY_RE = /(\s*;+\s*|\s+)((?:vless|https?|blook|socks5?|smartdns|tls|happ):\/\/)/gi;

function cleanEndpointRaw(raw) {
  return String(raw || '')
    .trim()
    .replace(/^["']+|["']+$/g, '')
    .replace(/\\u0026/g, '&')
    .replace(/\\\//g, '/');
}

function stripBrackets(host) {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function parsePort(raw, def) {
  const s = String(raw || '').trim();
  if (!s) return def >= 1 && def <= 65535 ? def : 0;
  if (!/^\d+$/.test(s)) return 0;
  const p = Number(s);
  return p >= 1 && p <= 65535 ? p : 0;
}

function parseIPv4(host) {
  const m = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/.exec(host);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  return octets.every((n) => n >= 0 && n <= 255) ? octets : null;
}

function parseIPv6(rawHost) {
  let host = stripBrackets(rawHost);
  if (!host || !host.includes(':')) return null;

  const lastColon = host.lastIndexOf(':');
  const tail = host.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    host = `${host.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const dblParts = host.split('::');
  if (dblParts.length > 2) return null;

  const parseGroups = (part) => {
    if (part === '') return [];
    const out = [];
    for (const seg of part.split(':')) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null;
      out.push(parseInt(seg, 16));
    }
    return out;
  };

  if (dblParts.length === 1) {
    const groups = parseGroups(dblParts[0]);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseGroups(dblParts[0]);
  const right = parseGroups(dblParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

function isIPv4Mapped(groups) {
  return (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  );
}

function isIPAddress(host) {
  const h = stripBrackets(host);
  return parseIPv4(h) !== null || parseIPv6(h) !== null;
}

function isUnspecifiedIP(host) {
  const h = stripBrackets(host);
  const v4 = parseIPv4(h);
  if (v4) return v4[0] === 0 && v4[1] === 0 && v4[2] === 0 && v4[3] === 0;
  const v6 = parseIPv6(h);
  if (!v6) return false;
  if (v6.every((g) => g === 0)) return true;
  return isIPv4Mapped(v6) && v6[6] === 0 && v6[7] === 0;
}

function isLoopbackHost(host) {
  const h = stripBrackets(host);
  if (h.toLowerCase() === 'localhost') return true;
  const v4 = parseIPv4(h);
  if (v4) return v4[0] === 127;
  const v6 = parseIPv6(h);
  if (!v6) return false;
  if (
    v6[0] === 0 && v6[1] === 0 && v6[2] === 0 && v6[3] === 0 &&
    v6[4] === 0 && v6[5] === 0 && v6[6] === 0 && v6[7] === 1
  ) {
    return true;
  }
  return isIPv4Mapped(v6) && (v6[6] >> 8) === 127;
}

function splitLineBySchemes(s) {
  const matches = Array.from(s.matchAll(SCHEME_BOUNDARY_RE));
  if (matches.length === 0) return [s];

  const parts = [];
  let prev = 0;
  for (const m of matches) {
    const loc0 = m.index;
    const sep = m[1];
    const nextScheme = m[2].toLowerCase();
    const cut = loc0 + sep.length;
    const hasSemi = sep.includes(';');
    const cur = s.slice(prev, loc0).trim();
    // Keep whitespace-separated http(s):// links inside vless:// #fragment intact unless separated by ';'.
    if (
      !hasSemi &&
      (nextScheme === 'http://' || nextScheme === 'https://') &&
      cur.length >= 8 &&
      cur.toLowerCase().startsWith('vless://') &&
      cur.includes('#')
    ) {
      continue;
    }
    if (prev < loc0) {
      parts.push(s.slice(prev, loc0));
    }
    prev = cut;
  }
  if (prev < s.length) {
    parts.push(s.slice(prev));
  }
  return parts;
}

export function splitSources(raw) {
  const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const out = [];
  const seen = new Set();

  const add = (item) => {
    let s = item.replace(/^[\s;]+|[\s;]+$/g, '');
    if (!s || s.startsWith('#')) return;
    if (/^blook:\/\/auto$/i.test(s)) s = 'blook://auto';
    if (seen.has(s)) return;
    seen.add(s);
    out.push(s);
  };

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    for (const part of splitLineBySchemes(line)) {
      add(part);
    }
  }
  return out;
}

function parseVlessEndpoint(clean) {
  const rawNoFrag = clean.split('#')[0];
  let u;
  try {
    u = new URL(rawNoFrag);
  } catch {
    return false;
  }
  if (u.protocol.toLowerCase() !== 'vless:') return false;
  const uuid = u.username.trim();
  const host = stripBrackets(u.hostname).trim();
  if (!uuid || !host || uuid.startsWith('${') || host.startsWith('${')) return false;
  if (isUnspecifiedIP(host)) return false;
  return parsePort(u.port, 443) > 0;
}

function parseUpstreamProxyEndpoint(clean) {
  let u;
  try {
    u = new URL(clean);
  } catch {
    return false;
  }
  const scheme = u.protocol.replace(/:$/, '').toLowerCase();
  if (scheme !== 'socks5' && scheme !== 'socks' && scheme !== 'http') return false;

  const host = stripBrackets(u.hostname).trim();
  if (!host || isUnspecifiedIP(host)) return false;

  const port = parsePort(u.port, scheme === 'http' ? 80 : 0);
  if (!port) return false;

  const isLoop = isLoopbackHost(host);
  if (scheme === 'http') {
    if (u.pathname && u.pathname !== '/') return false;
    const beforeHash = clean.split('#')[0];
    if (u.search || beforeHash.includes('?')) return false;
    const hasExplicitProxyPort = u.port !== '' && port !== 80 && port !== 443;
    const hasUser = u.username !== '' || u.password !== '';
    if (!isLoop && !isIPAddress(host) && !hasExplicitProxyPort && !hasUser) {
      return false;
    }
  }
  if (isLoop && (port === 28080 || port === 28081)) return false;
  return true;
}

function parseSmartDNSEndpoint(clean) {
  const low = clean.toLowerCase();
  if (low === 'smartdns://auto') return true;

  const inner = low.startsWith('smartdns://') ? clean.slice('smartdns://'.length).trim() : clean;
  if (!inner) return false;

  const lowInner = inner.toLowerCase();
  let host = '';
  let port = 0;

  if (lowInner.startsWith('https://')) {
    let u;
    try {
      u = new URL(inner);
    } catch {
      return false;
    }
    host = stripBrackets(u.hostname).trim();
    port = parsePort(u.port, 443);
  } else if (lowInner.startsWith('tls://')) {
    const rest = inner.slice('tls://'.length).trim();
    if (!rest) return false;
    if (isIPAddress(rest)) {
      host = stripBrackets(rest);
      port = 853;
    } else {
      let u;
      try {
        u = new URL(`http://${rest}`);
      } catch {
        return false;
      }
      if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.username || u.password) return false;
      host = stripBrackets(u.hostname).trim();
      port = parsePort(u.port, 853);
    }
  } else {
    let rest = inner;
    let hadUDP = false;
    if (lowInner.startsWith('udp://')) {
      hadUDP = true;
      rest = rest.slice('udp://'.length).trim();
    }
    if (!rest || rest.includes('://')) return false;
    if (isIPAddress(rest)) {
      host = stripBrackets(rest);
      port = 53;
    } else {
      let u;
      try {
        u = new URL(`http://${rest}`);
      } catch {
        return false;
      }
      if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.username || u.password) return false;
      host = stripBrackets(u.hostname).trim();
      if (!hadUDP && !isIPAddress(host)) return false;
      port = parsePort(u.port, 53);
    }
  }

  if (!host || !port) return false;
  return !isLoopbackHost(host) && !isUnspecifiedIP(host);
}

export function isDirectEndpointInput(typed) {
  const clean = cleanEndpointRaw(typed);
  if (!clean) return false;
  const low = clean.toLowerCase();
  if (low.startsWith('vless://')) return parseVlessEndpoint(clean);
  if (low.startsWith('socks5://') || low.startsWith('socks://') || low.startsWith('http://')) {
    return parseUpstreamProxyEndpoint(clean);
  }
  if (low.startsWith('smartdns://') || low.startsWith('tls://')) {
    return parseSmartDNSEndpoint(clean);
  }
  return false;
}

export function isMultiNodeSource(typed) {
  const items = splitSources(typed);
  if (items.length > 1) return true;
  if (items.length === 1) {
    const v = items[0];
    if (isDirectEndpointInput(v)) return false;
    return /^blook:\/\/auto$/i.test(v) || /^https?:\/\//i.test(v);
  }
  return false;
}

export function hasRemoteSource(typed) {
  return splitSources(typed).some(
    (v) => !/^blook:\/\/auto$/i.test(v) && !isDirectEndpointInput(v) && /^https?:\/\//i.test(v)
  );
}

export function describeSourceItem(s) {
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

export function classifyConnectivityResult(items) {
  if (!Array.isArray(items) || items.length === 0) return 'Ошибка';
  if (items.some((it) => !it || (!it.optional && !it.ok))) return 'С замечаниями';
  return 'Готово';
}

export function deriveNetMode(cfg) {
  if (cfg && cfg.mode !== 'smartdns' && cfg.components && cfg.components.vpnTun) {
    return 'vpn';
  }
  if (cfg && cfg.components && cfg.components.browserPac) {
    return 'pac';
  }
  return 'off';
}

export function resolveNetModeRequest({
  netMode,
  mode,
  pacMode,
  youtubePac,
  vpnMode,
  savedNonVpnMode
} = {}) {
  const normalized = netMode === 'vpn' || netMode === 'pac' || netMode === 'off' ? netMode : 'off';
  const isSmartDns = mode === 'smartdns';
  const effectiveNetMode = (isSmartDns && normalized === 'vpn')
    ? (savedNonVpnMode === 'off' ? 'off' : 'pac')
    : normalized;
  const resolvedPacMode = pacMode === 'system' ? 'system' : 'browser';
  const resolvedVpnMode = vpnMode === 'global' ? 'global' : 'ru-blocked';

  if (effectiveNetMode === 'vpn') {
    return {
      effectiveNetMode,
      browserPac: false,
      youtubePac: false,
      vpnTun: true,
      vpnMode: resolvedVpnMode,
      pacMode: resolvedPacMode
    };
  }
  if (effectiveNetMode === 'pac') {
    return {
      effectiveNetMode,
      browserPac: true,
      youtubePac: !isSmartDns && !!youtubePac,
      vpnTun: false,
      vpnMode: resolvedVpnMode,
      pacMode: resolvedPacMode
    };
  }
  return {
    effectiveNetMode: 'off',
    browserPac: false,
    youtubePac: false,
    vpnTun: false,
    vpnMode: resolvedVpnMode,
    pacMode: resolvedPacMode
  };
}

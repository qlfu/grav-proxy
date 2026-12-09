import test from 'node:test';
import assert from 'node:assert/strict';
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

test('splitSources preserves semicolons inside XHTTP extra, fragment, and proxy password', () => {
  const vlessSemi = 'vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&extra={"headers":{"Cookie":"a=1;b=2"}}#DE;Fast';
  const socksSemi = 'socks5://user:p;ss@203.0.113.10:1080';
  const happEnc = 'happ://crypt4/abc123';
  const smart = 'smartdns://https://dns.dns-ai.ru/dns-query';

  assert.deepEqual(splitSources(vlessSemi), [vlessSemi]);

  const combined = `${vlessSemi}; ${socksSemi};${happEnc}; ${smart}`;
  assert.deepEqual(splitSources(combined), [vlessSemi, socksSemi, happEnc, smart]);
});

test('splitSources preserves http(s):// inside vless fragment while still splitting explicit separators', () => {
  const vlessWithHTTPS = 'vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE Support https://t.me/mybot';
  const vlessWithHTTP = 'vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE Support http://t.me/mybot';
  const vless2 = 'vless://22222222-2222-3333-4444-555555555555@nl.example.com:443?security=tls#NL';

  assert.deepEqual(splitSources(vlessWithHTTPS), [vlessWithHTTPS]);
  assert.deepEqual(splitSources(vlessWithHTTP), [vlessWithHTTP]);
  assert.equal(isMultiNodeSource(vlessWithHTTPS), false);
  assert.equal(hasRemoteSource(vlessWithHTTPS), false);

  assert.deepEqual(splitSources(`${vlessWithHTTPS} ${vless2}`), [vlessWithHTTPS, vless2]);
  assert.deepEqual(splitSources(`${vlessWithHTTPS};${vless2}`), [vlessWithHTTPS, vless2]);
  assert.deepEqual(
    splitSources(`${vlessWithHTTPS};https://sub.example.com/list;${vless2}`),
    [vlessWithHTTPS, 'https://sub.example.com/list', vless2]
  );
  assert.deepEqual(
    splitSources('https://sub1.example.com/a https://sub2.example.com/b'),
    ['https://sub1.example.com/a', 'https://sub2.example.com/b']
  );
});

test('splitSources splits ;vless:// and trims trailing semicolons and normalizes blook://auto', () => {
  const v1 = 'vless://11111111-2222-3333-4444-555555555555@a.example.com:443#N1';
  const v2 = 'vless://22222222-2222-3333-4444-555555555555@b.example.com:443#N2';

  assert.deepEqual(splitSources(`${v1};${v2};`), [v1, v2]);
  assert.deepEqual(splitSources('blook://auto;'), ['blook://auto']);
  assert.deepEqual(splitSources('BLOOK://AUTO; \r\n blook://auto'), ['blook://auto']);
  assert.deepEqual(splitSources('# comment\nhttps://sub.example.com/a;\n; ;'), ['https://sub.example.com/a']);
});

test('isDirectEndpointInput distinguishes HTTP subscriptions from direct upstream proxies', () => {
  const directProxies = [
    'http://user:pass@1.2.3.4:8080',
    'http://alice:secret@proxy.example.com',
    'http://proxy.example.com:8080',
    'http://127.0.0.1:10809',
    'http://[::1]:10809',
    'http://203.0.113.20:8080',
    'http://203.0.113.20',
    'socks5://127.0.0.1:10808',
    'socks5://user:p;ss@203.0.113.10:1080',
    'socks://203.0.113.10:1080',
    'vless://11111111-2222-3333-4444-555555555555@de.example.com:443?type=xhttp&extra={"headers":{"Cookie":"a=1;b=2"}}#DE;Fast',
    'smartdns://auto',
    'smartdns://https://dns.dns-ai.ru/dns-query',
    'tls://dns.google'
  ];

  for (const u of directProxies) {
    assert.equal(isDirectEndpointInput(u), true, `expected direct endpoint: ${u}`);
    assert.equal(isMultiNodeSource(u), false, `expected non-multi-node for direct endpoint: ${u}`);
    assert.equal(hasRemoteSource(u), false, `expected non-remote-sub for direct endpoint: ${u}`);
  }

  const httpSubscriptions = [
    'http://sub/?token=123',
    'http://sub.example.com/sub',
    'http://sub.example.com:8080/sub',
    'http://sub.example.com/?token=123',
    'http://203.0.113.20:8080/?token=123',
    'http://sub.example.com:80',
    'http://sub.example.com:443',
    'http://sub.example.com',
    'http://alice:secret@sub.example.com/sub',
    'https://sub.example.com:8080'
  ];

  for (const u of httpSubscriptions) {
    assert.equal(isDirectEndpointInput(u), false, `expected HTTP subscription (not direct proxy): ${u}`);
    assert.equal(isMultiNodeSource(u), true, `expected node picker visible for subscription: ${u}`);
    assert.equal(hasRemoteSource(u), true, `expected remote source for subscription: ${u}`);
  }
});

test('isDirectEndpointInput rejects unspecified IPs (0.0.0.0, ::), self-loop ports, and malformed endpoints', () => {
  const rejected = [
    '',
    'http://0.0.0.0:8080',
    'http://[::]:8080',
    'http://[0:0:0:0:0:0:0:0]:8080',
    'http://[::ffff:0.0.0.0]:8080',
    'http://0:8080',
    'http://127.0.0.1:28080',
    'http://127.0.0.1:28081',
    'http://localhost:28080',
    'http://[::1]:28080',
    'socks5://0.0.0.0:1080',
    'socks5://[::]:1080',
    'socks5://127.0.0.1:28080',
    'socks5://127.0.0.1:28081',
    'socks5://127.0.0.1',
    'vless://11111111-2222-3333-4444-555555555555@0.0.0.0:443',
    'vless://11111111-2222-3333-4444-555555555555@[::]:443',
    'vless://de.example.com:443',
    'smartdns://0.0.0.0',
    'smartdns://::',
    'smartdns://https://0.0.0.0/dns-query',
    'tls://0.0.0.0:853',
    'tls://[::]:853',
    'tls://localhost:853'
  ];

  for (const u of rejected) {
    assert.equal(isDirectEndpointInput(u), false, `expected rejected direct endpoint: ${u}`);
  }
});

test('describeSourceItem labels source types accurately', () => {
  assert.equal(describeSourceItem('blook://auto'), 'Blook');
  assert.equal(describeSourceItem('vless://uuid@de.example.com:443#DE'), 'Ключ (de.example.com:443)');
  assert.equal(describeSourceItem('http://user:pass@1.2.3.4:8080'), 'Прокси');
  assert.equal(describeSourceItem('http://sub.example.com/?token=123'), 'sub.example.com');
});

test('classifyConnectivityResult maps check items to header status', () => {
  assert.equal(classifyConnectivityResult(null), 'Ошибка');
  assert.equal(classifyConnectivityResult(undefined), 'Ошибка');
  assert.equal(classifyConnectivityResult([]), 'Ошибка');
  assert.equal(
    classifyConnectivityResult([
      { name: 'Google', ok: true, optional: false },
      { name: 'Gemini', ok: false, optional: false }
    ]),
    'С замечаниями'
  );
  assert.equal(
    classifyConnectivityResult([
      { name: 'Google', ok: true, optional: false },
      { name: 'OptionalSvc', ok: false, optional: true }
    ]),
    'Готово'
  );
  assert.equal(
    classifyConnectivityResult([{ name: 'Google', ok: true, optional: false }]),
    'Готово'
  );
});

test('deriveNetMode maps persisted config components to unified net mode', () => {
  assert.equal(deriveNetMode(null), 'off');
  assert.equal(deriveNetMode({}), 'off');
  assert.equal(deriveNetMode({ mode: 'vless', components: { browserPac: false, vpnTun: false } }), 'off');
  assert.equal(deriveNetMode({ mode: 'vless', components: { browserPac: true, vpnTun: false } }), 'pac');
  assert.equal(deriveNetMode({ mode: 'vless', components: { browserPac: false, vpnTun: true } }), 'vpn');
  assert.equal(deriveNetMode({ mode: 'vless', components: { browserPac: true, vpnTun: true } }), 'vpn');
  assert.equal(deriveNetMode({ mode: 'smartdns', components: { browserPac: true, vpnTun: true } }), 'pac');
  assert.equal(deriveNetMode({ mode: 'smartdns', components: { browserPac: false, vpnTun: true } }), 'off');
  assert.equal(deriveNetMode({ mode: 'smartdns', components: { browserPac: true, vpnTun: false } }), 'pac');
});

test('resolveNetModeRequest resolves off, pac, pac+yt, vpn modes, and SmartDNS fallbacks', () => {
  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'off',
      mode: 'vless',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'off',
      browserPac: false,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'pac',
      mode: 'vless',
      pacMode: 'system',
      youtubePac: false,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'pac',
      browserPac: true,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'system'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'pac',
      mode: 'vless',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'pac',
      browserPac: true,
      youtubePac: true,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'vpn',
      mode: 'vless',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'vpn',
      browserPac: false,
      youtubePac: false,
      vpnTun: true,
      vpnMode: 'ru-blocked',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'vpn',
      mode: 'vless',
      pacMode: 'system',
      youtubePac: true,
      vpnMode: 'global',
      savedNonVpnMode: 'off'
    }),
    {
      effectiveNetMode: 'vpn',
      browserPac: false,
      youtubePac: false,
      vpnTun: true,
      vpnMode: 'global',
      pacMode: 'system'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'vpn',
      mode: 'smartdns',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'pac',
      browserPac: true,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'vpn',
      mode: 'smartdns',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'global',
      savedNonVpnMode: 'off'
    }),
    {
      effectiveNetMode: 'off',
      browserPac: false,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'global',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'vpn',
      mode: 'smartdns',
      pacMode: 'browser',
      youtubePac: true,
      vpnMode: 'ru-blocked'
    }),
    {
      effectiveNetMode: 'pac',
      browserPac: true,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'browser'
    }
  );

  assert.deepEqual(
    resolveNetModeRequest({
      netMode: 'pac',
      mode: 'smartdns',
      pacMode: 'system',
      youtubePac: true,
      vpnMode: 'ru-blocked',
      savedNonVpnMode: 'pac'
    }),
    {
      effectiveNetMode: 'pac',
      browserPac: true,
      youtubePac: false,
      vpnTun: false,
      vpnMode: 'ru-blocked',
      pacMode: 'system'
    }
  );
});

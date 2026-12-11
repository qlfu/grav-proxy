# История изменений (`CHANGELOG`)

**Русский** · [English](./CHANGELOG.en.md)

## `v2.4.0` — Сброс лимита и автоперезапуск OpenCode на выделенном прокси-контуре

- **Изолированный прокси для OpenCode (`internal/config`, `internal/engine`, `internal/tray`, `internal/patcher`, `main.go`)**:
  - OpenCode переведён на отдельный локальный порт `127.0.0.1:28082` (`openCodeProxyPort`) с собственным `engine.Manager` (`ocMgr`) и привязкой к физическому интерфейсу (`BindPhysical`) при активном TUN VPN — смена узла для OpenCode больше не разрывает Antigravity, браузерный PAC, Claude Desktop и TUN на `:28080`.
  - В `main.go --launch opencode` и `patcher.ConfigureOpenCode` настроена передача `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `--proxy-server` и `opencode-cli.exe service set env` на выделенный порт `:28082`.
- **Сброс лимита и перезапуск OpenCode одной кнопкой (`internal/opencode`, `internal/pac`, `internal/tray`, `app.go`, `frontend/`)**:
  - В контекстном меню трея (**«Сбросить лимит OpenCode»**) и в главном окне (**«Сбросить лимит»** / **«Сброс»**) добавлена кнопка сброса (`POST /_ctl/opencode-reset`).
  - Текущий узел и его выходной IP (`/32` IPv4 / `/64` IPv6) отмечаются в `opencode-egress.json` до `00:00 UTC`, после чего в пуле подбирается незабаненный узел с проверкой через `cloudflare.com/cdn-cgi/trace`, `api64.ipify.org` и `https://opencode.ai/`.
  - Перед перезапуском OpenCode выполняется остановка (`opencode-cli.exe service stop` и завершение `OpenCode.exe`), очистка маркеров лимита и сообщений `provider.free-limit` в `drafts.sqlite` и `opencode.db` на чистом Go (`modernc.org/sqlite`, `CGO_ENABLED=0`) и повторный запуск приложения.

---

## `v2.3.3` — Настраиваемый путь запуска Antigravity и автовыбор `1` для внешних лаунчеров

- **Свой путь запуска Antigravity (`internal/config`, `internal/patcher/ag_launch.go`, `main.go`, `app.go`, `frontend/`)**:
  - Под компонентом **Antigravity (2.0, IDE и CLI)** добавлен выбор папки или `.exe`/`.cmd`/`.bat` файла запуска (`antigravityLaunchPath` в `config.json`, кнопки **«Папка»**, **«Файл»**, **«Сброс»** и живой предпросмотр резолва).
  - При указании каталога (например, `dist` от `AntigravityUnlock`) автоматически выбирается `AntigravityUnlock.exe` / `Antigravity.exe` / `Antigravity IDE.exe` / `ag_launch.exe` или единственный исполняемый файл в папке.
- **Автонажатие `1` при запуске через wrapper (`main.go`, `frontend/`)**:
  - При запуске внешнего лаунчера (`AntigravityUnlock.exe` и др.) с включённым **«Автонажатие «1» при запуске»** (`antigravityAutoConfirm`, по умолчанию `true`) `GravProxy --launch antigravity` передаёт `1\r\n` в предзаполненный pipe `stdin`, запускает процесс без лишнего консольного окна (`CREATE_NO_WINDOW`) и прокидывает `AGY_GRAVPROXY_URL`, `AG_LS_PROXY`, `HTTP_PROXY`/`HTTPS_PROXY` на локальный порт прокси.
  - В CLI добавлены флаги `--ag-launch-path=...`, `--ag-auto-confirm` / `--no-ag-auto-confirm` для `install`/`repatch` и отображение `AG launch:` в `--cli status`.
  - В `isAntigravityAppTarget` добавлено распознавание legacy-ярлыков `ag_launch.exe` при патчинге ярлыков.

---

## `v2.3.2` — Единый режим «Браузеры и система», авто-UAC для TUN и удаления, фиксы сна, Google Drive и Muse AI

- **Единый выбор маршрутизации браузеров и системы (`frontend/`, `app.go`, `internal/tray`)**:
  - Конфликтующие чекбоксы Browser PAC и VPN (TUN) объединены в один взаимоисключающий переключатель **«Браузеры и система»** (`Выкл` / `PAC (без UAC)` / `VPN (TUN · UAC)`); при включённом TUN VPN в любом режиме (`ru-blocked` или `global`) браузерный PAC автоматически отключается, а при отказе от UAC браузеры остаются без проксирования вместо тихого переключения на PAC.
- **Автоматический запрос UAC для установки, включения и удаления TUN VPN (`main.go`, `app.go`, `internal/patcher/elevation.go`, `internal/patcher/browser_pac.go`)**:
  - Добавлены elevated-помощники `--setup-vpn [--no-autostart]` и `--cleanup-elevated` (через `ShellExecuteExW` с ожиданием завершения `LaunchElevatedWait` и проверкой интерактивного пользователя `VerifySameInteractiveUser`), чтобы не запускать установщик вручную от администратора ни при настройке TUN VPN, ни при нажатии **«Удалить»** (полная очистка `%ProgramFiles%\GravProxy`, задачи `GravProxyTray` и защищённых ярлыков в `ProgramData`).
  - Исправлена ошибка кода 4 при установке защищённой копии в `Program Files`: в `SetAdminOnlyFileDACL` добавлены права `READ_CONTROL | FILE_READ_ATTRIBUTES` и удержание `runtime.KeepAlive`, в `readRegularFileNoReparse` — `FILE_SHARE_DELETE`; `restoreBrowserPACFlagsWith` сначала проверяет ярлыки только на чтение и не прерывает удаление на неизменённых ярлыках `ProgramData`.
- **Надёжность TUN VPN, маршрутизация и обход (`internal/engine`, `internal/pac`, `internal/tray`, `internal/patcher`)**:
  - В TUN VPN (`ru-blocked` и `global`) заблокирован проксируемый QUIC (`udp:443`) для всех не-HTTP upstream-узлов, чтобы браузеры корректно переходили на TCP поверх туннеля.
  - Исправлено восстановление TUN после выхода из сна и смены сети: служба трея ожидает появления физического интернета и переподключает текущий узел без его бана.
  - В режиме `global` добавлены `VPNTelegramCIDRs` и `pac.YouTubeDomains` перед правилами `geoip-ru -> direct-out` (устраняет таймауты Telegram DC и российских GGC-кешей); отключены ANSI-коды цветов в логах `sing-box` (`DisableColor = true` + очистка в адаптере логов).
  - Добавлены домены **Google Drive / GGC video** (`drive.google.com`, `c.drive.google.com`, `drive.usercontent.google.com`, `docs.googleusercontent.com`) для корректной работы видео Google Drive и `yt-dlp`, домены **Muse AI / Meta AI** (`muse.ai`, `meta.ai`, `api.meta.ai`, `meta.com`, `llama.com`, `api.llama.com`, `fbsbx.com`), а также поиск встроенного CLI **OpenCode Desktop** (`ai.opencode.desktop\resources\opencode-cli.exe`).

---

## `v2.3.1` — Аудит безопасности, усиление автообновителя, TUN VPN, стабильности и UI

- **Безопасность автообновителя, elevated-путей, control-API и автозапуска (`internal/updater`, `internal/pac`, `internal/patcher`, `app.go`, `SECURITY.md`, `.github/workflows/release.yml`)**:
  - Автообновитель переведён в режим fail-closed: строгий HTTPS allowlist доменов и путей GitHub (порт 443, запрет non-ASCII, userinfo, path traversal и CDN как начального URL), проверка каждого шага редиректов (блокировка downgrade `HTTPS → HTTP`, лимит 10), лимит размера `256 MiB`, обязательная верификация `SHA-256` (`digest` API, `GravProxy.exe.sha256` / `SHA256SUMS.txt` или fallback из release notes при отсутствии checksum-ассетов) и заголовка `PE/EXE` перед заменой бинарника, перепроверка и откат вторичных копий без TOCTOU.
  - Закрыты elevated LPE/TOCTOU-векторы: рестарт обновлённого бинарника вне `Program Files` и перезапуск Happ GUI из elevated-режима выполняются строго через де-элевацию (`StartProcessDeElevated`); handle-based ACL (`CreateFile(..., FILE_FLAG_OPEN_REPARSE_POINT)` + `SetSecurityInfo`), строгая проверка `IsAdminProtectedPath` (`DRIVE_FIXED` + `FILE_PERSISTENT_ACLS` + `\Device\Harddisk*` + запрет корня тома), защита от Over-The-Shoulder UAC, изоляция elevated `CleanupStalePartFiles` в `.staging`, запрет `MOVEFILE_DELAY_UNTIL_REBOOT` и `Remove-Item -Recurse` на пользовательских каталогах.
  - Токен локального HTTP control-API усилен до 256 бит (32 байта CSPRNG, 64 hex-символа) с блокировкой `LockFileEx` от split-brain; в режиме **VPN (TUN)** копия бинарника устанавливается в `%ProgramFiles%\GravProxy\GravProxy.exe` с DACL только для администраторов/SYSTEM и запускается через XML-задачу Планировщика заданий (`GravProxyTray`, `LogonTrigger` текущего пользователя, `InteractiveToken`, `RunLevel: HighestAvailable`).
  - CI-сборка фронтенда переведена на строгий `npm ci` с запуском JS-тестов (`node --test`) и явной проверкой `$LASTEXITCODE`.
- **Надёжность движка, TUN VPN, трея, парсеров и тестов (`internal/engine`, `internal/tray`, `internal/happ`, `internal/config`, `app.go`, `main.go`)**:
  - В TUN и пробах `sing-box` прямой DNS переведён с захардкоженного `77.88.8.8:53` на системный `local-dns` (`type: "local"`), добавлен кэш валидации `.srs` (`IsValidSRSFile`), динамическая привязка физического NIC для Xray (`RegisterDialerController` + переподключение TUN при смене адаптера без бана узла), защита от паники `xray-core` на невалидном IDNA/UTF-8 в XHTTP и закрытие гонки глобального `internet.dnsClient`.
  - Усилены `SmartDNSRelay` (обработка `NOERROR`/NODATA, очистка кэша при смене `deadIPs`), `ResolveIPv4BypassTUN` (параллельный опрос DNS), `Тест 68с` (TTL-защита `MergeStabilityCache`, обработка ошибок чтения), парсер `happ.go` (JSON-экранированные `vless://`, `.ini` `key=vless://`, Happy Eyeballs через `Dialer.Control`).
  - В трее: отменяемый семафор `recoverSem` для `/_ctl/*`, проброс `stopCtx` в `StartWithOptionsContext`, немедленное восстановление System PAC в `WM_ENDSESSION` и корректное восстановление корпоративного PAC при активном `PROXY_TYPE_PROXY`, `ChangeWindowMessageFilterEx` для `TaskbarCreated` в elevated-режиме, синхронизация `Shell_NotifyIconW` (`trayIconMu`) и полная изоляция юнит-тестов (без записи в `HKCU`, живых портов и DNS).
- **Исправления интерфейса установщика (`frontend/`)**:
  - Синхронизирован парсер источников `frontend/src/sources.js` с `happ.go` (корректная обработка `;` внутри XHTTP `extra`/фрагментов/паролей и `isDirectEndpointInput`), сохранение закреплённого узла при переключении вкладок `VLESS ↔ SmartDNS`, проверки результатов `RunConnectivityTest`/`DownloadAndApplyUpdate`, контраст `--danger-text` по WCAG AA (`5.73:1`), сохранение `localStorage['gravproxy.pacPrefs']`, стили `:disabled` и синхронизация версии `frontend/package-lock.json` (`2.3.1`).

---

## `v2.3.0` — Встроенный режим Split-Tunnel TUN VPN (обход блокировок РФ для всех приложений)

- **Встроенный виртуальный сетевой адаптер `Wintun` без внешних DLL (`internal/engine/tun.go`, `internal/engine/engine.go`, `internal/engine/xray.go`)**:
  - В `minimalSingBoxContext` подключён `protocol/tun` (`sing-tun v0.9.7` со встроенной в память `wintun.dll`, `stack: "system"`, `172.19.0.1/30`, `mtu: 1400`, `auto_route: true`) — работает поверх любого узла VLESS / Reality / gRPC / WS / Upstream и **Blook VPN (`XHTTP`)** через внутренний loopback SOCKS5+UDP мост `xray-core` (`BuildXraySocksConfig`).
  - Раздельный DNS без FakeIP (`remote-dns` Cloudflare DoH `1.1.1.1` через `vps-out` для заблокированных доменов, `direct-dns` `77.88.8.8` через `direct-out` для РФ и локальных адресов) + автоматическая защита от петель (исключение `/32` активного VPS-сервера и `ip_is_private`, а также сохранение локального прокси `127.0.0.1:28080` и PAC `:28081` для Antigravity, OpenCode и Claude Desktop).
- **Автозагрузка и кэширование актуальных списков блокировок РФ с GitHub (`internal/engine/rulesets.go`)**:
  - Автоматическое скачивание и 24-часовое кэширование бинарных `.srs` rule-sets в `%LOCALAPPDATA%\GravProxy\rulesets\`: `Re-filter` (домены + IP/CIDR), `itdoginfo/allow-domains` (`russia_inside.srs`), `SagerNet/sing-geosite` (`geosite-category-ru.srs`) и `SagerNet/sing-geoip` (`geoip-ru.srs`) с проверкой заголовка `SRS` и встроенным fallback-списком на случай офлайн-старта.
  - Два режима маршрутизации:
    1. **«Заблокированное в РФ» (`ru-blocked`, по умолчанию)**: через VPN идут только заблокированные в РФ домены и IP (YouTube, Discord, Meta, X, AI-сервисы, Re-filter, itdog); российские сайты, банки, игры, LAN и RustDesk идут напрямую (`DIRECT`).
    2. **«Весь мир (кроме РФ)» (`global`)**: весь зарубежный трафик идёт через VPN, а `.ru/.рф/.by`, `geosite-ru`, `geoip-ru` и LAN идут напрямую.
- **UAC-повышение прав, автозапуск без окна UAC и интерфейс (`internal/patcher/elevation.go`, `internal/tray`, `app.go`, `frontend/`)**:
  - Добавлен компонент **«Режим VPN (TUN — обход блокировок РФ)»** в GUI (с переключателем режимов, кнопкой **«Обновить списки»**, индикатором **TUN VPN** в сайдбаре и CLI-флагами `--vpn-tun`, `--no-vpn-tun`, `--vpn-mode=ru-blocked|global`).
  - При установке с TUN автоматически запрашивается UAC для `--tray` (а при запуске от администратора создаётся задача Планировщика `GravProxyTray` с `RL HIGHEST`, чтобы VPN стартовал после входа в Windows без всплывающего UAC); обычные режимы без TUN по-прежнему работают без прав администратора.

---

## `v2.2.1` — Разблокировка Antigravity CLI (`agy.exe`) и Antigravity IDE

- Добавлен поиск, патч `AG_LS_PROXY`, автоперепатч и запуск `--launch antigravity-ide` для **Antigravity IDE** (`%LOCALAPPDATA%\Programs\Antigravity IDE`) и **Antigravity CLI** (`agy.exe` + пользовательская переменная `HKCU\Environment\AG_LS_PROXY`).

---

## `v2.2.0` — Объединённый пул источников (`Happ + Blook + ключи`)

- Многострочное поле источников (`<textarea>`) и кнопка **«Все»**: одновременный опрос и выбор лучшего чистого/стабильного сервера сразу из подписок Happ, Blook VPN (`blook://auto`) и ручных `vless://` ключей (round-robin отбор с дедупликацией).

---

## `v2.1.4` — Chrome Remote Desktop в PAC

- В `pac.DefaultDomains` добавлены домены `remotedesktop.google.com`, `remoting-pa`, `instantmessaging-pa`, `talkgadget.google.com`, `webrtc.goog` для работы Chrome Remote Desktop без системного VPN.

---

## `v2.1.3` — Очистка списка узлов для одиночных ключей

- Скрытие селектора узлов при использовании одного `vless://` ключа и автоматическая очистка устаревшего кэша узлов подписки.

---

## `v2.1.2` — Выбор узла в GUI, проверка удержания 68с и приоритет стабильных серверов

- **Выбор узла прямо в интерфейсе (`frontend/`, `app.go`, `internal/pac`, `internal/tray`)**:
  - Под строкой ввода VLESS / подписки добавлен выпадающий список узлов с режимом **«★ Авто (лучший стабильный)»**, ручным закреплением любого узла (`pinnedNode`) и кнопками **«Узлы»** (быстрая проверка GeoIP + пинга) и **«Тест 65с»** (параллельный 68-секундный тест удержания тихого TLS-соединения).
  - Добавлен локальный контрольный эндпоинт `/_ctl/switch`: выбор узла в списке мгновенно переключает работающий прокси `:28080` без переустановки и перезапуска трея; в сайдбаре возле активного узла отображается индикатор стабильности (`●` / `✕`).
- **Автоматический отбор стабильных узлов без 60-секундного обрыва (`internal/engine/stability.go`, `internal/tray/tray.go`, `internal/happ/blook.go`)**:
  - Добавлен кэш стабильности `%LOCALAPPDATA%\GravProxy\node-stability.json` (TTL 24 ч) и параллельный тест удержания `ProbeIdleStability` (68 сек к `daily-cloudcode-pa.googleapis.com:443` + повторный запрос по тому же TLS-сокету).
  - Ранжирование (`ApplyStabilityAndSort`, `OrderNodesByStability`, `buildNodeOptions`) гарантирует, что чистые узлы с подтверждённым удержанием `>65с` (`● стабильный`) всегда находятся **вверху списка**, а узлы, рвущие тихие стримы на 60с (`✕ обрыв 60с`), уходят вниз и пропускаются при автоподборе.
  - Через 12 сек после старта `--tray` служба в фоне (если активный узел не закреплён вручную и ещё не подтверждён стабильным) проверяет удержание на текущем узле и топ-кандидатах и автоматически переходит на стабильный сервер без 60с-обрыва.
  - В `internal/happ/blook.go` обновлён базовый порядок зон (`waw`, `tll`, `vno`, `rix`, `hel`, `cdg` выше `fra`/`ams`/`arn`/`lhr`/`jfk`) и добавлены явные пометки `[pool]` / `[h3]` для вторичных записей в списке.

---

## `v2.1.1` — Стабильность длинных SSE-стримов, прямой режим при активном VPN и опциональный YouTube в PAC

- **Устранение зависаний и обрывов длинных SSE-стримов Antigravity (`internal/engine`)**:
  - В `xray-core` (`internal/engine/xray.go`) добавлена явная политика сессий `xraySessionPolicy` (`Handshake: 60s`, `ConnectionIdle: 900s`, `UplinkOnly: 5s`, `DownlinkOnly: 10s`), TCP keepalive на сокете (`TcpKeepAliveIdle: 15s`, `TcpKeepAliveInterval: 10s`) и принудительный `xmux.HKeepAlivePeriod = 15s` для XHTTP-подключений.
  - В `sing-box` (`internal/engine/engine.go`) добавлены `tcp_keep_alive: "15s"` и `tcp_keep_alive_interval: "10s"` на все исходящие outbound-подключения (`vless`, `direct`, `socks`, `http`, `smartdns`), а также `idle_timeout: "15s"` / `ping_timeout: "15s"` на `grpc` и `http`/`h2` транспортах.
  - Нижний порог `xmux.maxConnections` для XHTTP повышен до `4-6` (если подписка задаёт `3-3` без `maxConcurrency`), чтобы пиковая нагрузка браузера не душила долгие SSE-стримы IDE.
- **Автоматический прямой режим при активном системном VPN (`KindDirect`, `internal/tray`, `internal/happ`, `internal/engine`)**:
  - Устранено двойное туннелирование (`GravProxy XHTTP` поверх активного системного VPN, например Blook VPN TUN), которое вызывало обрывы `unexpected EOF` и `stream idle timeout (10m0s)`.
  - При обнаружении активного VPN-туннеля (`matchVPNTunnelInterface` — `198.18.0.0/15` и известные TUN-интерфейсы с исключением `vEthernet`/`WSL`/`Docker`/`Hyper-V`) трей проверяет прямой выход (`checkDirectVPNRoute`: `EvalGoogleGeo` + `daily-cloudcode-pa.googleapis.com` + `api.anthropic.com`). Если внешний VPN уже даёт чистый GeoIP, локальный прокси `:28080` автоматически переключается на `Прямой (VPN: <имя>)` (`KindDirect`), а при отключении VPN мгновенно возвращается на VLESS / SmartDNS.
- **Опциональный YouTube в браузерном PAC (`youtubePac`, по умолчанию выкл.)**:
  - Под компонентом Browser PAC добавлена настройка **«YouTube в браузере (только VLESS / прокси)»** (`--youtube-pac` / `--no-youtube-pac` в CLI): добавляет в `/proxy.pac` домены `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtubei.googleapis.com`, `jnn-pa.googleapis.com`, `youtube-nocookie.com`.
  - В режиме `SmartDNS` опция автоматически отключается (SNI-прокси не обслуживают видеопоток `googlevideo.com`); статус `+ YT` отображается в сайдбаре.

---

## `v2.1.0` — Глубокий рефакторинг, сжатие бинарника на 39%, ускорение пробинга и повышение надёжности

- **Уменьшение бинарника на 38.9% (`52.79 MB` → `32.28 MB`, `-346` Go-пакетов)**:
  - В `internal/engine/engine.go` удалён `sing-box/include` — собран минимальный явный реестр `minimalSingBoxContext` (только `mixed`, `direct`/`vless`/`socks`/`http`, `local`/`udp`/`https`/`tls` DNS без `tun`, `gvisor`, `wintun`, `tor`, `ssh`, `wireguard`, `tailscale`, `quic`, `vmess`, `trojan`, `shadowsocks`).
  - В `internal/engine/xray.go` удалён `xray-core/infra/conf/serial` и `app/dns` — Xray-конфиг (`XHTTP` / `Reality` / `TLS`) собирается напрямую в protobuf (`BuildXrayConfig`), снят тег сборки `with_quic` (достаточно `-tags "with_utls"`).
- **Ускорение пробинга и стабильность ядра (`internal/engine`)**:
  - `Manager.Start`/`Stop` сериализованы через `opMu` с откатом на предыдущий активный узел при ошибке переключения на том же порту.
  - Параллельный пробинг 4 URL в `probeOneSmartDNS`, конкурентный `waitPortsReady` с `ctx.Done()`, единый `probeNodeBatch` с ранней отменой медленных проб в батче после 3 чистых rank-5 узлов и пропуском лишней Xray-группы.
  - В `SmartDNSRelay` добавлены `closeOnce` + отмена контекста, защита `dohClientForIP` от утечек после `Close()`, ограниченный кэш (`2048` записей с вытеснением) и фоновое самовосстановление пула SNI-прокси с троттлингом (45 с).
- **Трей, фейловер и автопоиск (`internal/tray`, `internal/happ`)**:
  - Исправлен single-instance `CreateMutex` (`ERROR_ALREADY_EXISTS`), `stopOnce`, гонка раннего завершения до создания окна и атомарный `activeService`.
  - Сериализованы `failoverOrRepick` / `recoverProxy` (`recoverMu` + `TryLock`), добавлен экспоненциальный backoff (`15s → 30s → 60s → 120s`), 5-минутный TTL-бан упавших узлов (без пинг-понга A↔B), rate-limit на `FindHappConfig` (2 мин) и `watchInFlight` на тикер `appwatch`.
  - В `logbuf.go` сериализована ротация файла (`fileMu`); в `netwatch.go` отключены редиректы и добавлен фолбэк на `generate_204`; в `happ.go` ускорен параллельный опрос локальных портов (с исключением `:28080`) и убран повторный парсинг узлов.
- **PAC, патчер, апдейтер и конфиг (`internal/pac`, `internal/patcher`, `internal/updater`, `internal/config`)**:
  - Исправлено предупреждение `go vet` по `unsafe.Pointer` в WinINet PAC (`runtime.Pinner`/`KeepAlive`), кэшируются предсобранные `[]byte` PAC-скрипты, добавлены таймауты на `http.Server`.
  - Устранены 4 перманентные утечки `syscall.NewCallback` (`enumTopLevelWindows`), объединён снапшот процессов (`enumProcesses`), повреждённые JSON-бэкапы больше не перезатираются.
  - Исправлена потенциальная nil-паника в `updater.go`, проверка SHA-256 и заголовка `MZ` переведена в потоковый режим; `config.SaveToDir` стал атомарным (`MoveFileEx` с ретраями).
- **Приложение, CLI и GUI (`app.go`, `main.go`, `frontend/`)**:
  - Устранена гонка старта `liveStreamLoop` (`uiReady`), дедуплицировано чтение конфига и отправка `status:live`, единый keep-alive `trayClient`, исправлен `SaveTheme` до установки, очистка устаревшего `SubscriptionURL`, `Repatch` при смене `BrowserPAC`, очистка `.old.*` при старте и корректный код возврата `--cli test`.
  - В интерфейсе добавлена кнопка **«Пауза / Возобновить»** в сайдбаре, `appendLog` переведён на массив + `requestAnimationFrame`, добавлена защита от двойного клика и обработка ошибок на всех кнопках.

---

## `v2.0.8` — Автоперепатч при обновлении приложений и проксирование GitHub

- **Фоновое отслеживание обновлений и автоперепатч (`internal/tray/appwatch.go`)**:
  - Трей-сервис `GravProxy --tray` проверяет установленные цели через 6 сек после запуска и каждые 15 сек, сохраняя `(Size, ModTimeUnix)` и версию Antigravity в `%LOCALAPPDATA%\GravProxy\watch-state.json`.
  - Автоматически обнаруживает обновление **Antigravity** (`version`, `language_server*.exe`, `agy*.exe`, `Antigravity.lnk`), **OpenCode** (`OpenCode.exe`, `OpenCode.lnk`) и сброс флагов **Browser PAC** (ярлыки браузеров и `HKCU\...\Run\Gemini`), выдерживает паузу стабильности (дебаунс), перепатчивает на месте без принудительного закрытия приложений, пишет событие `[PATCH]` в журнал и показывает уведомление в трее.
- **Быстрые обновления и загрузки с GitHub через локальный прокси (`internal/updater`, `internal/pac`)**:
  - Встроенный апдейтер теперь использует локальный прокси `127.0.0.1:28080` в первую очередь и для проверки релизов (`CheckLatest`), и для скачивания (`DownloadAndVerify`), с автоматическим откатом на прямое подключение при недоступности прокси.
  - В PAC-маршрутизатор добавлены домены GitHub и CDN релизов (`github.com`, `api.github.com`, `codeload.github.com`, `uploads.github.com`, `githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com`, `githubassets.com`, `github.githubassets.com`), ускоряя скачивание релизов в браузере без системного VPN.

---

## `v2.0.7` — Исправление выезда правой колонки GUI за границы окна

- **Вёрстка правой панели и полосы превью лога (`frontend/src/style.css`)**:
  - Заданы явные `grid-template-columns: minmax(0, 1fr)` и `grid-template-rows: ... minmax(0, 1fr)` для `.window`, `.left-pane` и `.right-pane`, чтобы неявная `auto`-колонка не расширялась шире окна при длинных строках лога во время установки.
  - Добавлены `min-width: 0; max-width: 100%; overflow: hidden` для `.sidebar-exec`, `.panel-steps`, `.log-drawer` и `.log-preview-btn`, а также `flex: 1 1 0; min-width: 0` для `.last-log-text` и обрезка многоточием `...` на строках сайдбара и шагов — кнопки **«Сменить»**, **«Открыть»**, **«Лог →»** и статусы `готово` / `9/9 OK` больше не выходят за рамки окна даже на минимальной ширине `780×620`.

---

## `v2.0.6` — Browser PAC без WinINet (полная совместимость с Blook VPN и другими VPN)

- **Режим Browser PAC через флаги браузеров (`pacMode: "browser"`, по умолчанию для новых установок)**:
  - Вместо записи `AutoConfigURL` в системный реестр WinINet GravProxy прописывает `--proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2` напрямую в пользовательские ярлыки Chromium-браузеров и **Gemini Desktop** (`Chrome`, `Edge`, `Brave`, `Yandex`, `Vivaldi`, `Opera`, `Arc`, `Gemini.exe`), в пользовательские URL-обработчики `HKCU\Software\Classes\<ProgId>\shell\open\command` (строго перед `--single-argument`) и в автозапуск `HKCU\...\Run\Gemini` — без прав администратора.
  - Системный WinINet остаётся полностью чистым, поэтому **Blook VPN** и другие VPN-клиенты больше не показывают предупреждение *«Обнаружен сторонний прокси»* при подключении.
  - Все исходные аргументы, URL-обработчики и записи автозапуска сохраняются в `%LOCALAPPDATA%\GravProxy\browser-pac-backup.json` и полностью откатываются при переключении обратно на **«Системный WinINet»** или нажатии **«Удалить»**.
  - Поддерживается переключение режимов в GUI (под компонентом Browser PAC) и через CLI-флаг `--pac-mode=browser|system`; для старых `config.json` сохранён прежний режим `system` до явного переключения.

---

## `v2.0.5` — Полное исключение серверов «Белый список» (Blook VPN и VLESS-подписки)

- **Blook VPN (`sync-keys.json`)**:
  - Все серверы из группы «Белый список» (`whitelistPriority != nil`, зоны `*wl` и `countryCode` `*wl`, включая `ledwl`, `arnwl`, `amswl`, `helwl`) полностью исключаются из отбора и больше не попадают даже в резервный бакет.
- **VLESS / Happ подписки**:
  - `IsUsableNode()` теперь автоматически отфильтровывает узлы с метками «Белый список» / «Белые списки» / `Whitelist` / `Обход БС` / `WL` / `БС` в названии (`#fragment`), чтобы автоподбор выбирал только обычные зарубежные серверы.

---

## `v2.0.4` — Поддержка Blook VPN (`XHTTP` / `xray-core`), фиксы GeoIP, SmartDNS и вёрстки окна

- **Автоподключение Blook VPN и поддержка `VLESS + TLS + XHTTP`**:
  - Встроен чистый Go-движок `xray-core v1.260327.0` (`CGO_ENABLED=0`) для узлов `type=xhttp` / `splithttp` (`mixed` HTTP+SOCKS5 inbound, `UseIPv4`, санитайз `extra`), в то время как обычные VLESS / SmartDNS / upstream по-прежнему работают через `sing-box v1.14.4`.
  - Добавлено автообнаружение `%LOCALAPPDATA%\studio.oneonefive.blook.vpn\sync\sync-keys.json` (`blook://auto`) и кнопка **«Blook»** рядом с **«Happ»**: фильтрует RU/BY и проприетарные `blookXhttp*`-ссылки, сортирует зарубежные зоны и работает автономно даже при выключенном приложении Blook VPN (включая репик, перезапуск и смену сети).
  - В `ProbeVlessNodes` добавлен параллельный батч-пробинг Xray-узлов с ранним выходом при нахождении `>= 3` полностью чистых узлов.
- **Исправления проверки Google GeoIP, SmartDNS и кнопки «Сменить»**:
  - `TestConnectivity` теперь следует редиректам и парсит `Country version:` на `policies.google.com/terms?hl=en`, честно помечая заблокированные страны (`Russia (region blocked)`) как `FAIL` вместо ложного `region allowed`; в лог установки добавлен `[WARN]` при `чистых=0`.
  - `SmartDNSRelay` при временном сбое DoH для AI-доменов больше не откатывается на системный DNS с кэшированием прямого Google IP на 90 сек, а использует stale-кэш или проверенный пул SNI-прокси `liveIPs`.
  - Таймаут контрольного запроса `/_ctl/recheck` увеличен до 35 сек, чтобы кнопка **«Сменить»** в GUI не обрывалась по 2-секундному таймауту.
- **Фикс сжатия и переполнения окна GUI**:
  - Установлены `minmax(0, ...)` и `min-width: 0` для обеих колонок, `flex-wrap` в шапке режимов, обрезка длинных строк и перенос в журнале; увеличена базовая/минимальная ширина окна (`820×640`, `MinWidth: 780`), чтобы текст не выходил за рамки при уменьшении окна.

---

## `v2.0.3` — Авто-восстановление при смене сети, живой статус/логи и фикс иконки панели задач

- **Устойчивость при смене сети и сохранение подписки**:
  - При открытии GUI в поле ввода приоритетно сохраняется `subscriptionUrl`, а кнопка **«Обновить»** перепроверяет подписку на актуальном подключении вместо фиксации одного старого `vless://` узла.
  - В трее добавлены стартовая проверка маршрута через 2 секунды после запуска `--tray`, отслеживание смены сетевых интерфейсов/IP и выхода из сна каждые 5 секунд + плановая проверка каждые 90 секунд (`recoverProxy`). При обрыве автоматически подбирается рабочий узел из подписки (или подхватывается подписка из Happ) и пересоздаётся outbound.
- **Статус и логирование в реальном времени**:
  - В трее добавлены кольцевой буфер логов на 250 записей с записью в `%LOCALAPPDATA%\GravProxy\gravproxy.log` (ротация >512 КБ), роут `/_ctl/logs?since=...` и расширенный `/_ctl/status` (`uptimeSec`, `pacActive`, `externalProxy`, `lastCheckAt`).
  - В GUI каждые 1.5 сек стримятся `status:live` и `log:line`: в сайдбаре в реальном времени отображаются uptime, активный узел с кнопкой **«Сменить»** и статус **Browser PAC**, а во вкладке **«Журнал»** выводится живой поток логов (с кнопкой **«Очистить»**).
- **Иконка GravProxy в панели задач Windows**:
  - Задан раздельный явный `SetCurrentProcessExplicitAppUserModelID` (`qlfu.GravProxy.GUI`, `qlfu.GravProxy.Tray`, `qlfu.GravProxy.Launcher.<target>`), чтобы Windows 11 не подставляла иконку патченого ярлыка `OpenCode.lnk` окну установщика.

---

## `v2.0.2` — Автоперевод Happ в режим TUN и чистое мгновенное удаление

- **Автоматический перевод Happ в чистый режим TUN**:
  - При установке и перепатче (если установлена служба `HappService` / `happd.exe`) отключает в Happ режим `System Proxy` (`systemProxy = "false"`), сохраняя исходные настройки в `happ-backup.json`, сбрасывая зависший системный loopback-прокси и перезапуская GUI `Happ.exe --autostart` без остановки службы `happd.exe`.
  - При нажатии **«Удалить»** возвращает прежние настройки Happ (`RestoreHappSettings`) из `happ-backup.json`.
  - `DetectConflictingBypass()` и тест подключения теперь отдельно предупреждают, если активен именно `Happ System Proxy`.
- **Чистое мгновенное удаление и исправление статуса установки**:
  - Если GUI запущен из установленной копии `AppData\Local\GravProxy\GravProxy.exe`, при удалении он переносит свой `.exe` во временный каталог `%TEMP%` и удаляет весь каталог `AppData\Local\GravProxy` сразу, а при закрытии окна подчищает только временный `.exe` (а в fallback использует безопасный `rmdir` без `/s /q`).
  - `GetInitialState()` больше не считает осиротевший `GravProxy.exe` без `config.json` установленной копией — устранён ложный статус **«Установлен (остановлен)»** после удаления.

---

## `v2.0.1` — Авто-восстановление Browser PAC после VPN и очистка автозапуска v1.x

- **Автоматический watchdog системного Browser PAC в трее**:
  - Проверка каждые 5 секунд (а также при запуске `--tray`, reload и снятии с паузы): автоматически возвращает `AutoConfigURL` (`http://127.0.0.1:28081/proxy.pac?v=2`), если внешний VPN сбросил настройки WinINet при отключении.
  - Безопасно пропускает восстановление, пока активен внешний системный прокси (`ProxyEnable=1` / `PROXY_TYPE_PROXY`) или сторонний PAC-скрипт.
- **Перепатч и тест подключения**:
  - Восстановление Browser PAC добавлено в `Repatch()` (в GUI и `--cli repatch`).
  - В `RunConnectivityTest()` добавлена строка статуса и авто-восстановления системного `Browser PAC`.
- **Удаление хвостов `ag-proxy` v1.x**:
  - `CleanupLegacyStartupEntries()` и `RemoveTrayAutostart()` теперь удаляют устаревшую запись `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AntigravityLocalProxy`, а `--tray` останавливает оставшиеся процессы `ag-proxy` перед привязкой портов.

---

## `v2.0.0` — Открытый исходный код · Go + Wails v2 + встроенный `sing-box`

Полный архитектурный перезапуск проекта на нативном **Go 1.27** (`CGO_ENABLED=0`) с GUI на **Wails v2 (WebView2)** и встроенным в процесс ядром **`sing-box v1.14.4`** без внешних бинарников, без PowerShell/C# и с полностью открытым исходным кодом в репозитории.

- **Единый бинарник без распаковки (`GravProxy.exe`)**:
  - Один файл совмещает все 4 режима: GUI-установщик, службу системного трея (`--tray`), лаунчер приложений (`--launch antigravity|opencode|claude`) и CLI (`--cli status|smartdns-test|test|install|repatch|uninstall`).
  - Автоматический одноэкземплярный запуск GUI (новое окно корректно закрывает старое через `WM_CLOSE` и PID-файл `%TEMP%\gravproxy-gui.pid`, не затрагивая процесс `--tray`).
  - Воспроизводимая сборка из исходников и CI-пайплайн GitHub Actions ([`.github/workflows/release.yml`](./.github/workflows/release.yml)).
- **Новый `SmartDNSRelay` (IP-фильтрация без VPN) + `DNS-AI`**:
  - Локальный UDP DNS-релей на базе `miekg/dns` предварительно пробивает весь пул IP SNI-прокси реальным `TLS + SNI` хендшейком, вырезает заблокированные/чёрнодырные IP на российских провайдерах и кэширует только живые маршруты.
  - Добавлен пресет **`DNS-AI`** (`https://dns.dns-ai.ru/dns-query`), а также обновлены **`GeoHide EU`**, **`GeoHide US`**, **`MalwDNS`** и **`CommonNet`**.
- **Исправления подбора VLESS и скорости прокси**:
  - Добавлен локальный `ipv4_only` резолвер строго на исходящий VLESS/upstream outbound в `sing-box` (убирает 5.1 с задержки на AAAA DNS-запросах без поломки удалённого резолва).
  - Поддержка `cookiejar` при 307/cookie-редиректах подписок.
  - Лимит чтения HTTP-проб увеличен с `256 КБ` до `2 МБ` — фикс распознавания страны на полной 600+ КБ странице `policies.google.com/terms` + параллельный отбор узлов по `Google GeoIP`, `NotebookLM` и `Gemini` (без `/sorry`), а также полноценный VLESS failover/repick в трее с исключением упавшего узла.
- **Аккуратный патч, ноль мигающих консолей и чистое удаление**:
  - Перед патчем, перепатчем и удалением целевые приложения (`Antigravity`, `OpenCode`, `Claude`) корректно закрываются через `StopTargetApps` (без завершения родительского терминала/IDE).
  - Все фоновые команды (`opencode-cli.exe`, `--tray`, `Claude:`, отложенное самоудаление) запускаются с `CREATE_NO_WINDOW`.
  - Исправлен кросс-поточный `Shutdown` Win32-окна трея (`PostMessageW(wmClose)` + идемпотентный `NIM_DELETE`), COM STA для ярлыков (`withWScriptShell` на отдельном OS-потоке), автомиграция каталога `%LOCALAPPDATA%\ag-proxy` -> `%LOCALAPPDATA%\GravProxy`, и полное удаление каталога данных и `AG_PROXY_*` при нажатии **«Удалить»**.

---

## `v1.7.1`

- **Исправление SmartDNS (`bootstrap: local` + таймаут запуска Defender)**:
  - Заменён `bootstrap`-резолвер в `sing-box` с `https://1.1.1.1/dns-query` на системный `local`, чтобы блокировки Cloudflare `:443` не ломали все DoH-серверы сразу.
  - Увеличен таймаут ожидания старта `sing-box.exe` при подборе SmartDNS (с 6 до 18 сек) и таймауты HTTP-проб (с 5 до 7 сек).
- **Патч `language_server.exe` при запущенном Antigravity**: добавлен перенос заблокированного `.exe` во временный `.old` через `MoveFileExW`.
- **Надёжное автообновление с живым прогрессом и fallback**: потоковая загрузка по 64 КБ с переключением на `127.0.0.1:28080` при скорости ниже 40 КБ/с.

## `v1.7.0`

- **Режим SmartDNS (работа без VPS и без VPN) внутри `sing-box`**: пресеты `GeoHide EU`, `GeoHide US`, `MalwDNS`, `CommonNet`, живая проверка DNS и авто-failover в трее.
- **Актуализация под `Antigravity 2.0`**.

## `v1.6.0`

- **Чистота каталога установки**: C#-исходники помощников больше не копируются в `%LOCALAPPDATA%\ag-proxy\`.

## `v1.5.0`

- **Автообновление через GitHub Releases (GUI и трей)** с проверкой `MZ` и `SHA-256`.

## `v1.4.0`

- **Очистка сломанного автозапуска Windows**, запуск установщика из трея (**«Открыть GravProxy»**) и улучшение патча Claude Desktop `3p`.

## `v1.3.0`

- **Claude Desktop (`3p` + `egressProxyUrl`)** без прав администратора.

## `v1.2.0`

- **Нативная иконка в панели задач** и расширенное меню быстрого запуска в трее.

## `v1.1.0`

- **Локальный и upstream-режим прокси (`socks5://` / `http://`)** и фильтрация FakeIP.

## Начальные релизы (`352039a` – `83e52a0`)

- Однофайловый GUI/CLI-установщик с автоподбором VLESS-узла через **Happ** по **Google GeoIP**, локальным `sing-box` (`:28080`) и PAC-сервером (`:28081`).

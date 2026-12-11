# GravProxy (`grav-proxy`)

**Русский** · [English](./README.en.md)

![Version](https://img.shields.io/badge/version-v2.4.0-blue) ![Stack](https://img.shields.io/badge/Go%201.27%20%2B%20Wails%20v2-sing--box%20%2B%20xray--core-00ADD8) ![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-lightgrey) ![License](https://img.shields.io/badge/license-MIT%20%2F%20GPL--3.0%20%2F%20MPL--2.0-green)

Полностью открытый (**Open Source**) нативный однофайловый установщик локального прокси (`127.0.0.1:28080`), PAC-маршрутизатора (`127.0.0.1:28081`) и **системного Split-Tunnel TUN VPN (`Wintun`)** на **Go + Wails v2 (WebView2)** со встроенными в процесс ядрами `sing-box` (`v1.14.4`) и `xray-core` (`v1.260327.0`, `CGO_ENABLED=0`, `windows/amd64`) для **Antigravity 2.0**, **v0.app**, **Gemini Desktop**, **NotebookLM**, **OpenCode Desktop / CLI**, **Claude Desktop** и обхода блокировок РФ во всех приложениях Windows 10/11 x64 — с поддержкой **VLESS / Happ / Blook VPN (`XHTTP`)** и встроенным **SmartDNS (без VPN)**.

Готовый бинарник `GravProxy.exe` (актуальная версия `v2.4.0`) и контрольная сумма `GravProxy.exe.sha256` доступны на странице [Releases](https://github.com/qlfu/grav-proxy/releases/latest).

> **English summary:** Open-source native **Go + Wails v2 (WebView2)** single-binary installer and tray proxy controller with **in-process embedded `sing-box v1.14.4` + `xray-core v1.260327.0`** (zero external `.exe` downloads, zero runtime PowerShell/C# compilation, zero temp unpacking) for **Antigravity 2.0**, **Claude Desktop** (`egressProxyUrl` + `3p` API-key mode), **Gemini Desktop**, **NotebookLM**, **v0.app**, and **OpenCode** on Windows 10/11 x64. Supports **VLESS / Happ / Blook VPN (`XHTTP`)** and a built-in **SmartDNS IP-Health Filtering Relay** (no VPN). Full English guide: [README.en.md](./README.en.md).

<p align="center">
  <img src="./docs/installer-ui.png" alt="Интерфейс установщика GravProxy" width="760">
</p>

---

## Какие проблемы решает

- **Ошибки `Antigravity 2.0`**:
  - `User location is not supported`
  - `Agent execution terminated due to error.`
  - `There was an unexpected issue setting up your account.` (`Your account is not eligible for Gemini Code Assist for individuals at this time`)
  Установщик автоматически находит подписку/ключ в **Happ**, проверяет **каждый** VLESS-узел через встроенный `sing-box` по **Google GeoIP** (чтение полной 600+ КБ страницы `policies.google.com/terms`), **NotebookLM** и **Gemini** (с фильтрацией `/sorry`), выбирает чистый узел и патчит `agy.exe` / `language_server*.exe` на месте с бэкапом в `%LOCALAPPDATA%\GravProxy\backups\`.
- **Claude Desktop на Windows без входа или с блокировкой региона**: прописывает `egressProxyUrl = http://127.0.0.1:28080` в `%LOCALAPPDATA%\Claude-3p\configLibrary\` (включая MSIX VFS и `%APPDATA%\Claude-3p`) и при указании API-ключа (`sk-ant-...`, `sk-or-...` / шлюз) включает режим `deploymentMode: "3p"` без прав администратора.
- **Доступ к Gemini Desktop, NotebookLM, v0.app и OpenCode без торможения остального интернета**: встроенный HTTP PAC-сервер `http://127.0.0.1:28081/proxy.pac` направляет в прокси **только целевые AI-домены и GitHub** (опционально можно включить **YouTube в браузере** в режиме VLESS / прокси) — игры и обычные сайты идут `DIRECT`.
- **Системный режим Split-Tunnel TUN VPN (обход блокировок РФ во всех приложениях)**: опциональный виртуальный сетевой адаптер `Wintun` (загружается из памяти без внешних `.dll`) с автообновляемыми GitHub-списками `.srs` (`Re-filter`, `itdoginfo/allow-domains`, `geosite-ru`, `geoip-ru`). В режиме по умолчанию **«Заблокированное в РФ»** через VPN идут только заблокированные домены и IP (Discord, YouTube, Meta, X, AI и т.д.), а российские сайты, банки, игры и LAN идут напрямую; в режиме **«Весь мир (кроме РФ)»** через VPN идёт весь зарубежный трафик. Работает поверх любого VLESS / Reality / upstream и **Blook VPN (`XHTTP`)**.
- **Совместимость с активным системным VPN без двойного туннелирования**: при включённом стороннем системном VPN с чистым Google GeoIP служба трея автоматически переключается в прямой режим `KindDirect` и возвращает VLESS при отключении VPN.

---

## Архитектура `v2.0.0` (Open Source Go)

Вместо связки PowerShell + C# + внешнего 80-МБ `sing-box.exe` из `v1.x`, весь стек работает **в одном нативном `.exe`**:

| Режим запуска | Как вызывается | Что делает |
| --- | --- | --- |
| **GUI-установщик** | `GravProxy.exe` | Безрамочное окно Wails v2 (WebView2), автоматическое закрытие предыдущего окна GUI (single-instance) |
| **Системный трей** | `GravProxy.exe --tray` | Чистый Win32-значок трея + встроенные `sing-box v1.14.4` и `xray-core v1.260327.0` (`:28080`, опциональный `Wintun` TUN) + PAC/control HTTP-сервер (`:28081`) + failover + автообновление |
| **Лаунчер приложений** | `GravProxy.exe --launch antigravity\|antigravity-ide\|opencode\|claude` | Поднимает трей при необходимости, автопроверяет патч и запускает приложение (включая `Antigravity IDE`) с прокси-флагами/env |
| **Консольный CLI** | `GravProxy.exe --cli <команда>` | Автоматизация и диагностика в терминале без запуска GUI |

Ключевые улучшения `v2.0.0`:
- **Нулевая распаковка во временные папки и чистый Go/Win32 в рантайме**: никакого `%TEMP%\ag-proxy-sfx-*`, никакого `csc.exe` или внешнего `sing-box.exe`; все рабочие операции прокси, PAC, TUN и патчинга выполняются на чистом Go и Win32 API без PowerShell (единственное исключение — статичный скрытый PowerShell-помощник с передачей путей через переменные окружения и `-LiteralPath`, вызываемый только при удалении для очистки запущенного бинарника и каталога данных после завершения процесса).
- **Умный локальный DNS-релей в режиме SmartDNS (`SmartDNSRelay`)**: гоняет запросы по всем IP DoH/DoT-сервера, пробивает возвращаемый пул SNI-прокси реальным `TLS + SNI` хендшейком и отсекает заблокированные/чёрнодырные IP на российских провайдерах (включая пресет **`DNS-AI`** — `https://dns.dns-ai.ru/dns-query`, **`GeoHide EU`**, **`GeoHide US`**, **`MalwDNS`**, **`CommonNet`** или свой DoH/DoT/IPv4).
- **Быстрый VLESS без 5-секундных AAAA-задержек**: `domain_resolver` с `strategy: "ipv4_only"` вешается только на исходящий VLESS/upstream outbound, не ломая удалённый DNS AI-доменов.
- **Проверка подписки без обрезки 256 КБ и редирект-куки**: поддержка 307/cookie challenge в подписках (`cookiejar`), параллельный опрос узлов на 2 МБ HTML + ранжирование `clean + NotebookLM + Gemini`.
- **Никаких мигающих консольных окон**: все фоновые вызовы и запуск трея работают через `CREATE_NO_WINDOW`, перед патчем/откатом целевые приложения (`Antigravity`, `OpenCode`, `Claude`) корректно закрываются (без убийства родительского терминала/IDE), а «Удалить» полностью вычищает `%LOCALAPPDATA%\GravProxy\`, ярлыки и автозапуск.
- **Автомиграция с `v1.x`**: при установке/удалении автоматически останавливает старые процессы из `%LOCALAPPDATA%\ag-proxy\` и чистит устаревшие записи автозапуска (`Run-Proxy.vbs`, `*.disabled`, `ag-proxy`).

---

## Системные требования

- **ОС**: Windows 10 или Windows 11 (x64).
- **WebView2**: Microsoft Edge WebView2 Runtime (предустановлен в Windows 11 и актуальной Windows 10).
- **Права администратора**: не требуются для обычного прокси и PAC; UAC запрашивается только при включении компонента **«Режим VPN (TUN)»**.
- **Сеть / прокси**: либо подписка / ключ `vless://...` / клиент **Happ**, либо встроенный режим **SmartDNS (без VPN)**.

---

## Быстрый старт (GUI)

1. Скачайте `GravProxy.exe` со страницы [Releases](https://github.com/qlfu/grav-proxy/releases/latest) и запустите.
2. Выберите режим:
   - **VLESS / Happ / Blook**: оставьте поле пустым для автоподхвата (Happ / Blook / `AG_PROXY_VLESS` / `AG_PROXY_SUB_URL`), нажмите **«Happ»**, **«Blook»** (`blook://auto`) или **«Все»** (объединение всех найденных источников в один пул), либо вставьте `vless://...` (включая `type=xhttp`), подписку `https://...` или `socks5://127.0.0.1:10808`. В выпадающем списке ниже можно выбрать **«★ Авто (лучший стабильный)»** или закрепить конкретный сервер на лету; кнопка **«Тест 68с»** проверяет удержание длинных стримов и поднимает самые стабильные серверы наверх.
   - **SmartDNS (без VPN)**: выберите **«Авто»**, **`DNS-AI`**, **`GeoHide EU`** или свой DoH/DoT/IPv4; кнопкой **«Проверить DNS»** можно сразу увидеть, какие AI-сервисы открываются без VPN.
3. Отметьте нужные компоненты (`Значок в трее и автозапуск`, `Antigravity 2.0`, `v0.app / Gemini Desktop / NotebookLM (PAC)`, `Режим VPN (TUN — обход блокировок РФ)`, `OpenCode Desktop и CLI`, `Claude Desktop`).
4. Нажмите **«Установить»** — активные приложения из выбранных компонентов будут аккуратно закрыты перед патчем, запущен встроенный прокси `:28080`, пропатчены бинарники и ярлыки, и выполнена проверка всех 9 эндпоинтов.

> Поддерживаются темы **Авто / Светлая / Тёмная** (сохраняются в `config.json`).

---

## Командная строка (CLI)

```powershell
# Статус прокси, PAC и найденных приложений
.\GravProxy.exe --cli status

# Live-проверка всех встроенных SmartDNS-серверов
.\GravProxy.exe --cli smartdns-test

# Проверка подключения через локальный прокси 127.0.0.1:28080
.\GravProxy.exe --cli test

# Запуск приложений через локальный прокси (antigravity, antigravity-ide, opencode, claude)
.\GravProxy.exe --launch antigravity-ide

# Автоустановка (по умолчанию VLESS / Happ или с флагами VPN TUN / PAC / SmartDNS)
.\GravProxy.exe --cli install
.\GravProxy.exe --cli install --ag-launch-path="C:\Path\To\AntigravityUnlock\dist" --ag-auto-confirm
.\GravProxy.exe --cli install --vpn-tun
.\GravProxy.exe --cli install --no-vpn-tun
.\GravProxy.exe --cli install --vpn-mode=ru-blocked
.\GravProxy.exe --cli install --vpn-mode=global
.\GravProxy.exe --cli install --pac-mode=browser
.\GravProxy.exe --cli install --pac-mode=system
.\GravProxy.exe --cli install --youtube-pac
.\GravProxy.exe --cli install --no-youtube-pac
.\GravProxy.exe --cli install --smartdns
.\GravProxy.exe --cli install --smartdns-url=smartdns://https://dns.dns-ai.ru/dns-query

# Повторно перепатчить Antigravity, OpenCode, Claude Desktop и ярлыки
.\GravProxy.exe --cli repatch
.\GravProxy.exe --cli repatch --pac-mode=browser --youtube-pac
.\GravProxy.exe --cli repatch --no-youtube-pac

# Полное удаление, откат патчей/ярлыков/PAC и очистка %LOCALAPPDATA%\GravProxy
.\GravProxy.exe --cli uninstall
```

---

## Расположение файлов

- `%LOCALAPPDATA%\GravProxy\`:
  - `GravProxy.exe` — единый бинарник (GUI + `--tray` + `--launch` + `--cli`).
  - `config.json` — сохранённый режим, узел/подписка, тема и список компонентов.
  - `control.token` — локальный случайный 256-битный токен (32 байта, 64 hex-символа) для `/_ctl/*` на `127.0.0.1:28081`.
  - `backups\` — оригинальные копии `agy.exe` / `language_server*.exe` и `manifest.json` (`SHA-256`).
  - `shortcuts-backup.json`, `pac-backup.json`, `app.ico`, `opencode.cmd`, `oc.cmd`.
- `%LOCALAPPDATA%\Claude-3p\configLibrary\` — локальный профиль `3p` для Claude Desktop.
- **Свои домены для PAC**: создайте файл `%LOCALAPPDATA%\GravProxy\pac-domains.txt` (по одному домену в строке, `#` — комментарий).

---

## Сборка из исходников

Требования: **Go 1.27+**, **Node.js 22+**, **Wails CLI v2.17.1**.

```powershell
# 1. Установка Wails CLI (один раз)
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1

# 2. Сборка фронтенда (требуется до go test из-за //go:embed all:frontend/dist)
npm --prefix frontend ci
npm --prefix frontend run build

# 3. Юнит-тесты (без CGO)
$env:CGO_ENABLED = '0'
go test -short -count=1 -tags "with_utls with_quic" ./...

# 4. Сборка единого GravProxy.exe
wails build -clean -platform windows/amd64 -tags "with_utls with_quic" -ldflags "-s -w" -skipbindings
```

Структура проекта:
- [`main.go`](./main.go) — точка входа и маршрутизация GUI / `--tray` / `--launch` / `--cli`.
- [`app.go`](./app.go) — Wails-бэкенд для установки, перепатча, проверок и чистого удаления.
- [`internal/engine/`](./internal/engine) — встроенные `sing-box v1.14.4` и `xray-core v1.260327.0` (`XHTTP`), `Wintun` TUN VPN, автообновляемые `.srs`-наборы правил, `SmartDNSRelay`, пробы узлов и проверка связности.
- [`internal/happ/`](./internal/happ) — парсеры VLESS / Reality / gRPC / WS / SmartDNS / Upstream, работа с подписками и Happ.
- [`internal/pac/`](./internal/pac) — локальный HTTP PAC/control сервер (`:28081`) и настройка WinINet PAC.
- [`internal/patcher/`](./internal/patcher) — атомарный патч Antigravity, ярлыки (COM), Claude Desktop `3p`, OpenCode, single-instance GUI, безопасное закрытие процессов.
- [`internal/tray/`](./internal/tray) — нативный Win32 трей, меню быстрого запуска и failover.
- [`internal/updater/`](./internal/updater) — проверка обновлений GitHub Releases, скачивание по 64 КБ с proxy-fallback и валидация `MZ` + `SHA-256`.
- [`frontend/`](./frontend) — интерфейс установщика (Vite + HTML/CSS/JS).

---

## Безопасность и лицензия

- Подробнее о модели угроз, хранении конфигурации, контрольных суммах и SmartScreen — в [SECURITY.md](./SECURITY.md).
- История релизов — в [CHANGELOG.md](./CHANGELOG.md).
- Лицензия кода проекта: **MIT** ([LICENSE](./LICENSE)). В релизные сборки статически линкуются [`sing-box`](https://github.com/SagerNet/sing-box) (`v1.14.4`, **GPL-3.0-or-later**) и [`xray-core`](https://github.com/XTLS/Xray-core) (`v1.260327.0`, **MPL-2.0**).

# Безопасность и приватность

**Русский** · [English](./SECURITY.en.md)

## Открытый код и отсутствие телеметрии

Весь исходный код `GravProxy` начиная с `v2.0.0` полностью открыт в репозитории `qlfu/grav-proxy` и собирается из чистого Go (`CGO_ENABLED=0`) + Wails v2 без сторонних пакеров, шифрованных контейнеров, телеметрии, зашитых VLESS-ключей, ссылок на подписки и API-ключей.

Все пользовательские параметры хранятся исключительно локально на устройстве:

- Основная конфигурация (`mode`, `endpointUrl`, `subscriptionUrl`, `smartDnsUrl`, компоненты) — в `%LOCALAPPDATA%\GravProxy\config.json` (устаревшие `AG_PROXY_VLESS` / `AG_PROXY_SUB_URL` из `v1.x` могут считываться при миграции и удаляются при деинсталляции).
- Токен локального HTTP control-API (`/_ctl/status`, `/_ctl/logs`, `/_ctl/toggle`, `/_ctl/reload`, `/_ctl/recheck`, `/_ctl/switch`, `/_ctl/stop` на `127.0.0.1:28081`, заголовок `X-GravProxy-Token`) — в `%LOCALAPPDATA%\GravProxy\control.token` (случайные 256 бит: 32 байта CSPRNG, 64 hex-символа, генерируются локально).
- Автозапуск: в обычном режиме используется `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`%LOCALAPPDATA%\GravProxy\GravProxy.exe --tray`); при включённом режиме **VPN (TUN)** копия бинарника устанавливается в `%ProgramFiles%\GravProxy\GravProxy.exe` с правами записи только для администраторов/SYSTEM, а автозапуск регистрируется через XML-задачу Планировщика заданий Windows (`GravProxyTray`, `LogonTrigger` для текущего пользователя, `InteractiveToken`, `RunLevel: HighestAvailable`).
- Профиль `3p` и API-ключи Claude Desktop — в `%LOCALAPPDATA%\Claude-3p\configLibrary\` (включая VFS-каталог MSIX `Packages\Claude_*\LocalCache\Local\Claude-3p`).

## Проверка целостности (`GravProxy.exe`)

Перед запуском готового релиза сверяйте контрольную сумму:

```powershell
Get-FileHash .\GravProxy.exe -Algorithm SHA256
```

Контрольные суммы `SHA-256` публикуются отдельно для каждого релиза в файле `GravProxy.exe.sha256` на странице [Releases](https://github.com/qlfu/grav-proxy/releases/latest). Встроенный автообновитель работает по принципу fail-closed:
- разрешает только строгий HTTPS allowlist доменов и путей GitHub (`api.github.com/repos/qlfu/grav-proxy/...`, `github.com/qlfu/grav-proxy/releases/...`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, порт 443, канонические пути без userinfo и path traversal);
- защищает переходы по редиректам (блокирует downgrade `HTTPS → HTTP`, ограничивает цепочку 10 редиректами и проверяет каждый промежуточный URL по allowlist);
- требует проверенный `SHA-256` из поля `digest` GitHub Releases API либо из релизных файлов `GravProxy.exe.sha256` / `SHA256SUMS.txt` (а при отсутствии структурированного файла контрольной суммы — извлекает ожидаемый `SHA-256` из описания релиза GitHub по шаблону `shaNoteRe`), по-прежнему строго проверяя совпадение `SHA-256` перед запуском и отказываясь применять обновление при отсутствии валидного хеша;
- перед заменой бинарника проверяет на диске заголовок `PE/EXE` (`MZ`), минимальный размер и совпадение `SHA-256`.

При желании вы можете собрать идентичный бинарник самостоятельно из этого репозитория (см. раздел «Сборка из исходников» в [README.md](./README.md)) или скачать артефакт GitHub Actions.

## SmartScreen и ложные срабатывания антивирусов

- `GravProxy.exe` не подписан коммерческим сертификатом EV/Authenticode, поэтому Windows SmartScreen может показать предупреждение *«Система Windows защитила ваш компьютер»* — нажмите **«Подробнее» → «Выполнить в любом случае»** после сверки `SHA-256`.
- Начиная с `v2.0.0` бинарник больше **не использует** SFX-распаковку во временные каталоги и компиляцию C# через `csc.exe`, а все рабочие операции прокси, PAC, TUN и патчинга выполняются на чистом Go и Win32 API без PowerShell (единственное исключение — статичный скрытый PowerShell-помощник с передачей путей через переменные окружения и `-LiteralPath`, запускаемый только при деинсталляции для удаления запущенного бинарника и каталога данных после выхода процесса), поэтому вероятность ложных срабатываний минимальна. Если конкретный AV всё же отреагирует на запись автозапуска `HKCU\...\Run`, создание задачи Планировщика `GravProxyTray` (`%ProgramFiles%\GravProxy\GravProxy.exe`) или патч локальных `.exe`, добавьте `GravProxy.exe` и `%LOCALAPPDATA%\GravProxy` (а при использовании TUN — `%ProgramFiles%\GravProxy`) в исключения после проверки `SHA-256`.

## Приватность в режиме SmartDNS (без VPN)

При выборе режима `SmartDNS` (`dns.dns-ai.ru`, `eu.geohide.ru`, `us.geohide.ru`, `dns.malw.link`, `dns.commonnet.work` или свой DoH/DoT) корневые сертификаты в систему **не устанавливаются**, а HTTPS-трафик остаётся зашифрованным end-to-end (SNI-прокси не расшифровывает содержимое запросов и ответы). Владелец выбранного SmartDNS-сервера технически видит DNS-запросы, SNI-имена целевых AI-доменов и ваш внешний IP-адрес; остальные сайты идут `DIRECT` через системный DNS.

## Сообщение об уязвимостях

Если вы обнаружили ошибку безопасности, сообщите о ней через **GitHub Security Advisories** или Issues репозитория `qlfu/grav-proxy`. Не прикладывайте к отчётам свои реальные VLESS-ссылки, подписки, API-ключи и содержимое `control.token`.

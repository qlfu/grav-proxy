# Changelog

[Русский](./CHANGELOG.md) · **English**

## `v2.4.0` — One-Click OpenCode Limit Reset, Isolated Proxy Rotation & Auto-Restart

- **Isolated OpenCode proxy contour (`internal/config`, `internal/engine`, `internal/tray`, `internal/patcher`, `main.go`)**:
  - Moved OpenCode onto its own non-TUN loopback listener (`127.0.0.1:28082`, `openCodeProxyPort`) backed by a dedicated `engine.Manager` (`ocMgr`) and physical-NIC binding (`BindPhysical`) when TUN VPN is active, so rotating OpenCode's exit node never disconnects Antigravity, browser PAC, Claude Desktop, or TUN traffic on `:28080`.
  - Updated `main.go --launch opencode` and `patcher.ConfigureOpenCode` to wire `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `--proxy-server`, and `opencode-cli.exe service set env` to the OpenCode proxy port.
- **One-click OpenCode reset & restart (`internal/opencode`, `internal/pac`, `internal/tray`, `app.go`, `frontend/`)**:
  - Added **Сбросить лимит OpenCode** to the tray menu and **Сбросить лимит** / **Сброс** controls in the GUI (`POST /_ctl/opencode-reset`).
  - Records the burned endpoint and `/32` IPv4 / `/64` IPv6 egress block until `00:00 UTC` in `opencode-egress.json` and rotates through unburned subscription/manual pool nodes (`cloudflare.com/cdn-cgi/trace`, `api64.ipify.org`, `https://opencode.ai/`).
  - Gracefully stops OpenCode (`opencode-cli.exe service stop` + process stop), strips local lockout rows (`drafts.sqlite` and `provider.free-limit` / failed session state in `opencode.db`) using pure-Go SQLite (`modernc.org/sqlite`, `CGO_ENABLED=0`), and relaunches OpenCode on the rotated proxy.

---

## `v2.3.3` — Configurable Antigravity Launch Path & Auto-Confirm `1` for External Launchers

- **Custom Antigravity launch path (`internal/config`, `internal/patcher/ag_launch.go`, `main.go`, `app.go`, `frontend/`)**:
  - Added folder/executable selection under the **Antigravity (2.0, IDE и CLI)** component (`antigravityLaunchPath` in `config.json`, **Folder**, **File**, and **Reset** controls with live target resolution preview).
  - When a directory is configured (such as an `AntigravityUnlock` `dist` folder), `ResolveAntigravityLaunchTarget` resolves `AntigravityUnlock.exe` / `Antigravity.exe` / `Antigravity IDE.exe` / `ag_launch.exe` or a single executable inside it.
- **Automatic `1` confirmation for wrapper launchers (`main.go`, `frontend/`)**:
  - When launching a wrapper executable (`AntigravityUnlock.exe`, etc.) with **Auto-press «1» on launch** enabled (`antigravityAutoConfirm`, `true` by default), `GravProxy --launch antigravity` feeds `1\r\n` over a pre-populated `stdin` pipe, starts it cleanly with `CREATE_NO_WINDOW`, and exports `AGY_GRAVPROXY_URL`, `AG_LS_PROXY`, and `HTTP_PROXY`/`HTTPS_PROXY` pointing at the local proxy port.
  - Added `--ag-launch-path=...`, `--ag-auto-confirm`, and `--no-ag-auto-confirm` CLI flags for `install`/`repatch`, `AG launch:` status reporting in `--cli status`, and legacy `ag_launch.exe` shortcut matching in `isAntigravityAppTarget`.

---

## `v2.3.2` — Unified Browser/System Routing, Auto-UAC Install & Uninstall, Sleep Recovery, Google Drive & Muse AI

- **Unified browser & system routing mode (`frontend/`, `app.go`, `internal/tray`)**:
  - Replaced competing Browser PAC and VPN (TUN) checkboxes with a single mutually exclusive **Browsers & System** 3-mode selector (`Off` / `PAC (no UAC)` / `VPN (TUN · UAC)`); when TUN VPN is active (`ru-blocked` or `global`), Browser PAC is automatically disabled, and if UAC is declined browsers stay unproxied instead of silently falling back to PAC.
- **Automatic UAC elevation for TUN VPN setup & full uninstall (`main.go`, `app.go`, `internal/patcher/elevation.go`, `internal/patcher/browser_pac.go`)**:
  - Added elevated `--setup-vpn [--no-autostart]` and `--cleanup-elevated` helpers (`ShellExecuteExW` wait via `LaunchElevatedWait` + `VerifySameInteractiveUser`) so users no longer need to manually run the installer as administrator to install/enable TUN VPN or completely uninstall `%ProgramFiles%\GravProxy`, the `GravProxyTray` task, and `ProgramData` browser shortcuts.
  - Fixed exit code 4 when installing the protected copy into `Program Files` by adding `READ_CONTROL | FILE_READ_ATTRIBUTES` and `runtime.KeepAlive` in `SetAdminOnlyFileDACL` plus `FILE_SHARE_DELETE` in `readRegularFileNoReparse`; `restoreBrowserPACFlagsWith` now inspects shortcuts read-only before failing on non-writable `ProgramData` shortcuts.
- **TUN VPN reliability, routing & bypass additions (`internal/engine`, `internal/pac`, `internal/tray`, `internal/patcher`)**:
  - Blocked proxied QUIC (`udp:443`) for all non-HTTP-upstream TUN endpoints in both `ru-blocked` and `global` modes so browsers cleanly fall back to TCP over the tunnel.
  - Fixed TUN wake-from-sleep / network-change recovery so the tray waits for physical internet before rebinding the current node without banning it.
  - Routed `VPNTelegramCIDRs` and `pac.YouTubeDomains` via `vps-out` before `geoip-ru -> direct-out` in `global` mode (preventing Telegram DC and domestic GGC cache timeouts); disabled raw ANSI escape sequences in `sing-box` logs (`DisableColor = true` + log adapter stripping).
  - Added **Google Drive / GGC video** domains (`drive.google.com`, `c.drive.google.com`, `drive.usercontent.google.com`, `docs.googleusercontent.com`) for Google Drive streaming and `yt-dlp`, **Muse AI / Meta AI** domains (`muse.ai`, `meta.ai`, `api.meta.ai`, `meta.com`, `llama.com`, `api.llama.com`, `fbsbx.com`), and **OpenCode Desktop** bundled CLI discovery (`ai.opencode.desktop\resources\opencode-cli.exe`).

---

## `v2.3.1` — Security Hardening, Fail-Closed Updater, TUN / Stability & UI Fixes

- **Updater, elevated paths, control-API & autostart hardening (`internal/updater`, `internal/pac`, `internal/patcher`, `app.go`, `SECURITY.en.md`, `.github/workflows/release.yml`)**:
  - Made the auto-updater strictly fail-closed: GitHub HTTPS URL allowlist (port 443, ASCII-only canonical paths without userinfo/traversal, CDN hosts allowed only on redirects), per-hop redirect validation (blocks `HTTPS → HTTP` downgrades, 10-hop cap), 256 MiB size cap, mandatory `SHA-256` verification (GitHub Releases API `digest`, `GravProxy.exe.sha256` / `SHA256SUMS.txt`, or release-notes fallback only when no checksum asset is attached), full PE header validation, and TOCTOU-free secondary copy verification with rollback.
  - Closed elevated LPE/TOCTOU vectors: restarting non-`Program Files` executables during updates and relaunching Happ GUI from elevated mode strictly de-elevate (`StartProcessDeElevated`); handle-based ACL updates (`CreateFile(..., FILE_FLAG_OPEN_REPARSE_POINT)` + `SetSecurityInfo`), hardened `IsAdminProtectedPath` (`DRIVE_FIXED`, `FILE_PERSISTENT_ACLS`, `\Device\Harddisk*`, no volume-root binaries), Over-The-Shoulder UAC detection, `.staging`-only elevated `CleanupStalePartFiles`, and removal of `MOVEFILE_DELAY_UNTIL_REBOOT` / recursive PowerShell deletion on user-writable directories.
  - Upgraded the loopback HTTP control token to 256-bit CSPRNG (32 bytes, 64 hex chars) with `LockFileEx` recovery serialization; **VPN (TUN)** mode installs a copy under `%ProgramFiles%\GravProxy\GravProxy.exe` with an admin/SYSTEM-only write DACL and registers an XML Task Scheduler logon task (`GravProxyTray`, current user, `InteractiveToken`, `RunLevel: HighestAvailable`).
  - Tightened CI frontend builds to strict `npm ci`, JS unit tests (`node --test`), and explicit `$LASTEXITCODE` guards.
- **Engine, TUN VPN, tray reliability, parsers & test isolation (`internal/engine`, `internal/tray`, `internal/happ`, `internal/config`, `app.go`, `main.go`)**:
  - Switched TUN and `sing-box` probe direct DNS from hardcoded `77.88.8.8:53` to system `local-dns` (`type: "local"`), cached `.srs` validation (`IsValidSRSFile`), added dynamic physical NIC binding for Xray (`RegisterDialerController` + clean TUN reconnect on adapter change without banning nodes), prevented `xray-core` XHTTP HTTP/1.1 panics on invalid IDNA/UTF-8, and eliminated the global `internet.dnsClient` race.
  - Hardened `SmartDNSRelay` (`NOERROR`/NODATA handling, dead-IP cache purging), parallel `ResolveIPv4BypassTUN`, 68s idle-stability probing (`MergeStabilityCache` TTL guard, read error handling), and `happ.go` parsing (JSON-escaped `vless://`, `.ini` `key=vless://`, Happy Eyeballs via `Dialer.Control`).
  - Hardened tray lifecycle: context-cancellable `recoverSem` for `/_ctl/*`, `stopCtx` propagation into `StartWithOptionsContext`, immediate System PAC restore in `WM_ENDSESSION` and corporate PAC restoration under active `PROXY_TYPE_PROXY`, `ChangeWindowMessageFilterEx` for `TaskbarCreated` under elevated UIPI, synchronized `Shell_NotifyIconW` (`trayIconMu`), and hermetic unit tests (zero live `HKCU`, port, or OS DNS leaks).
- **Installer UI fixes (`frontend/`)**:
  - Synced `frontend/src/sources.js` with `happ.go` (`splitSources` preserving `;` inside XHTTP `extra`/fragments/passwords and `isDirectEndpointInput`), preserved `pinnedNode` across `VLESS ↔ SmartDNS` tab switches, checked `RunConnectivityTest`/`DownloadAndApplyUpdate` results, improved `--danger-text` contrast to WCAG AA (`5.73:1`), preserved `localStorage['gravproxy.pacPrefs']`, added `:disabled` tab styles, and synced `frontend/package-lock.json` to `2.3.1`.

---

## `v2.3.0` — Built-in Split-Tunnel TUN VPN Mode (System-Wide Bypass for All Apps)

- **Embedded `Wintun` virtual adapter with zero external DLLs (`internal/engine/tun.go`, `internal/engine/engine.go`, `internal/engine/xray.go`)**:
  - Registers `protocol/tun` (`sing-tun v0.9.7` with in-memory `wintun.dll`, `stack: "system"`, `172.19.0.1/30`, `mtu: 1400`, `auto_route: true`) working over any VLESS / Reality / gRPC / WS / Upstream endpoint — including **Blook VPN (`XHTTP`)** via an internal loopback `xray-core` SOCKS5+UDP bridge (`BuildXraySocksConfig`).
  - Real-IP Split-DNS without FakeIP (`remote-dns` Cloudflare DoH `1.1.1.1` via `vps-out` for blocked domains, `direct-dns` `77.88.8.8` via `direct-out` for domestic/local hosts), anti-loop VPS `/32` + `ip_is_private` bypass, and full coexistence with `127.0.0.1:28080` (`mixed`) and `:28081` (`PAC`).
- **Automatic GitHub `.srs` rule-set sync & 24h local cache (`internal/engine/rulesets.go`)**:
  - Downloads and validates binary `.srs` rule-sets into `%LOCALAPPDATA%\GravProxy\rulesets\`: `Re-filter` (domains + IP/CIDR), `itdoginfo/allow-domains` (`russia_inside.srs`), `SagerNet/sing-geosite` (`geosite-category-ru.srs`), and `SagerNet/sing-geoip` (`geoip-ru.srs`), with inline fallback domains so TUN works immediately even offline.
  - Two routing modes:
    1. **RU-blocked only (`ru-blocked`, default)**: tunnels only blocked domains/IPs (YouTube, Discord, Meta, X, AI tools, Re-filter, itdog); domestic sites, banks, games, and LAN stay `DIRECT`.
    2. **Global except RU (`global`)**: tunnels all foreign traffic while keeping `.ru/.xn--p1ai/.by`, `geosite-ru`, `geoip-ru`, and LAN `DIRECT`.
- **UAC elevation, silent logon autostart & UI controls (`internal/patcher/elevation.go`, `internal/tray`, `app.go`, `frontend/`)**:
  - Added the **VPN Mode (TUN)** component in GUI (mode toggle, **Update lists** button, live **TUN VPN** sidebar indicator, and CLI flags `--vpn-tun`, `--no-vpn-tun`, `--vpn-mode=ru-blocked|global`).
  - Automatically requests UAC for `--tray` when TUN is enabled (and registers an elevated `GravProxyTray` Task Scheduler logon entry when installed as administrator); non-TUN modes remain zero-elevation.

---

## `v2.2.1` — Antigravity CLI (`agy.exe`) & Antigravity IDE Support

- Added discovery, `AG_LS_PROXY` patching, auto-repatch watching, and `--launch antigravity-ide` support for **Antigravity IDE** and **Antigravity CLI** (`agy.exe`).

---

## `v2.2.0` — Merged Multi-Source Pools (`Happ + Blook + Manual Keys`)

- Added multiline source input (`<textarea>`) and **All** auto-merge button to combine Happ subscriptions, `blook://auto`, and manual `vless://` keys into a single round-robin probed pool.

---

## `v2.1.4` — Chrome Remote Desktop PAC Routing

- Added Chrome Remote Desktop & FTL domains to `pac.DefaultDomains`.

---

## `v2.1.3` — Single-Key Node Selector Cleanup

- Hides the subscription node dropdown when a single `vless://` key is configured and clears stale cached nodes.

---

## `v2.1.2` — GUI Node Selector, 68s Idle-Survival Probing & Stable-First Ranking

- **Interactive node picker & live switching (`frontend/`, `app.go`, `internal/pac`, `internal/tray`)**:
  - Added a compact node selector right under the VLESS / subscription input with **★ Auto (best stable)**, manual node pinning (`pinnedNode`), **Узлы** (GeoIP + ping scan across subscription nodes), and **Тест 65с** (parallel 68-second idle keepalive benchmark).
  - Added token-protected `/_ctl/switch` in the tray control server so picking a node switches `:28080` live in under a second without reinstalling or restarting the tray; the sidebar active-node display now reflects verified stability (`●` / `✕`).
- **Stream-stability probing & stable-first sorting (`internal/engine/stability.go`, `internal/tray/tray.go`, `internal/happ/blook.go`)**:
  - Added a 24h persistent stability cache (`%LOCALAPPDATA%\GravProxy\node-stability.json`) and parallel `ProbeIdleStability` (68s silent TLS hold + reuse probe against `daily-cloudcode-pa.googleapis.com:443`).
  - `ApplyStabilityAndSort`, `OrderNodesByStability`, and `buildNodeOptions` always place verified `stable` (`>65s`) clean nodes at the very top and push `cut60s` servers (those terminating idle connections at 60s) to the bottom.
  - 12s after `--tray` starts in auto mode (when the active node is unpinned and not yet verified stable), a non-intrusive background check probes top candidates and automatically promotes `:28080` off any 60s-cut server onto the fastest verified stable clean node.
  - Updated default Blook zone priority (`waw`, `tll`, `vno`, `rix`, `hel`, `cdg` ahead of `fra`/`ams`/`arn`/`lhr`/`jfk`) and tagged secondary `[pool]` / `[h3]` entries for unambiguous display.

---

## `v2.1.1` — Long SSE Stream Stability, External VPN Direct Passthrough & Optional YouTube PAC

- **Fixed long Antigravity SSE stream drops and 10m idle stalls (`internal/engine`)**:
  - Added explicit Xray session policy `xraySessionPolicy` (`Handshake: 60s`, `ConnectionIdle: 900s`, `UplinkOnly: 5s`, `DownlinkOnly: 10s`), socket-level TCP keepalive (`TcpKeepAliveIdle: 15s`, `TcpKeepAliveInterval: 10s`), and mandatory `xmux.HKeepAlivePeriod = 15s` on XHTTP outbounds.
  - Added `tcp_keep_alive: "15s"` and `tcp_keep_alive_interval: "10s"` across all `sing-box` outbounds (`vless`, `direct`, `socks`, `http`, `smartdns`), plus `idle_timeout: "15s"` and `ping_timeout: "15s"` on `grpc` and `http`/`h2` transports.
  - Raised the `xmux.maxConnections` floor to `4-6` when an XHTTP subscription specifies `<4` without `maxConcurrency`, preventing heavy browser downloads/video from starving concurrent SSE streams.
- **Automatic direct passthrough when an external VPN is active (`KindDirect`, `internal/tray`, `internal/happ`, `internal/engine`)**:
  - Eliminates double-tunneling (`GravProxy XHTTP` nested inside an active system VPN TUN such as Blook VPN), which caused silent `unexpected EOF` drops and `10m0s` stream timeouts.
  - Detects active VPN TUN interfaces (`matchVPNTunnelInterface`, excluding `vEthernet`/`WSL`/`Docker`/`Hyper-V`) and verifies direct egress (`checkDirectVPNRoute`: `EvalGoogleGeo` + `daily-cloudcode-pa.googleapis.com` + `api.anthropic.com`). When the external VPN already provides clean GeoIP, `:28080` switches to `Direct (VPN: <name>)` (`KindDirect`) and falls back to VLESS / SmartDNS immediately once the VPN disconnects.
- **Opt-in YouTube routing in Browser PAC (`youtubePac`, off by default)**:
  - Added an opt-in **YouTube in browser (VLESS / proxy only)** toggle under Browser PAC (and `--youtube-pac` / `--no-youtube-pac` CLI flags), adding `youtube.com`, `youtu.be`, `googlevideo.com`, `ytimg.com`, `ggpht.com`, `youtubei.googleapis.com`, `jnn-pa.googleapis.com`, and `youtube-nocookie.com` to `/proxy.pac`.
  - Automatically disabled in `SmartDNS` mode (SNI proxies do not carry `googlevideo.com`); active state shows `+ YT` in the sidebar.

---

## `v2.1.0` — Deep Refactoring, 39% Smaller Binary, Faster Probing & Reliability Hardening

- **38.9% smaller single binary (`52.79 MB` → `32.28 MB`, `-346` Go packages)**:
  - Replaced `sing-box/include` in `internal/engine/engine.go` with a minimal explicit `minimalSingBoxContext` registry (only `mixed`, `direct`/`vless`/`socks`/`http`, and `local`/`udp`/`https`/`tls` DNS — dropping `tun`, `gvisor`, `wintun`, `tor`, `ssh`, `wireguard`, `tailscale`, `quic`, `vmess`, `trojan`, and `shadowsocks`).
  - Removed `xray-core/infra/conf/serial` and `app/dns` in `internal/engine/xray.go`, constructing Xray `XHTTP` / `Reality` / `TLS` configs directly via protobuf (`BuildXrayConfig`), and dropped the `with_quic` build tag (only `-tags "with_utls"` is needed).
- **Faster node probing & core engine resilience (`internal/engine`)**:
  - Serialized `Manager.Start`/`Stop` via `opMu` with automatic rollback to the previous active endpoint if switching on the same port fails.
  - Parallelized 4-URL probes in `probeOneSmartDNS`, made `waitPortsReady` concurrent and context-aware, and unified batch probing (`probeNodeBatch`) with early cancellation of slow probes once 3 rank-5 clean nodes are found.
  - Hardened `SmartDNSRelay` with `closeOnce` + context cancellation, post-`Close()` DoH client creation guards, bounded cache (`2048` entries with eviction), and throttled (45s) background SNI-proxy pool refresh on upstream failures.
- **Tray, failover & discovery hardening (`internal/tray`, `internal/happ`)**:
  - Fixed single-instance `CreateMutex` check (`ERROR_ALREADY_EXISTS`), `stopOnce`, early-shutdown wakeup race, and switched `activeService` to `atomic.Pointer`.
  - Serialized `failoverOrRepick` / `recoverProxy` (`recoverMu` + `TryLock`), added exponential failure backoff (`15s → 30s → 60s → 120s`), 5-minute TTL blacklist for failed nodes (eliminating A↔B ping-pong), 2-minute rate limiting on `FindHappConfig`, and `watchInFlight` guard for `appwatch`.
  - Serialized log file rotation (`fileMu`), disabled redirects with `generate_204` fallback in `quickProxyCheck`, and sped up `happ.go` with concurrent local port probing (excluding `:28080`) and parsed-node caching.
- **PAC, patcher, updater & atomic config (`internal/pac`, `internal/patcher`, `internal/updater`, `internal/config`)**:
  - Fixed the `go vet` `unsafe.Pointer` warning in WinINet PAC (`runtime.Pinner`/`KeepAlive`), cached pre-built `[]byte` PAC scripts, and added explicit `http.Server` timeouts.
  - Eliminated 4 permanent `syscall.NewCallback` handle leaks via shared `enumTopLevelWindows`, unified process snapshotting (`enumProcesses`), and propagated JSON backup parse errors so corrupt backups are never silently overwritten.
  - Fixed a potential nil-pointer panic in `updater.go` and switched SHA-256 + `MZ` header checks to streaming `io.MultiWriter`; made `config.SaveToDir` atomic via temp file + `MoveFileEx` with sharing-violation retries.
- **App controller, CLI & frontend UI (`app.go`, `main.go`, `frontend/`)**:
  - Fixed `liveStreamLoop` startup race (`uiReady`), deduplicated config loads and `status:live` emissions, reused a single keep-alive `trayClient`, fixed `SaveTheme` creating `config.json` before install, cleared stale `SubscriptionURL` on mode switches, reloaded tray when `BrowserPAC` changes in `Repatch`, added `.old.*` startup cleanup, and fixed `--cli test` exit codes and `--cli repatch` component flags.
  - Added inline **Pause / Resume** button in the GUI sidebar, upgraded `appendLog` to array + `requestAnimationFrame` coalescing, and guarded all async buttons against double-clicks and unhandled errors.

---

## `v2.0.8` — Automatic App-Update Repatching & GitHub Proxy Routing

- **Background update watcher & auto-repatch (`internal/tray/appwatch.go`)**:
  - `GravProxy --tray` now checks targets 6s after startup and every 15s thereafter, persisting file `(Size, ModTimeUnix)` stamps and Antigravity version to `%LOCALAPPDATA%\GravProxy\watch-state.json`.
  - Automatically detects updates to **Antigravity** (`version`, `language_server*.exe`, `agy*.exe`, `Antigravity.lnk`), **OpenCode** (`OpenCode.exe`, `OpenCode.lnk`), and overwritten **Browser PAC** flags (shortcuts & `HKCU\...\Run\Gemini`), waits for file stability (debounce) so installers aren't interrupted mid-write, re-patches in place without killing running apps, logs `[PATCH]`, and notifies via a tray balloon.
- **Proxy-first GitHub updates & fast browser downloads (`internal/updater`, `internal/pac`)**:
  - The built-in updater now prefers the local proxy (`127.0.0.1:28080`) first for both release checks (`CheckLatest`) and binary downloads (`DownloadAndVerify`), automatically falling back to direct if the proxy is unavailable or fails.
  - Added GitHub & GitHub release CDN domains (`github.com`, `api.github.com`, `codeload.github.com`, `uploads.github.com`, `githubusercontent.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `raw.githubusercontent.com`, `githubassets.com`, `github.githubassets.com`) to the PAC router so browser downloads from GitHub run at full speed without a system-wide VPN.

---

## `v2.0.7` — Fix Right Sidebar Horizontal Overflow in GUI

- **Right pane & log preview layout (`frontend/src/style.css`)**:
  - Added explicit `grid-template-columns: minmax(0, 1fr)` and `grid-template-rows: ... minmax(0, 1fr)` on `.window`, `.left-pane`, and `.right-pane` so implicit `auto` grid tracks can no longer expand beyond the window width when long log lines arrive during installation.
  - Constrained `.sidebar-exec`, `.panel-steps`, `.log-drawer`, and `.log-preview-btn` with `min-width: 0; max-width: 100%; overflow: hidden` and `.last-log-text` with `flex: 1 1 0; min-width: 0`, ensuring ellipsis truncation keeps **Switch**, **Open**, **Log →**, and step statuses cleanly inside the frame even at minimum `780×620` window size.

---

## `v2.0.6` — WinINet-Free Browser PAC Mode (Full Compatibility with Blook VPN & Other VPNs)

- **Browser-flag PAC mode (`pacMode: "browser"`, default for fresh installs)**:
  - Instead of writing `AutoConfigURL` into Windows WinINet settings, GravProxy injects `--proxy-pac-url=http://127.0.0.1:28081/proxy.pac?v=2` directly into user-writable Chromium & **Gemini Desktop** shortcuts (`Chrome`, `Edge`, `Brave`, `Yandex`, `Vivaldi`, `Opera`, `Arc`, `Gemini.exe`), user-level URL protocol handlers under `HKCU\Software\Classes\<ProgId>\shell\open\command` (placed before `--single-argument`), and `HKCU\...\Run\Gemini` — requiring zero administrator rights.
  - Keeps Windows WinINet completely clean so **Blook VPN** and other VPN clients no longer show *"Third-party proxy detected"* warnings when connecting.
  - Backs up all original shortcut arguments, registry handlers, and autostart values to `%LOCALAPPDATA%\GravProxy\browser-pac-backup.json` and cleanly restores everything on **Uninstall** or when switching back to **System WinINet**.
  - Switchable in GUI right under the Browser PAC component or via `--pac-mode=browser|system`; existing legacy `config.json` files preserve `system` mode until switched.

---

## `v2.0.5` — Exclude "Whitelist" Servers (Blook VPN & VLESS Subscriptions)

- **Blook VPN (`sync-keys.json`)**:
  - Completely excludes all Whitelist-group servers (`whitelistPriority != nil`, `*wl` zones, and `*wl` `countryCode` entries such as `ledwl`, `arnwl`, `amswl`, `helwl`) so they are never probed or used even as reserve fallbacks.
- **VLESS / Happ subscriptions**:
  - `IsUsableNode()` now filters out subscription nodes labeled with Russian/English whitelist tags (`Белый список`, `Белые списки`, `Whitelist`, `Обход БС`, standalone `WL` / `БС` tokens in `#fragment`) so auto-selection only picks regular outbound nodes.

---

## `v2.0.4` — Blook VPN Support (`XHTTP` / `xray-core`), GeoIP, SmartDNS & Window Layout Fixes

- **Blook VPN auto-discovery & `VLESS + TLS + XHTTP` support**:
  - Embedded pure-Go `xray-core v1.260327.0` (`CGO_ENABLED=0`) in-process for `type=xhttp` / `splithttp` endpoints (`mixed` HTTP+SOCKS5 inbound, `UseIPv4`, `extra` sanitization), while standard VLESS / SmartDNS / upstream continue using `sing-box v1.14.4`.
  - Added `%LOCALAPPDATA%\studio.oneonefive.blook.vpn\sync\sync-keys.json` discovery (`blook://auto`) and an inline **Blook** button next to **Happ**: filters out RU/BY regions and proprietary `blookXhttp*` entries, ranks worldwide zones, and works autonomously even when the Blook VPN app is turned off (including startup, repick, and network-change failover).
  - Added parallel Xray batch probing in `ProbeVlessNodes` with early stop once `>= 3` fully clean nodes are found.
- **Google GeoIP, SmartDNS fallback & Switch-node fixes**:
  - `TestConnectivity` now follows redirects and parses `Country version:` on `policies.google.com/terms?hl=en`, accurately flagging blocked countries (`Russia (region blocked)`) instead of reporting a false-positive `region allowed`; `Install()` now logs `[WARN]` when `clean=0`.
  - `SmartDNSRelay` no longer falls back to the system resolver (and caches direct Google IPs for 90s) during transient DoH failures for AI domains; instead it serves stale cache or the verified SNI-proxy `liveIPs` pool.
  - Raised `/_ctl/recheck` control request timeout from 2s to 35s so the GUI **Switch** button no longer times out during node probing.
- **Window resize & text overflow fix**:
  - Constrained grid columns with `minmax(0, ...)` and `min-width: 0`, added wrapping in mode headers, ellipsis truncation on sidebar rows, word-breaking in logs, and raised default/minimum window width (`820×640`, `MinWidth: 780`) so text never overflows the frame when resizing.

---

## `v2.0.3` — Network-Switch Auto-Recovery, Live Status/Logs & Taskbar Icon Fix

- **Network-change resilience & subscription preservation**:
  - GUI now keeps `subscriptionUrl` in the input box and **Update** re-probes the subscription rather than pinning to a single stale `vless://` node.
  - Tray service now runs a startup check 2s after `--tray` launch, watches network interface/IP changes and sleep-wake transitions every 5s, and performs periodic health checks every 90s (`recoverProxy`), automatically picking a working node and recreating the outbound on failure.
- **Real-time status & live logging**:
  - Added a 250-entry ring log buffer persisted to `%LOCALAPPDATA%\GravProxy\gravproxy.log` (with >512 KB rotation), `/_ctl/logs?since=...`, and enriched `/_ctl/status` (`uptimeSec`, `pacActive`, `externalProxy`, `lastCheckAt`).
  - GUI streams `status:live` and `log:line` every 1.5s, showing live uptime, active node with inline **Switch** button, live **Browser PAC** status, and live logs with **Clear**.
- **Windows taskbar icon fix**:
  - Sets distinct explicit `SetCurrentProcessExplicitAppUserModelID` values (`qlfu.GravProxy.GUI`, `qlfu.GravProxy.Tray`, `qlfu.GravProxy.Launcher.<target>`) so Windows 11 stops grouping the installer window under the patched `OpenCode.lnk` icon.

---

## `v2.0.2` — Automatic Happ TUN-Only Mode & Clean Immediate Uninstall

- **Automatic Happ TUN-only mode**:
  - On install and repatch (when `HappService` / `happd.exe` is installed), automatically disables Happ's `System Proxy` (`systemProxy = "false"`), backs up original values to `happ-backup.json`, clears any stale WinINet loopback proxy, and restarts `Happ.exe --autostart` without stopping `happd.exe`.
  - On **Uninstall**, restores Happ's original `systemProxy`/`tun` settings from `happ-backup.json`.
  - `DetectConflictingBypass()` and `RunConnectivityTest()` specifically warn when `Happ System Proxy` is active.
- **Clean immediate uninstall & installed-state fix**:
  - When the GUI is launched from `AppData\Local\GravProxy\GravProxy.exe`, `Uninstall()` relocates its own executable to `%TEMP%` and deletes the entire `AppData\Local\GravProxy` directory immediately, cleaning up only the temp executable on window exit (with non-recursive `rmdir` as fallback).
  - `GetInitialState()` no longer treats an orphaned `GravProxy.exe` without `config.json` as installed, fixing the false **"Installed (stopped)"** state after uninstall.

---

## `v2.0.1` — Automatic Browser PAC Recovery After VPN Toggle & Legacy Autostart Cleanup

- **Automatic system Browser PAC watchdog in the tray service**:
  - Checks WinINet every 5 seconds (as well as on `--tray` startup, reload, and unpause) and restores `AutoConfigURL` (`http://127.0.0.1:28081/proxy.pac?v=2`) if an external VPN wiped Windows WinINet proxy settings upon disconnect.
  - Backs off cleanly while an external system proxy (`ProxyEnable=1` / `PROXY_TYPE_PROXY`) or third-party PAC is active.
- **Repatch & connectivity check integration**:
  - `Repatch()` (both GUI and `--cli repatch`) now re-enables Browser PAC when configured.
  - `RunConnectivityTest()` reports and auto-restores `Browser PAC` status when wiped.
- **Legacy `ag-proxy` v1.x autostart cleanup**:
  - `CleanupLegacyStartupEntries()` and `RemoveTrayAutostart()` now remove leftover `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\AntigravityLocalProxy`, and `--tray` stops stale `ag-proxy` processes before binding `:28080`/`:28081`.

---

## `v2.0.0` — Open Source Rewrite · Go + Wails v2 + Embedded `sing-box`

Complete architectural rewrite in native **Go 1.27** (`CGO_ENABLED=0`) with a **Wails v2 (WebView2)** UI and **in-process embedded `sing-box v1.14.4`** — zero external `.exe` downloads, zero PowerShell/C# compilation, and full source code published in this repository.

- **Single self-contained executable (`GravProxy.exe`)**:
  - Combines all 4 modes in one file: GUI installer, Win32 system tray service (`--tray`), app launcher (`--launch antigravity|opencode|claude`), and CLI (`--cli status|smartdns-test|test|install|repatch|uninstall`).
  - Single-instance GUI replacement (launching a new window closes the prior GUI instance via `WM_CLOSE` and `%TEMP%\gravproxy-gui.pid` while keeping `--tray` untouched).
  - Reproducible source builds and GitHub Actions CI ([`.github/workflows/release.yml`](./.github/workflows/release.yml)).
- **`SmartDNSRelay` IP-Health Filtering + `DNS-AI` preset**:
  - Local UDP DNS relay (`miekg/dns`) races upstream resolver IPs and probes the returned SNI-proxy IP pool with real `TLS + SNI` handshakes, filtering out blocked/blackholed IPs on restrictive ISPs.
  - Added **`DNS-AI`** (`https://dns.dns-ai.ru/dns-query`) alongside **`GeoHide EU`**, **`GeoHide US`**, **`MalwDNS`**, and **`CommonNet`**.
- **VLESS speed, cookie redirects, and Gemini clean-node discovery**:
  - Attaches `local-dns` (`ipv4_only`) strictly to the VLESS/upstream outbound `domain_resolver` (eliminates 5.1s AAAA DNS stalls while keeping remote DNS resolution intact).
  - Adds HTTP `cookiejar` support for subscription 307/cookie challenge redirects.
  - Raises `probeURL` body read cap from `256 KB` to `2 MB` so the 600+ KB `policies.google.com/terms` region marker (`Country version:`) is always parsed, runs parallel `NotebookLM` + `Gemini /app` (`/sorry`) checks, and adds real VLESS failover/repick in the tray.
- **Graceful app closing, zero console flashes & clean uninstall**:
  - `StopTargetApps` cleanly closes running target apps (`Antigravity`, `OpenCode`, `Claude`) before patching/restoring while skipping ancestor IDE/terminal processes.
  - All hidden child invocations (`opencode-cli.exe`, `--tray`, `Claude:`, deferred self-delete) use `CREATE_NO_WINDOW`.
  - Fixes cross-thread tray shutdown (`PostMessageW(wmClose)` + idempotent `NIM_DELETE`), COM STA apartment handling for `.lnk` shortcuts (`withWScriptShell`), automatic migration from `%LOCALAPPDATA%\ag-proxy` to `%LOCALAPPDATA%\GravProxy`, and complete cleanup of `%LOCALAPPDATA%\GravProxy` + `AG_PROXY_*` env vars on uninstall.

---

## `v1.7.1`

- **SmartDNS bootstrap & Defender startup fix**: switched bootstrap from `https://1.1.1.1/dns-query` to system `local` and increased probe startup waits.
- **Patching `language_server.exe` while Antigravity is running**: added `.old.<pid>` rename-away fallback via `MoveFileExW`.
- **Reliable auto-updater**: 64 KB chunked progress with fallback to `127.0.0.1:28080` below 40 KB/s.

## `v1.7.0`

- **Built-in SmartDNS (no-VPN / no-VPS) mode inside `sing-box`**: `GeoHide EU`, `GeoHide US`, `MalwDNS`, `CommonNet`, live DNS probe, and tray auto-failover.
- **Updated for `Antigravity 2.0`**.

## `v1.6.0`

- **Cleaner install directory**: stopped copying helper `.cs` sources into `%LOCALAPPDATA%\ag-proxy\`.

## `v1.5.0`

- **GitHub Releases auto-updater (GUI & system tray)** with `MZ` and `SHA-256` verification.

## `v1.4.0`

- **Windows startup popup cleanup**, launching GravProxy from the tray, and Claude Desktop `3p` improvements.

## `v1.3.0`

- **Claude Desktop (`3p` + `egressProxyUrl`)** support without administrator privileges.

## `v1.2.0`

- **Native taskbar icon** and expanded tray quick-launch menu.

## `v1.1.0`

- **Local & upstream proxy mode (`socks5://` / `http://`)** and FakeIP filtering.

## Initial Releases (`352039a` – `83e52a0`)

- Single-file GUI/CLI installer with **Happ** VLESS discovery, **Google GeoIP** node selection, local `sing-box` (`:28080`), and PAC router (`:28081`).

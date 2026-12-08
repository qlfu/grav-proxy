# Security & Privacy

[Русский](./SECURITY.md) · **English**

## Open Source & Zero Telemetry

Starting with `v2.0.0`, the full source code of `GravProxy` is open in `qlfu/grav-proxy` and compiles as pure Go (`CGO_ENABLED=0`) + Wails v2 with no custom packers, encrypted blobs, telemetry, hardcoded VLESS keys, subscription URLs, or API keys.

All user configuration and credentials stay strictly local on your machine:

- Main configuration (`mode`, `endpointUrl`, `subscriptionUrl`, `smartDnsUrl`, selected components) — stored in `%LOCALAPPDATA%\GravProxy\config.json` (legacy `AG_PROXY_VLESS` / `AG_PROXY_SUB_URL` user env vars from `v1.x` are read for migration and removed on uninstall).
- Loopback HTTP control token (`/_ctl/status`, `/_ctl/logs`, `/_ctl/toggle`, `/_ctl/reload`, `/_ctl/recheck`, `/_ctl/switch`, `/_ctl/stop` on `127.0.0.1:28081`, header `X-GravProxy-Token`) — stored in `%LOCALAPPDATA%\GravProxy\control.token` (256-bit locally generated CSPRNG token: 32 random bytes, 64 hex chars).
- Autostart: standard tray mode uses `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`%LOCALAPPDATA%\GravProxy\GravProxy.exe --tray`); when **VPN (TUN)** mode is enabled, a copy is installed under `%ProgramFiles%\GravProxy\GravProxy.exe` with an admin/SYSTEM-only write DACL and launched via a Windows Task Scheduler XML logon task (`GravProxyTray`, current-user `LogonTrigger`, `InteractiveToken`, `RunLevel: HighestAvailable`).
- Claude Desktop `3p` profile and API keys — stored in `%LOCALAPPDATA%\Claude-3p\configLibrary\` (and MSIX VFS `Packages\Claude_*\LocalCache\Local\Claude-3p`).

## Integrity Verification (`GravProxy.exe`)

Always verify the digest of downloaded binaries before running:

```powershell
Get-FileHash .\GravProxy.exe -Algorithm SHA256
```

Per-release `SHA-256` checksums are published in `GravProxy.exe.sha256` alongside each release on [Releases](https://github.com/qlfu/grav-proxy/releases/latest). The built-in auto-updater is fail-closed:
- enforces a strict GitHub HTTPS URL allowlist (`api.github.com/repos/qlfu/grav-proxy/...`, `github.com/qlfu/grav-proxy/releases/...`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, port 443, clean canonical paths without userinfo or traversal);
- validates every redirect hop (blocks `HTTPS → HTTP` downgrades, caps chains at 10 redirects, and re-checks each target URL against the allowlist);
- requires a verified `SHA-256` from the GitHub Releases API asset `digest` or release checksum assets (`GravProxy.exe.sha256` / `SHA256SUMS.txt`) — falling back to extracting the expected `SHA-256` from the GitHub release notes (`shaNoteRe`) only when no structured checksum asset is attached — while still enforcing strict `SHA-256` verification before execution and refusing to apply any update when no valid digest is available;
- verifies the `PE/EXE` (`MZ`) header, minimum size, and `SHA-256` of the downloaded file on disk before replacing the binary.

You can also build an identical binary directly from this repository (see "Building from Source" in [README.en.md](./README.en.md)) or inspect GitHub Actions build artifacts.

## SmartScreen & Antivirus False Positives

- `GravProxy.exe` is not signed with a commercial EV/Authenticode certificate, so Windows Defender SmartScreen may display *"Windows protected your PC"* on first launch — click **More info → Run anyway** after verifying the `SHA-256` checksum.
- Starting with `v2.0.0`, `GravProxy.exe` **no longer** extracts SFX packages into `%TEMP%` or runs `csc.exe`, and all runtime proxy, PAC, TUN, and patching operations use pure Go / Win32 APIs with zero PowerShell (the only exception is a single static, env-var-isolated `-LiteralPath` hidden PowerShell cleanup helper invoked solely on uninstall to remove the running binary and data directory after process exit), sharply reducing heuristic detections. If any AV flags `HKCU\...\Run` registration, the elevated `GravProxyTray` Task Scheduler entry (`%ProgramFiles%\GravProxy\GravProxy.exe`), or in-place binary patching, verify `SHA-256` and whitelist `%LOCALAPPDATA%\GravProxy` (and `%ProgramFiles%\GravProxy` when using TUN) if desired.

## Privacy in SmartDNS Mode (No-VPN)

In `SmartDNS` mode (`dns.dns-ai.ru`, `eu.geohide.ru`, `us.geohide.ru`, `dns.malw.link`, `dns.commonnet.work`, or a custom DoH/DoT server), **no root CA certificates** are installed and TLS traffic remains encrypted end-to-end (the SNI proxy cannot read request/response payloads). The chosen SmartDNS operator can technically observe queried AI hostnames, SNI names, and your IP address; non-AI traffic goes `DIRECT` over your default DNS.

## Reporting Vulnerabilities

Report security issues via **GitHub Security Advisories** or Issues in `qlfu/grav-proxy`. Never include real VLESS URIs, subscription URLs, API keys, or `control.token` values in public reports.

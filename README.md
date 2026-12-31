# Negma Injector

A screen-reader-first HTTP Injector-style tunnel client for Windows.
Built for NVDA users: every field is labelled, Tab order is logical,
shortcuts are documented, and the log is a plain readable textbox.

## ملخص بالعربي

برنامج ويندوز شبه HTTP Injector، معمول أصلًا عشان يشتغل كويس مع NVDA:
كل خانة ليها اسم واضح، والتنقل بالتاب مرتب، واللوج صندوق نص عادي
يتقري بسهولة. بيدعم SSL SNI مع SSH و stunnel، ووضع payload proxy،
و SSH مباشر، وبروكسي SOCKS5 و HTTP محلي، ووضع system-wide بيروّت
كل البرامج (مش البراوزر بس) عن طريق sing-box و Wintun، مع UDP عن
طريق badvpn-udpgw لو السيرفر بتاعك مشغّله.

## Features

- **SSL SNI mode** (default): TLS to your server's stunnel port
  (default 444) with a custom SNI host, SSH inside the TLS stream.
  Certificate and SSH host-key fingerprints are logged; certificate
  verification is optional because stunnel is often self-signed.
- **Payload-proxy mode** with placeholders `[host_port]`, `[host]`,
  `[port]`, `[protocol]`, `[ua]`, `[crlf]`, `[lf]`, `[cr]`.
- **Direct SSH mode.**
- Local **SOCKS5** proxy at `127.0.0.1:1080` and **HTTP** proxy at
  `127.0.0.1:8080`.
- **System-wide mode** (sing-box TUN + Wintun): routes all programs,
  not just the browser. The Windows system proxy is turned off while
  it runs and restored exactly when it stops.
- **UDP** through badvpn-udpgw on your SSH server (default port 7300),
  so UDP programs and DNS can work too.
- Saved profiles in `%AppData%\NegmaInjector\profiles.json`; a
  remembered password is DPAPI-encrypted for your Windows user,
  never stored in plaintext.
- Connection tester: check `host:port` through the tunnel vs direct.

## Requirements

- Windows x64.
- **.NET 8 Desktop Runtime x64** (free):
  https://dotnet.microsoft.com/en-us/download/dotnet/8.0
  Choose ".NET Desktop Runtime 8.x" for Windows x64.
- Your own SSH server. For SSL SNI mode it needs stunnel listening
  (commonly port 444) forwarding to SSH. For UDP it needs
  badvpn-udpgw (commonly port 7300).
- System-wide mode needs administrator rights and `sing-box.exe` +
  `wintun.dll` beside `NegmaInjector.exe` (included in the release
  package; see THIRD_PARTY_NOTICES.md).

## NVDA steps

1. Unzip the release package into a folder.
2. Run `NegmaInjector.exe`. For system-wide mode, run as
   administrator (Shift+F10, "Run as administrator").
3. Tab through the fields: SNI host, server, port, SSH username,
   SSH password. Press **Alt+S** to start, **Alt+T** to stop,
   **Alt+V** to save the profile.
4. Wait for "SSH connected" and "SOCKS5 proxy ready" in the log.
5. Point a program at SOCKS5 `127.0.0.1:1080`, or set the Windows
   system proxy to `127.0.0.1:8080`, or press **Alt+Y** for
   system-wide mode and wait for "System-wide mode is ON".
6. Stop system-wide mode before stopping the tunnel.

## Build from source

Needs the .NET 8 SDK: https://dotnet.microsoft.com/en-us/download/dotnet/8.0

```powershell
dotnet publish src/NegmaInjector.App -c Release -r win-x64 --self-contained false
dotnet run --project tests/NegmaInjector.Tests -c Release
```

Or run `build.ps1`, which publishes and assembles the release folder.
GitHub Actions (`.github/workflows/build.yml`) builds and tests on
every push and uploads the package as an artifact.

## Licence

Negma Injector code: MIT (see LICENSE). Bundled third-party binaries
in release packages (sing-box, Wintun) keep their own licences; see
THIRD_PARTY_NOTICES.md. No server, account, or credentials are
included or provided — bring your own SSH server, and only use
servers you are allowed to use.

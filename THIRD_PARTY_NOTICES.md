# Third-party notices

Negma Injector itself is MIT-licensed (see LICENSE). Release packages
also bundle the following unmodified third-party binaries, which keep
their own licences. They are not part of this repository's source.

## sing-box 1.11.15 (Windows amd64)

- Licence: GNU General Public License v3.0 or later, with the
  additional term in `LICENSE-sing-box.txt` in the release package.
- Official release:
  https://github.com/SagerNet/sing-box/releases/download/v1.11.15/sing-box-1.11.15-windows-amd64.zip
- Corresponding source:
  https://github.com/SagerNet/sing-box/archive/refs/tags/v1.11.15.tar.gz
- Why 1.11.15: Negma Injector generates a config format that newer
  sing-box removed; 1.11.15 accepts it and is smaller. Do not swap in
  a newer sing-box until Negma Injector is updated.

## Wintun 0.14.1 (amd64)

- Licence: Wintun Prebuilt Binaries License (`LICENSE-wintun.txt` in
  the release package). Redistribution alongside software that uses
  Wintun only via its permitted API; the DLL is unmodified and keeps
  its WireGuard LLC signature.
- Official archive: https://www.wintun.net/builds/wintun-0.14.1.zip

## .NET libraries (NuGet, restored at build time)

- SSH.NET — MIT. https://github.com/sshnet/SSH.NET
- BouncyCastle.Cryptography — MIT-style (Bouncy Castle licence).
  https://www.bouncycastle.org/csharp/
- Microsoft.Extensions.* / System.Security.Cryptography.ProtectedData
  — MIT, part of .NET. https://github.com/dotnet/runtime

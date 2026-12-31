# Third-party notices

Negma Injector is MIT-licensed; see LICENSE. The all-in-one package also contains two unmodified binaries from other projects. They are not part of this repository's source, and each keeps its own licence.

## sing-box 1.11.15, Windows amd64

Used for system-wide mode: it creates the TUN adapter and routes traffic into the local SOCKS5 proxy.

- Licence: GNU General Public License v3.0 or later, with the additional term in `LICENSE-sing-box.txt` inside the package.
- Official release: https://github.com/SagerNet/sing-box/releases/download/v1.11.15/sing-box-1.11.15-windows-amd64.zip
- Source code: https://github.com/SagerNet/sing-box/archive/refs/tags/v1.11.15.tar.gz
- Why this version: Negma Injector writes a config format that newer sing-box releases removed. 1.11.15 accepts it. Do not drop in a newer sing-box until Negma Injector is updated to match.

## Wintun 0.14.1, amd64

The TUN driver sing-box uses on Windows.

- Licence: Wintun Prebuilt Binaries License, in `LICENSE-wintun.txt` inside the package. The DLL is unmodified and keeps its WireGuard LLC signature.
- Official archive: https://www.wintun.net/builds/wintun-0.14.1.zip

## Libraries restored from NuGet at build time

- SSH.NET, MIT. https://github.com/sshnet/SSH.NET
- BouncyCastle.Cryptography, Bouncy Castle licence. https://www.bouncycastle.org/csharp/
- Microsoft.Extensions and System.Security.Cryptography.ProtectedData, MIT, part of .NET. https://github.com/dotnet/runtime

# Negma Injector

A Windows tunnel client in the style of HTTP Injector. It opens an SSH tunnel inside a TLS connection with a custom SNI host, then routes your programs through it. Not just the browser.

It exists because of a specific problem. HTTP Injector worked on the phone, but the moment PdaNet shared that connection to the PC, the internet died on both. Proxy tools that only cover the browser were no use; the point was programs like Telegram and TeamTalk. So the injector moved to Windows.

The interface is built for NVDA first. Every field has a clear label, Tab order follows the order you fill things in, and the log is a plain text box you can read line by line. Nothing important is shown only as an icon or a colour.

## What you need

- Windows, 64-bit.
- .NET 8 Desktop Runtime x64, free from https://dotnet.microsoft.com/en-us/download/dotnet/8.0 — pick ".NET Desktop Runtime" for Windows x64, not the SDK.
- Your own SSH server, or one you are allowed to use. For SSL SNI mode it needs stunnel listening, usually on port 444, forwarding to SSH.
- For UDP, the server needs badvpn-udpgw, usually on port 7300.

No server or account comes with the program. Those are yours.

## Running it

Download the all-in-one package, which includes `sing-box.exe` and `wintun.dll` next to the program, and unzip it into a folder. Keep the files together; system-wide mode needs the two extra files beside `NegmaInjector.exe`.

1. Run `NegmaInjector.exe`. If you plan to use system-wide mode, run it as administrator: Shift+F10, then "Run as administrator".
2. Fill in the fields with Tab: SNI host, server, port (444 in most setups), SSH username, SSH password.
3. Press Alt+S to start. Wait for "SSH connected" in the log, then "SOCKS5 proxy ready".
4. You now have a SOCKS5 proxy at `127.0.0.1:1080` and an HTTP proxy at `127.0.0.1:8080`. Any program with proxy settings can use them.
5. To send every program through the tunnel without configuring each one, press Alt+Y for system-wide mode and wait for "System-wide mode is ON" before opening anything.
6. To stop: Alt+Y first to turn system-wide mode off, then Alt+T to close the tunnel.

Other shortcuts: Alt+V saves the profile. Alt+C runs the connection test.

Profiles live in `%AppData%\NegmaInjector\profiles.json`. If you let the program remember the password, it is encrypted with DPAPI for your Windows account. It is never stored as plain text.

## Connection modes

**SSL SNI** is the default. The program connects to the server's stunnel port over TLS, sends the SNI host you typed, and runs SSH inside that TLS connection. The server certificate fingerprint and the SSH host-key fingerprint both go in the log. Certificate verification is off by default because stunnel usually runs with a self-signed certificate; turn it on if yours is not.

**Payload proxy** covers payload-style configs. The payload text can contain `[host_port]`, `[host]`, `[port]`, `[protocol]`, `[ua]`, `[crlf]`, `[lf]`, and `[cr]`.

**Direct SSH** skips TLS and payloads, for servers that accept plain SSH connections.

## System-wide mode

This mode uses sing-box with Wintun to create a virtual network adapter (a TUN device) and sends the machine's traffic through the tunnel. Programs with no proxy settings work without knowing anything changed.

Two things happen on their own:

- The Windows system proxy is switched off when system-wide mode starts and restored exactly as it was when it stops. If the program crashes, the saved setting is restored on the next launch.
- The program's own connection to your server bypasses the TUN, so the tunnel does not loop into itself. Everything else goes through the tunnel, including other programs connecting to the same server address.

System-wide mode needs administrator rights. Without them, Alt+Y refuses and the log says why.

## UDP

SSH on its own does not carry UDP. The program uses badvpn-udpgw on your server instead, port 7300 by default. You can change the port or turn the feature off in the interface.

When it works, the log shows "UDP gateway connected", and later "UDP gateway: first UDP reply OK" once a real UDP reply comes back. The second line is the proof.

Without udpgw on the server, TCP still works and DNS in system-wide mode falls back to TCP, which is slower. Voice and game traffic that depends on UDP will not work.

## Connection test

The test field plus Alt+C checks a host and port you type, for example a TeamTalk server with `:10335`. It tries the connection through the tunnel and directly, reads the welcome banner if the server sends one, and sends a small UDP probe.

Use it when one program fails and you do not know where. If the test passes through the tunnel and the program still hangs, the problem is probably in that program's settings, or its traffic is not entering the TUN.

## TeamTalk, honestly

TeamTalk is not confirmed working yet. On version 1.6 it hung while connecting to a server and never got in. Version 1.7 changes how DNS and IPv6 are handled and logs TeamTalk traffic by port, but it has not been retested on the machine where the problem showed up.

If you try it, open an issue with the log lines that mention TeamTalk or DNS, and say whether it connected, hung, or failed fast. That detail decides where to look next. More in [troubleshooting](docs/troubleshooting.md).

## Limits

- Locked `.ehi` files cannot be imported. You type the settings into the fields.
- There is no V2Ray or Xray mode. This program is for SSH, stunnel, and payload configs.
- System-wide mode routes IPv4. IPv6 connections are rejected quickly instead of hanging, so programs fall back to IPv4.
- This is an SSH tunnel, not a full VPN. Traffic leaves from your server; that is all it promises.

## Building from source

You need the .NET 8 SDK from the same download page as the runtime.

```powershell
dotnet publish src/NegmaInjector.App -c Release -r win-x64 --self-contained false
dotnet run --project tests/NegmaInjector.Tests -c Release
```

Or run `build.ps1`, which publishes and assembles the release folder.

## Licence

Negma Injector itself is MIT-licensed; see LICENSE. The all-in-one package bundles sing-box and Wintun, which keep their own licences. Details in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Issues and contributions

For a bug report, include the program version, the connection mode (SSL SNI, payload, or direct SSH), whether system-wide mode was on, and the log lines around the failure. Remove passwords and private server addresses from the log before posting it.

Feature requests are welcome. Keep in mind the program is built around SSH configs; a V2Ray request belongs in a different project.

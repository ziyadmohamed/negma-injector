# Troubleshooting

Read the log first. It is a plain text box in the main window, and most failures name themselves there. The sections below match log lines to causes.

## The tunnel connects, but no program has internet

Check which path you are testing. They fail independently:

- A program set to SOCKS5 `127.0.0.1:1080` tests the SSH tunnel directly.
- The Windows system proxy at `127.0.0.1:8080` tests the HTTP proxy.
- System-wide mode (Alt+Y) tests the TUN.

If the log shows "HTTP proxy: first request OK", the tunnel itself works. If programs still fail in system-wide mode after that, the problem is in the TUN path, not SSH.

One destination failing is not the tunnel failing. Some hosts refuse connections from server addresses, and some names only resolve inside one network. Test a second destination before changing settings.

## System-wide mode will not start

Run the program as administrator. Creating the Wintun adapter and changing routes needs it, and the log says so if you forgot.

Check that `sing-box.exe` and `wintun.dll` sit in the same folder as `NegmaInjector.exe`. The all-in-one package has them there. If you moved the exe on its own, system-wide mode has nothing to run.

Wait for "System-wide mode is ON" before opening programs. "Starting" only means sing-box was launched.

## Everything hangs while system-wide mode is on

Stop system-wide mode with Alt+Y, then the tunnel with Alt+T. Browsing should come back and the Windows proxy setting should be restored; the log confirms the restore.

If this happens after the SSH connection drops, note the log lines around the drop. Since 1.7 the program stops sing-box and restores the proxy on its own when SSH dies. If it did not, that is a bug worth reporting with the log attached.

## DNS problems

In system-wide mode, DNS goes to `1.1.1.1` by default, through the UDP gateway when it is on and over TCP when it is not. You can put a different server, like `8.8.8.8`, in the DNS field.

The log shows the first DNS queries and replies. A query with no reply points at the gateway or the DNS server. No query at all, while a program hangs on a hostname, points at traffic not entering the TUN.

If a program worked before system-wide mode and hangs after, close it, run `ipconfig /flushdns`, and open it again after "System-wide mode is ON". Windows may be holding answers from before the TUN existed, including IPv6 answers the TUN cannot use.

## UDP does not work

Look for two lines: "UDP gateway connected" and "UDP gateway: first UDP reply OK". The first only means the SSH forward to the server's udpgw port opened. The second means a UDP packet went out and a reply came back.

If the first line is missing, check that badvpn-udpgw runs on the server and that the port in the interface matches it. 7300 is the usual port, not a guarantee.

If the first line is there and the second never appears, the gateway is reachable but UDP is not getting through it, or nothing has sent UDP yet. Open a program that uses UDP, or run the connection test with Alt+C, which sends a UDP probe.

## TeamTalk hangs at connect

Known issue, not confirmed fixed. On 1.6, TeamTalk froze while connecting and never reached the server. Version 1.7 changed DNS handling, IPv6 handling, and TeamTalk logging. It needs a retest on a machine where the hang happens.

Things to check, in order:

1. Run the connection test (Alt+C) with the TeamTalk server address and port, for example `host:10335`, before opening TeamTalk. If the tunnel test fails, TeamTalk has no chance either; fix the tunnel or the server address first.
2. Open TeamTalk only after "System-wide mode is ON". A TeamTalk started before the TUN exists keeps the network state it started with.
3. In TeamTalk's preferences, set the bind address to automatic, not to a specific adapter like a USB tethering interface. A program bound to one adapter's address can be blocked by the TUN routing instead of rerouted through it.
4. Check the local TCP and UDP ports in TeamTalk's preferences are 0, the default. Fixed local ports that are taken or firewalled fail before routing matters.
5. Turn off "check for updates at startup" and "connect to latest host on startup" while testing. Both can hang the window before you connect to anything.
6. Try the server by IP address instead of hostname. If the IP works and the hostname hangs, it is DNS. If both hang and the log shows no TeamTalk lines, its traffic is not entering the TUN.
7. Confirm both the TCP port and the UDP port in the server entry. They are usually the same number, 10333 by default, but servers run on other ports.

What the log should show when it works: a DNS query and reply for the hostname, "TeamTalk TCP login connection" with OK and the port, then UDP voice packets seen, then a UDP voice reply received. Where that sequence stops is where the problem is.

TeamTalk has no proxy setting, so the SOCKS5 and HTTP proxies cannot help it. System-wide mode is the only path.

## The Windows proxy stayed off

Starting system-wide mode switches the Windows proxy off and restores it on stop. If the program crashed, the restore happens on the next launch.

If it is still off after that, set it back by hand in Windows Settings under Network and internet, Proxy. Then report it, with what happened before the crash if you remember.

## Reporting a problem

Open an issue with the version, the connection mode, whether system-wide mode was on, and the log lines around the failure. Remove passwords and private server addresses first. A log with the exact error line is worth more than a description of the symptom.

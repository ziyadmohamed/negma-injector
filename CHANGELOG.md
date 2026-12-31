# Changelog

## 1.7

- DNS in system-wide mode now goes through an explicit port 53 rule. Before, it depended on traffic sniffing, and some DNS requests took the wrong path and stalled programs at connect time.
- IPv6 traffic is captured by the TUN and rejected fast. Before, it bypassed the IPv4-only TUN entirely, so a program that tried IPv6 first would hang with nothing in the log.
- New connection test (Alt+C): checks a host and port through the tunnel and directly, reads the server banner, and sends a UDP probe.
- TeamTalk traffic is logged for ports 10333 to 10340, and those lines are exempt from the diagnostic log caps. Earlier versions only watched 10333.
- System-wide mode checks for administrator rights before starting and waits until the TUN adapter is actually up before saying it is on.
- If the SSH connection drops while system-wide mode runs, sing-box stops and the Windows proxy is restored, instead of leaving the whole machine routed into a dead tunnel.
- The saved Windows proxy setting is written to disk before the proxy is switched off, so a crash no longer leaves it off.
- SOCKS connection failures are logged with the destination and how long they took. Timeouts used to close silently.
- Diagnostic log caps reset when system-wide mode starts, so background traffic cannot fill them before you open the program you are testing.

Known open problem: TeamTalk hanging at connect was reported on 1.6 and is not yet confirmed fixed in 1.7.

## 1.6

- Removed the blanket bypass that sent all traffic to the tunnel server's address outside the tunnel. Only Negma Injector and sing-box bypass the TUN now.
- DNS strategy set to IPv4 only, with the DNS cache on.
- The log shows DNS queries and replies crossing the UDP gateway.
- Repeated sing-box connection-closed lines are filtered out of the log. They were normal TCP churn and made it look like UDP was closing.

## 1.5

- DNS in system-wide mode uses UDP through badvpn-udpgw when the gateway is on. TCP DNS needed a fresh SSH channel per lookup and made programs hang at connect.
- TUN MTU set to 1280, mixed stack, endpoint-independent NAT, longer UDP timeout.
- One udpgw flow per client socket instead of one per destination, so background traffic cannot evict a voice flow.
- SOCKS connect timeout cut from 30 seconds to 10, so stalled channels fail instead of freezing the program.

## 1.4

- Starting system-wide mode switches the Windows system proxy off and restores it exactly on stop.
- Fixed a TUN loop where the program's own connection to the server was routed back into the tunnel.

## 1.3

- UDP support through badvpn-udpgw on the SSH server, port 7300 by default.
- Remote DNS switched to TCP, because SSH dynamic forwarding has no UDP.
- sing-box log output cleaned up for screen readers: warn level, no colour codes.

## 1.2

- Fixed system-wide mode failing to start when the DNS field was empty.

## 1.1

- Fixed the HTTP proxy crashing on CONNECT requests with an empty port or an IPv6 target.
- SOCKS requests now send the right address type, and the log names the destination that failed.

## 1.0

- First version: SSL SNI mode with SSH inside TLS, payload proxy mode, direct SSH, local SOCKS5 and HTTP proxies, saved profiles, and system-wide mode through sing-box and Wintun.

using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace NegmaInjector.Core;

/// <summary>
/// System-wide mode: generates a sing-box config with a TUN inbound routing
/// all program traffic into our local SOCKS5. sing-box itself is NOT bundled
/// (GPL-3.0, separate download from its official site); the app starts it
/// if sing-box.exe is placed next to NegmaInjector.exe and run as admin.
/// Config shape is validated against sing-box 1.11.15 (the bundled add-on).
/// </summary>
public static class SingBox
{
    public const string FallbackDnsAddress = "tcp://1.1.1.1";

    /// <summary>
    /// Normalizes the profile DNS field into an address sing-box 1.11 accepts.
    /// Ziyad's real test: an empty DNS field produced
    /// "FATAL ... parse dns server[remote]: invalid server address" and
    /// system-wide mode never started. Empty/invalid/hostname values now
    /// fall back to tcp://1.1.1.1 instead of killing sing-box.
    /// DNS MUST ride TCP here: Ziyad's v1.2 real test showed TUN + TCP
    /// programs working, but every DNS lookup failing because sing-box sent
    /// DNS as a UDP packet connection through the SOCKS outbound and SSH
    /// dynamic forwarding has no UDP associate (rejected, code=1). So bare
    /// IPs become tcp://IP and udp://, quic:// and h3:// (all UDP-based)
    /// are converted to tcp:// with the same authority. tcp/tls/https are
    /// kept. Hostnames are rejected because sing-box 1.11 refuses them
    /// here without a domain resolver.
    /// </summary>
    public static string NormalizeDnsServer(string? raw, out bool corrected)
    {
        corrected = false;
        var s = (raw ?? "").Trim();
        if (s.Length == 0)
        {
            corrected = true;
            return FallbackDnsAddress;
        }

        // scheme://host[:port][/path]
        var schemeEnd = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeEnd > 0)
        {
            var scheme = s[..schemeEnd].ToLowerInvariant();
            var rest = s[(schemeEnd + 3)..];
            if (scheme is "udp" or "tcp" or "tls" or "https" or "quic" or "h3"
                && TryParseIpAuthority(rest, out var authority, out var path))
            {
                // UDP-based DNS cannot cross the SSH SOCKS tunnel (no UDP
                // associate), so force TCP DNS with the same server.
                if (scheme is "udp" or "quic" or "h3") { scheme = "tcp"; path = ""; }
                if (scheme is "https" && path.Length == 0) path = "/dns-query";
                var normalized = $"{scheme}://{authority}{path}";
                corrected = normalized != s;
                return normalized;
            }
            corrected = true;
            return FallbackDnsAddress;
        }

        // Bare IP or IP:port -> explicit TCP DNS (SSH tunnel has no UDP).
        if (TryParseIpAuthority(s, out var bare, out var barePath) && barePath.Length == 0)
        {
            corrected = true; // form changed, value kept
            return "tcp://" + bare;
        }

        corrected = true;
        return FallbackDnsAddress;
    }

    /// <summary>Parses "1.1.1.1", "1.1.1.1:53", "::1", "[::1]:53", each with optional /path.</summary>
    private static bool TryParseIpAuthority(string s, out string authority, out string path)
    {
        authority = "";
        path = "";
        var slash = s.IndexOf('/');
        var hostPort = slash >= 0 ? s[..slash] : s;
        if (slash >= 0) path = s[slash..];
        if (hostPort.Length == 0) return false;

        // [IPv6] or [IPv6]:port
        if (hostPort.StartsWith('['))
        {
            var close = hostPort.IndexOf(']');
            if (close < 0) return false;
            var inside = hostPort[1..close];
            var tail = hostPort[(close + 1)..];
            if (!IPAddress.TryParse(inside, out var ip6)) return false;
            if (tail.Length == 0) { authority = $"[{ip6}]"; return true; }
            if (tail.StartsWith(':') && int.TryParse(tail[1..], out var p6) && p6 is >= 1 and <= 65535)
            {
                authority = $"[{ip6}]:{p6}";
                return true;
            }
            return false;
        }

        // Bare IPv6 (multiple colons, no port) or IPv4.
        if (IPAddress.TryParse(hostPort, out var ip))
        {
            authority = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                ? $"[{ip}]" : ip.ToString();
            return true;
        }

        // IPv4:port
        var colon = hostPort.LastIndexOf(':');
        if (colon > 0
            && IPAddress.TryParse(hostPort[..colon], out var ip4)
            && int.TryParse(hostPort[(colon + 1)..], out var port)
            && port is >= 1 and <= 65535)
        {
            authority = $"{ip4}:{port}";
            return true;
        }
        return false;
    }

    private static readonly Regex AnsiRegex = new(
        "\u001b\\[[0-9;?]*[ -/]*[@-~]|\\[[0-9;]*m",
        RegexOptions.Compiled);

    /// <summary>
    /// Strips ANSI colour codes from a sing-box log line so NVDA reads
    /// "WARN" / "FATAL", not "[33mWARN[0m". Handles both real ESC sequences
    /// and orphan "[36m" fragments left after copying.
    /// </summary>
    public static string CleanLogLine(string? line)
        => line is null ? "" : AnsiRegex.Replace(line, "").TrimEnd();

    /// <summary>
    /// v1.6: sing-box ERROR lines that are normal TUN churn, not failures.
    /// "connection upload/download closed ... forcibly closed" is a TCP
    /// connection through the TUN ending (Ziyad read these as "UDP
    /// closes" - they are not UDP at all). "dns: bad rdata" repeats for
    /// malformed DNS packets Windows itself sends into the hijack.
    /// Suppress these in the UI log; FATAL, outbound failures and every
    /// other error still show.
    /// </summary>
    public static bool IsNoiseLogLine(string? cleanedLine)
    {
        if (string.IsNullOrEmpty(cleanedLine)) return true;
        return cleanedLine.Contains("connection: connection upload closed:", StringComparison.Ordinal)
            || cleanedLine.Contains("connection: connection download closed:", StringComparison.Ordinal)
            || cleanedLine.Contains("dns: process packet connection: unpack request: dns: bad rdata", StringComparison.Ordinal);
    }

    /// <summary>
    /// v1.5: TeamTalk hangs at connect/DNS stage. TCP DNS through the SSH
    /// tunnel opens a fresh SSH channel per lookup and can stall for the
    /// 30s channel timeout, so programs hang "as if the internet is
    /// stuck". UDP through udpgw is now proven on Ziyad's server (first
    /// UDP reply OK), so when the UDP gateway is enabled, DNS rides UDP
    /// like normal DNS. Fake-IP was rejected: UDP voice destinations
    /// would be fake IPs that udpgw cannot send to. Without udpgw, DNS
    /// stays TCP (SSH SOCKS alone has no UDP).
    /// </summary>
    public static string DnsAddressFor(Profile p)
    {
        var address = NormalizeDnsServer(p.DnsServer, out _);
        if (p.UdpgwEnabled && address.StartsWith("tcp://", StringComparison.Ordinal))
            return "udp://" + address[6..];
        return address;
    }

    public static string GenerateConfig(Profile p, IEnumerable<IPAddress>? serverIps = null,
        bool strictRoute = true, string stack = "mixed")
    {
        var dnsAddress = DnsAddressFor(p);

        var rules = new JsonArray
        {
            // NEVER route our own processes into the TUN: NegmaInjector's
            // TLS/SSH connection to the server and sing-box's SOCKS dial to
            // 127.0.0.1 must go direct, or the tunnel eats itself.
            new JsonObject
            {
                ["process_name"] = new JsonArray { "NegmaInjector.exe", "sing-box.exe" },
                ["outbound"] = "direct",
            },
            // Explicit port-53 hijack (after own-process direct, before
            // private direct): DNS to a LAN resolver must not escape.
            new JsonObject { ["port"] = 53, ["action"] = "hijack-dns" },
            // v1.7 reviewer: TeamTalk (ports 10333-10340, Ziyad's 10335)
            // to proxy BEFORE ip_is_private direct, in case its server
            // address ever looks private/LAN. Process rule too.
            new JsonObject
            {
                ["process_name"] = new JsonArray { "TeamTalk.exe", "TeamTalk5.exe", "tt5client.exe" },
                ["outbound"] = "proxy",
            },
            new JsonObject
            {
                ["port"] = new JsonArray { 10333, 10334, 10335, 10336, 10337, 10338, 10339, 10340 },
                ["outbound"] = "proxy",
            },
            // IPv6 captured by the TUN IPv6 address, rejected fast
            // (no_drop: answer immediately, do not blackhole-hang).
            new JsonObject
            {
                ["ip_version"] = 6, ["action"] = "reject",
                ["method"] = "default", ["no_drop"] = true,
            },
        };
        // v1.6: NO blanket server domain/IP direct bypass. Ziyad's
        // TeamTalk server is very plausibly on the same host/IP as his
        // tunnel server (the tunnel server): the v1.4/v1.5
        // domain+ip_cidr direct rules sent TeamTalk TCP/UDP 10333 direct
        // over the carrier (no usable internet), so it hung at connect
        // and no TeamTalk destination ever reached the SOCKS log. The
        // process_name rule above already keeps the tunnel's OWN
        // TLS/SSH to server:444 direct (it originates from
        // NegmaInjector.exe), so other programs to the same IP now go
        // through the tunnel like everything else. The serverIps
        // parameter is kept for call-site compatibility and ignored.
        _ = serverIps;
        // Localhost/LAN direct; everything else goes to the SOCKS proxy.
        rules.Add(new JsonObject { ["ip_is_private"] = true, ["outbound"] = "direct" });

        var root = new JsonObject
        {
            // warn level: info floods the NVDA log with a line per connection.
            // FATAL/ERROR/WARN still show.
            ["log"] = new JsonObject { ["level"] = "warn", ["timestamp"] = true },
            ["dns"] = new JsonObject
            {
                ["servers"] = new JsonArray
                {
                    // Remote DNS detours through the SOCKS proxy, so lookups
                    // travel inside the SSH tunnel, not the carrier network.
                    new JsonObject { ["tag"] = "remote", ["address"] = dnsAddress, ["detour"] = "proxy" },
                    new JsonObject { ["tag"] = "local", ["address"] = "local", ["detour"] = "direct" },
                },
                ["final"] = "remote",
                // TUN is IPv4-only here. ipv4_only (not just prefer):
                // AAAA answers made Windows/programs try IPv6 first and
                // hang at connect (TeamTalk). Cache stays on.
                ["strategy"] = "ipv4_only",
                ["disable_cache"] = false,
            },
            ["inbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "tun",
                    ["tag"] = "tun-in",
                    // v1.7: IPv6 TUN address too, so IPv6 traffic is
                    // CAPTURED and hit by the ip_version 6 reject rule
                    // (fast fail) instead of bypassing the IPv4-only
                    // TUN and hanging on the carrier (TeamTalk AAAA).
                    ["address"] = new JsonArray { "172.19.0.1/30", "fdfe:dcba:9876::1/126" },
                    ["interface_name"] = "NegmaTUN",
                    // v1.5 TeamTalk: default TUN MTU can be 9000, which
                    // invites oversized UDP datagrams that fragment/drop
                    // inside the SSH+udpgw path. 1280 is the safe voice MTU.
                    ["mtu"] = 1280,
                    ["auto_route"] = true,
                    // strict_route stays ON: on Windows it blocks DNS
                    // leaks on other interfaces and forces traffic into
                    // the TUN. auto_redirect is Linux/nftables-only in
                    // sing-box, not available on Windows. Caveat: a
                    // program bound to a specific adapter/source IP
                    // (e.g. TeamTalk bind-IP set to the USB-tether
                    // address) can be blackholed instead of rerouted;
                    // bind must be automatic/0.0.0.0. See README v1.7.
                    ["strict_route"] = strictRoute,
                    // mixed = system TCP + gVisor UDP. The gVisor UDP stack
                    // is what honours endpoint-independent NAT below;
                    // "system" UDP NAT is address-dependent and can drop
                    // voice replies whose source differs from destination.
                    ["stack"] = stack,
                    // Full-cone UDP NAT: one internal UDP socket keeps one
                    // external mapping for every destination, and replies
                    // are accepted from any source endpoint. TeamTalk
                    // (TCP login + UDP voice, ports 10333-10340; Ziyad's 10335) expects
                    // a stable UDP source like a normal NAT gives it.
                    ["endpoint_independent_nat"] = true,
                    ["udp_timeout"] = "5m",
                    // sniff dropped in v1.7: explicit port-53 hijack
                    // rule exists, and sniffing can delay
                    // server-speaks-first protocols like TeamTalk.
                },
            },
            ["outbounds"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "socks",
                    ["tag"] = "proxy",
                    ["server"] = "127.0.0.1",
                    ["server_port"] = p.LocalSocksPort,
                    ["version"] = "5",
                },
                new JsonObject { ["type"] = "direct", ["tag"] = "direct" },
            },
            ["route"] = new JsonObject
            {
                ["rules"] = rules,
                ["final"] = "proxy",
                ["auto_detect_interface"] = true,
            },
        };
        return root.ToJsonString(new JsonSerializerOptions
        {
            WriteIndented = true,
            TypeInfoResolver = new System.Text.Json.Serialization.Metadata.DefaultJsonTypeInfoResolver(),
        });
    }
}

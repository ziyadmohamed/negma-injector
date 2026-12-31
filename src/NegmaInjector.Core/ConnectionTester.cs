using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace NegmaInjector.Core;

/// <summary>
/// v1.7: NVDA-friendly isolation test for a host:port (e.g. Ziyad's
/// TeamTalk server on 10335). Same destination is tried through the
/// local SOCKS5 (SSH tunnel) and directly. The direct attempt runs
/// from NegmaInjector.exe, which sing-box routes direct by process
/// rule, so it measures the true carrier path even while system-wide
/// TUN mode is on. Tunnel OK + TeamTalk hanging means TeamTalk's own
/// traffic is not entering the TUN (bind/interface/DNS), not that
/// the server or SSH channel is unreachable.
/// </summary>
public static class ConnectionTester
{
    public static bool TryParseHostPort(string? raw, out string host, out int port)
    {
        host = ""; port = 0;
        var s = (raw ?? "").Trim();
        if (s.Length == 0) return false;
        string portText;
        if (s.StartsWith('[')) // [IPv6]:port
        {
            var close = s.IndexOf(']');
            if (close < 2 || close + 1 >= s.Length || s[close + 1] != ':') return false;
            host = s[1..close];
            portText = s[(close + 2)..];
        }
        else
        {
            var colon = s.LastIndexOf(':');
            if (colon <= 0) return false;
            host = s[..colon].Trim();
            portText = s[(colon + 1)..].Trim();
            if (host.Contains(':')) return false; // bare IPv6 needs brackets
        }
        return host.Length > 0
            && int.TryParse(portText, out port)
            && port is >= 1 and <= 65535;
    }

    public static async Task<string> TestViaSocksAsync(
        int socksPort, string host, int port, int timeoutSeconds = 8)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            using var tcp = await SocksClient.ConnectAsync(socksPort, host, port, cts.Token);
            var banner = await ReadBannerAsync(tcp, cts.Token);
            return $"OK, connected in {sw.ElapsedMilliseconds} ms." + banner;
        }
        catch (Exception ex)
        {
            return $"FAILED after {sw.ElapsedMilliseconds} ms ({ex.GetType().Name}: {ex.Message})";
        }
    }

    public static async Task<string> TestDirectAsync(
        string host, int port, int timeoutSeconds = 8)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);
            var remote = tcp.Client.RemoteEndPoint as IPEndPoint;
            var banner = await ReadBannerAsync(tcp, cts.Token);
            return $"OK, connected in {sw.ElapsedMilliseconds} ms" +
                   (remote is null ? "." : $" to {remote}.") + banner;
        }
        catch (Exception ex)
        {
            return $"FAILED after {sw.ElapsedMilliseconds} ms ({ex.GetType().Name}: {ex.Message})";
        }
    }

    /// <summary>TeamTalk server speaks first (welcome banner). Reading
    /// it proves application-level reachability, not just TCP open.</summary>
    private static async Task<string> ReadBannerAsync(TcpClient tcp, CancellationToken ct)
    {
        try
        {
            using var bannerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bannerCts.CancelAfter(TimeSpan.FromSeconds(2));
            var buf = new byte[256];
            int n = await tcp.GetStream().ReadAsync(buf, bannerCts.Token);
            if (n == 0) return " Server closed without a banner.";
            var text = System.Text.Encoding.ASCII.GetString(buf, 0, n)
                .Replace("\r", " ").Replace("\n", " ").Trim();
            return $" Server banner: {text}";
        }
        catch { return " No banner within 2 seconds (TCP open, server silent)."; }
    }

    public static async Task<IPAddress?> ResolveIpv4Async(string host)
    {
        if (IPAddress.TryParse(host, out var ip)) return ip;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var addrs = await Dns.GetHostAddressesAsync(host, cts.Token);
            return addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                        .FirstOrDefault();
        }
        catch { return null; }
    }

    /// <summary>UDP probe via SOCKS5 UDP ASSOCIATE (udpgw). No reply is
    /// inconclusive; a reply proves UDP end to end.</summary>
    public static async Task<string> TestUdpViaSocksAsync(
        int socksPort, string host, int port, int timeoutSeconds = 4)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds + 4));
            using var tcp = new TcpClient(AddressFamily.InterNetwork);
            await tcp.ConnectAsync(IPAddress.Loopback, socksPort, cts.Token);
            var stream = tcp.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, cts.Token);
            var greet = new byte[2];
            await SocksClient.ReadExactAsync(stream, greet, cts.Token);
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, cts.Token);
            var head = new byte[4];
            await SocksClient.ReadExactAsync(stream, head, cts.Token);
            if (head[1] != 0)
                return $"FAILED, UDP ASSOCIATE refused (reply code {head[1]}). UDP gateway may be off.";
            int addrLen = head[3] switch { 1 => 4, 4 => 16, _ => -1 };
            if (addrLen == -1)
            {
                var len = new byte[1];
                await SocksClient.ReadExactAsync(stream, len, cts.Token);
                addrLen = len[0];
            }
            var bound = new byte[addrLen + 2];
            await SocksClient.ReadExactAsync(stream, bound, cts.Token);
            int relayPort = (bound[^2] << 8) | bound[^1];
            var dest = await ResolveIpv4Async(host);
            if (dest is null) return "FAILED, could not resolve host for UDP probe.";
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var payload = System.Text.Encoding.ASCII.GetBytes("negma-udp-probe");
            var datagram = Socks5Server.WrapUdpDatagram(new IPEndPoint(dest, port), payload);
            await udp.SendAsync(datagram, new IPEndPoint(IPAddress.Loopback, relayPort), cts.Token);
            using var replyCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            replyCts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
            try
            {
                var reply = await udp.ReceiveAsync(replyCts.Token);
                return $"OK, UDP reply in {sw.ElapsedMilliseconds} ms ({reply.Buffer.Length} bytes). UDP works end to end.";
            }
            catch (OperationCanceledException)
            {
                return $"SENT, no UDP reply within {timeoutSeconds} seconds. Inconclusive: server may ignore probe payloads.";
            }
        }
        catch (Exception ex)
        {
            return $"FAILED after {sw.ElapsedMilliseconds} ms ({ex.GetType().Name}: {ex.Message})";
        }
    }
}

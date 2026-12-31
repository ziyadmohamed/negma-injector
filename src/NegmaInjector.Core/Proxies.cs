using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NegmaInjector.Core;

/// <summary>SOCKS5 failure with the destination and reply code, so logs are diagnosable.</summary>
public sealed class SocksConnectException : Exception
{
    public string DestinationHost { get; }
    public int DestinationPort { get; }
    public int ReplyCode { get; }
    public SocksConnectException(string host, int port, int replyCode)
        : base($"SOCKS5 connect to {FormatHost(host)}:{port} failed, reply code {replyCode} ({ReplyName(replyCode)}). " +
               "The SSH server refused the direct-tcpip channel for this destination.")
    {
        DestinationHost = host; DestinationPort = port; ReplyCode = replyCode;
    }
    internal static string FormatHost(string host) =>
        host.Contains(':') && !host.StartsWith("[") ? $"[{host}]" : host;
    internal static string ReplyName(int code) => code switch
    {
        0 => "succeeded", 1 => "general SOCKS server failure / channel refused",
        2 => "connection not allowed by ruleset", 3 => "network unreachable",
        4 => "host unreachable", 5 => "connection refused", 6 => "TTL expired",
        7 => "command not supported", 8 => "address type not supported",
        _ => "unknown",
    };
}

/// <summary>Minimal SOCKS5 client used by the HTTP proxy to reach the SSH dynamic port.</summary>
public static class SocksClient
{
    public static async Task<TcpClient> ConnectAsync(int socksPort, string host, int port, CancellationToken ct)
    {
        host = NormalizeHost(host);
        if (host.Length == 0) throw new ArgumentException("Destination host is empty.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be 1-65535.");

        var tcp = new TcpClient(AddressFamily.InterNetwork);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            // 10s, not 30s: a stalled SSH channel open made programs
            // (TeamTalk) hang at connect as if the internet was stuck.
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            await tcp.ConnectAsync(IPAddress.Loopback, socksPort, timeout.Token);
            var s = tcp.GetStream();
            await s.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token); // ver, 1 method, no-auth
            var buf = new byte[2];
            await ReadExactAsync(s, buf, timeout.Token);
            if (buf[0] != 5 || buf[1] != 0)
                throw new InvalidOperationException($"SOCKS5 handshake to 127.0.0.1:{socksPort} refused (method {buf[1]}).");

            var req = BuildConnectRequest(host, port);
            await s.WriteAsync(req, timeout.Token);

            var head = new byte[4];
            await ReadExactAsync(s, head, timeout.Token);
            if (head[0] != 5) throw new InvalidOperationException("Bad SOCKS5 reply version.");
            if (head[1] != 0) throw new SocksConnectException(host, port, head[1]);
            int addrLen = head[3] switch
            {
                1 => 4, 4 => 16,
                3 => -1,
                _ => throw new InvalidOperationException($"Bad SOCKS5 reply address type {head[3]}."),
            };
            if (addrLen == -1)
            {
                var len = new byte[1];
                await ReadExactAsync(s, len, timeout.Token);
                addrLen = len[0];
            }
            await ReadExactAsync(s, new byte[addrLen + 2], timeout.Token);
            return tcp;
        }
        catch
        {
            tcp.Dispose();
            throw;
        }
    }

    /// <summary>Build a SOCKS5 CONNECT request with the correct address type:
    /// IPv4 literal = 1, domain (punycode) = 3, IPv6 literal = 4.</summary>
    public static byte[] BuildConnectRequest(string host, int port)
    {
        host = NormalizeHost(host);
        var req = new List<byte> { 5, 1, 0 };
        if (IPAddress.TryParse(host, out var ip))
        {
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                req.Add(1);
                req.AddRange(ip.GetAddressBytes());
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                req.Add(4);
                req.AddRange(ip.GetAddressBytes());
            }
            else throw new ArgumentException($"Unsupported address family for {host}.", nameof(host));
        }
        else
        {
            string ascii;
            try { ascii = new IdnMapping().GetAscii(host.TrimEnd('.')); }
            catch { ascii = host; }
            var hostBytes = Encoding.ASCII.GetBytes(ascii);
            if (hostBytes.Length is 0 or > 255)
                throw new ArgumentException($"Destination host name length {hostBytes.Length} is invalid for SOCKS5.", nameof(host));
            req.Add(3);
            req.Add((byte)hostBytes.Length);
            req.AddRange(hostBytes);
        }
        req.Add((byte)(port >> 8));
        req.Add((byte)(port & 0xFF));
        return req.ToArray();
    }

    internal static string NormalizeHost(string host)
    {
        host = (host ?? "").Trim();
        if (host.StartsWith("[") && host.EndsWith("]") && host.Length > 2)
            host = host[1..^1];
        return host;
    }

    public static async Task ReadExactAsync(Stream s, byte[] buf, CancellationToken ct)
    {
        int got = 0;
        while (got < buf.Length)
        {
            int n = await s.ReadAsync(buf.AsMemory(got), ct);
            if (n == 0) throw new EndOfStreamException("Connection closed.");
            got += n;
        }
    }
}

/// <summary>Parsed HTTP proxy request target.</summary>
public sealed record HttpTarget(string Method, string Host, int Port, string PathAndQuery, bool IsConnect, string? Warning);

/// <summary>
/// Robust HTTP proxy target parser. Handles CONNECT authority-form
/// (host:port, host, host: with empty port, [IPv6]:port, bare IPv6),
/// absolute-form (http://host/path, https://[IPv6]:port/path),
/// origin-form (/path with Host header) and rejects empty/malformed
/// requests with an error string instead of throwing FormatException.
/// </summary>
public static class HttpTargetParser
{
    public static bool TryParse(string? requestLine, string? hostHeader,
        out HttpTarget? target, out string error)
    {
        target = null; error = "";
        if (string.IsNullOrWhiteSpace(requestLine))
        {
            error = "empty request line";
            return false;
        }
        var parts = requestLine.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            error = $"malformed request line: {Truncate(requestLine)}";
            return false;
        }
        var method = parts[0].ToUpperInvariant();
        var raw = parts[1].Trim();
        if (raw.Length == 0)
        {
            error = "empty request target";
            return false;
        }

        if (method == "CONNECT")
        {
            if (!TryParseAuthority(raw, 443, out var host, out var port, out var warning, out error))
                return false;
            target = new HttpTarget(method, host, port, "", true, warning);
            return true;
        }

        // Absolute-form: http://host[:port]/path
        if (raw.Contains("://"))
        {
            if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri) || uri.Host.Length == 0)
            {
                error = $"malformed absolute URI: {Truncate(raw)}";
                return false;
            }
            int port = uri.IsDefaultPort ? (uri.Scheme == "https" ? 443 : 80) : uri.Port;
            target = new HttpTarget(method, SocksClient.NormalizeHost(uri.Host), port,
                uri.PathAndQuery.Length == 0 ? "/" : uri.PathAndQuery, false, null);
            return true;
        }

        // Origin-form (/path or *) needs the Host header.
        if (raw.StartsWith("/") || raw == "*")
        {
            if (string.IsNullOrWhiteSpace(hostHeader))
            {
                error = $"origin-form request without Host header: {Truncate(requestLine)}";
                return false;
            }
            if (!TryParseAuthority(hostHeader.Trim(), 80, out var host, out var port, out var warning, out error))
                return false;
            target = new HttpTarget(method, host, port, raw == "*" ? "/" : raw, false, warning);
            return true;
        }

        error = $"unsupported request target: {Truncate(raw)}";
        return false;
    }

    /// <summary>Parse authority-form host[:port], [IPv6][:port], bare IPv6, host: (empty port = default).</summary>
    public static bool TryParseAuthority(string authority, int defaultPort,
        out string host, out int port, out string? warning, out string error)
    {
        host = ""; port = defaultPort; warning = null; error = "";
        authority = (authority ?? "").Trim();
        if (authority.Length == 0) { error = "empty authority (no host)"; return false; }

        // Strip any userinfo.
        int at = authority.LastIndexOf('@');
        if (at >= 0) authority = authority[(at + 1)..];

        string? portText = null;
        if (authority.StartsWith("["))
        {
            int close = authority.IndexOf(']');
            if (close < 0) { error = $"unterminated IPv6 literal: {Truncate(authority)}"; return false; }
            host = authority[1..close];
            var rest = authority[(close + 1)..];
            if (rest.Length > 0)
            {
                if (!rest.StartsWith(":")) { error = $"junk after IPv6 literal: {Truncate(authority)}"; return false; }
                portText = rest[1..];
            }
        }
        else
        {
            int firstColon = authority.IndexOf(':');
            int lastColon = authority.LastIndexOf(':');
            if (firstColon >= 0 && firstColon == lastColon)
            {
                host = authority[..firstColon];
                portText = authority[(firstColon + 1)..];
            }
            else if (firstColon >= 0)
            {
                // Several colons: bare IPv6 literal without brackets/port.
                if (IPAddress.TryParse(authority, out var ip6) &&
                    ip6.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    host = authority;
                    warning = "bare IPv6 literal without brackets; using default port";
                }
                else { error = $"malformed authority: {Truncate(authority)}"; return false; }
            }
            else host = authority;
        }

        host = SocksClient.NormalizeHost(host);
        if (host.Length == 0) { error = $"empty host in authority: {Truncate(authority)}"; return false; }

        if (portText is not null)
        {
            if (portText.Length == 0)
            {
                // Exact v1 failure: "CONNECT host: HTTP/1.1" -> int.Parse("") threw.
                port = defaultPort;
                warning = $"empty port in authority, using default port {defaultPort}";
            }
            else if (!int.TryParse(portText, out port) || port is < 1 or > 65535)
            {
                error = $"invalid port '{portText}' in authority: {Truncate(authority)}";
                return false;
            }
        }
        return true;
    }

    private static string Truncate(string s) => s.Length <= 120 ? s : s[..120] + "...";
}

/// <summary>Local HTTP proxy: CONNECT for HTTPS, plain GET/POST forwarding. Goes out via SOCKS5.</summary>
public sealed class HttpProxyServer
{
    private readonly int _port;
    private readonly int _socksPort;
    private readonly Action<string> _log;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private int _successLogged;

    public HttpProxyServer(int port, int socksPort, Action<string> log)
    {
        _port = port; _socksPort = socksPort; _log = log;
    }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Loopback, _port);
        _listener.Start();
        _ = AcceptLoopAsync(_cts.Token);
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _listener?.Stop(); } catch { }
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await _listener!.AcceptTcpClientAsync(ct); }
            catch { break; }
            _ = HandleAsync(client, ct);
        }
    }

    /// <summary>
    /// Connect via the SSH SOCKS5 port. First try the host as given (domain
    /// names are resolved by the SSH server). If the server refuses the
    /// channel for a domain name (reply code 1, as in Ziyad's real test),
    /// resolve locally and retry with IPv4, then IPv6. Some SSH/stunnel
    /// setups and Android HTTP Injector resolve on the client side, and
    /// servers with broken DNS reject domain direct-tcpip requests.
    /// </summary>
    internal async Task<TcpClient> ConnectUpstreamAsync(HttpTarget target, CancellationToken ct)
    {
        try
        {
            return await SocksClient.ConnectAsync(_socksPort, target.Host, target.Port, ct);
        }
        catch (SocksConnectException ex) when (!IPAddress.TryParse(target.Host, out _))
        {
            _log($"HTTP proxy: {ex.Message} Retrying {target.Host}:{target.Port} with locally resolved IP addresses ...");
            IPAddress[] addresses;
            try
            {
                if (target.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
                    addresses = new[] { IPAddress.Loopback, IPAddress.IPv6Loopback };
                else
                {
                    using var dnsTimeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    dnsTimeout.CancelAfter(TimeSpan.FromSeconds(5));
                    addresses = await Dns.GetHostAddressesAsync(target.Host, dnsTimeout.Token);
                }
            }
            catch (Exception dnsEx)
            {
                _log($"HTTP proxy: local DNS lookup for {target.Host} failed ({dnsEx.GetType().Name}: {dnsEx.Message}). " +
                     "If SOCKS5 direct in a program also fails for every site, the SSH account may not allow TCP forwarding.");
                throw;
            }
            // IPv4 first: many SSH servers handle it more reliably than IPv6.
            var ordered = addresses
                .OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
                .Distinct().Take(4).ToList();
            Exception? last = ex;
            foreach (var addr in ordered)
            {
                try
                {
                    var tcp = await SocksClient.ConnectAsync(_socksPort, addr.ToString(), target.Port, ct);
                    _log($"HTTP proxy: connected to {target.Host}:{target.Port} via resolved IP {addr}.");
                    return tcp;
                }
                catch (Exception retryEx)
                {
                    last = retryEx;
                    _log($"HTTP proxy: retry to {target.Host} ({addr}):{target.Port} failed: {retryEx.Message}");
                }
            }
            throw last ?? ex;
        }
    }

    private async Task HandleAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        try
        {
            var stream = client.GetStream();
            var (header, _) = await Transports.ReadHttpHeaderAsync(stream, ct);
            var lines = header.Replace("\r\n", "\n").Split('\n');
            var requestLine = lines.Length > 0 ? lines[0] : "";
            string? hostHeader = null;
            foreach (var line in lines.Skip(1))
            {
                if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                    hostHeader = line[5..].Trim();
            }

            if (!HttpTargetParser.TryParse(requestLine, hostHeader, out var target, out var parseError) || target is null)
            {
                _log($"HTTP proxy: rejected bad request ({parseError}).");
                await TryWriteAsync(stream, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n", ct);
                return;
            }
            if (target.Warning is not null)
                _log($"HTTP proxy: {target.Method} {SocksConnectException.FormatHost(target.Host)}:{target.Port} ({target.Warning}).");

            TcpClient upstream;
            try
            {
                upstream = await ConnectUpstreamAsync(target, ct);
            }
            catch (Exception ex)
            {
                _log($"HTTP proxy: {target.Method} {SocksConnectException.FormatHost(target.Host)}:{target.Port} FAILED " +
                     $"({ex.GetType().Name}: {ex.Message})");
                await TryWriteAsync(stream, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n", ct);
                return;
            }

            using (upstream)
            {
                var up = upstream.GetStream();
                if (target.IsConnect)
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n"), ct);
                }
                else
                {
                    var fwdLines = new List<string> { $"{target.Method} {target.PathAndQuery} HTTP/1.1" };
                    fwdLines.AddRange(lines.Skip(1).Where(l =>
                        l.Length > 0 && !l.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)));
                    await up.WriteAsync(Encoding.ASCII.GetBytes(string.Join("\r\n", fwdLines) + "\r\n\r\n"), ct);
                }
                if (Interlocked.Exchange(ref _successLogged, 1) == 0)
                    _log($"HTTP proxy: first request OK ({target.Method} {SocksConnectException.FormatHost(target.Host)}:{target.Port}). " +
                         "HTTP proxy path works; SOCKS5 direct uses the same SSH tunnel.");
                var t1 = stream.CopyToAsync(up, ct);
                var t2 = up.CopyToAsync(stream, ct);
                await Task.WhenAny(t1, t2);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log($"HTTP proxy: connection error ({ex.GetType().Name}: {ex.Message})");
        }
    }

    private static async Task TryWriteAsync(Stream stream, string text, CancellationToken ct)
    {
        try { await stream.WriteAsync(Encoding.ASCII.GetBytes(text), ct); } catch { }
    }
}

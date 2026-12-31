using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace NegmaInjector.Core;

/// <summary>
/// Our own local SOCKS5 server on the public port (default 1080).
/// CONNECT is relayed to the SSH dynamic-forwarding port (internal).
/// UDP ASSOCIATE is translated to badvpn-udpgw, because SSH dynamic
/// forwarding rejects UDP associate (reply code 1 in Ziyad's v1.2 test,
/// which killed every DNS lookup in system-wide mode). If udpgw is
/// disabled/unavailable, UDP ASSOCIATE gets reply code 7 and TCP DNS
/// (the default) still works.
/// </summary>
public sealed class Socks5Server
{
    private readonly int _port;
    private readonly int _internalSocksPort;
    private readonly UdpGwClient? _udpgw;
    private readonly Action<string> _log;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private readonly HashSet<string> _teamTalkLogged = new();
    private readonly HashSet<string> _loggedUdpDestinations = new();
    private readonly HashSet<string> _loggedTcpDestinations = new();
    private readonly HashSet<string> _loggedDnsQueries = new();
    private readonly object _loggedUdpLock = new();

    /// <summary>TeamTalk default TCP login + UDP voice port.</summary>
    public const int TeamTalkPort = 10333;
    /// <summary>Ziyad's TeamTalk server is on 10335, not the default
    /// 10333 (v1.5/v1.6 diagnostics matched 10333 only and would have
    /// missed it). Detect the whole common TeamTalk range.</summary>
    public const int TeamTalkPortFirst = 10333;
    public const int TeamTalkPortLast = 10340;
    public static bool IsTeamTalkPort(int port)
        => port is >= TeamTalkPortFirst and <= TeamTalkPortLast;
    private bool TeamTalkLogOnce(string key)
    { lock (_loggedUdpLock) return _teamTalkLogged.Add(key); }

    /// <summary>
    /// v1.5: one udpgw flow per CLIENT socket, not per destination.
    /// badvpn-udpgw servers commonly cap connections per client (default
    /// max-connections-for-client is small, e.g. 10, with LRU eviction),
    /// so a flow per destination lets background QUIC/DNS traffic evict
    /// the TeamTalk voice flow. One conid per client socket also gives
    /// the app one stable server-side UDP source port for every
    /// destination (full-cone), which voice apps expect.
    /// </summary>
    public static string UdpFlowKey(IPEndPoint client) => client.ToString();

    /// <summary>
    /// Rebind (fresh server-side UDP socket) only when a flow has been
    /// idle long enough that the gateway/NAT may have dropped it.
    /// Rebinding every packet would change the source port constantly
    /// and break voice servers that track the client by source endpoint.
    /// </summary>
    public static bool ShouldRebind(DateTimeOffset lastSentUtc, DateTimeOffset nowUtc)
        => nowUtc - lastSentUtc > TimeSpan.FromSeconds(30);

    public Socks5Server(int port, int internalSocksPort, UdpGwClient? udpgw, Action<string> log)
    {
        _port = port; _internalSocksPort = internalSocksPort; _udpgw = udpgw; _log = log;
    }

    private int _associationCount;
    public int AssociationCount => Volatile.Read(ref _associationCount);

    /// <summary>Reset diagnostic caps at system-wide start so TeamTalk
    /// lines are not hidden by earlier background traffic. TeamTalk
    /// logging itself is cap-exempt (own once-set).</summary>
    public void ResetDiagnostics()
    {
        lock (_loggedUdpLock)
        {
            _loggedUdpDestinations.Clear();
            _loggedTcpDestinations.Clear();
            _loggedDnsQueries.Clear();
            _teamTalkLogged.Clear();
        }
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

    private async Task HandleAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        try
        {
            var stream = client.GetStream();
            var greet = new byte[2];
            await SocksClient.ReadExactAsync(stream, greet, ct);
            if (greet[0] != 5) return;
            await SocksClient.ReadExactAsync(stream, new byte[greet[1]], ct);
            await stream.WriteAsync(new byte[] { 5, 0 }, ct); // no auth

            var head = new byte[4];
            await SocksClient.ReadExactAsync(stream, head, ct);
            if (head[0] != 5) return;
            byte cmd = head[1];
            var (host, port) = await ReadAddressAsync(stream, head[3], ct);

            if (cmd == 1) // CONNECT
            {
                try { client.NoDelay = true; } catch { }
                TcpClient upstream;
                var connectSw = Stopwatch.StartNew();
                try { upstream = await SocksClient.ConnectAsync(_internalSocksPort, host, port, ct); }
                catch (Exception ex)
                {
                    // Reviewer HIGH: timeouts were swallowed silently,
                    // client hung with no reply/log. Always reply+log.
                    byte reply = ex is SocksConnectException sce ? (byte)sce.ReplyCode : (byte)4;
                    _log($"SOCKS5 CONNECT to {host}:{port} FAILED after {connectSw.ElapsedMilliseconds} ms " +
                         $"({ex.GetType().Name}: {ex.Message}). Replying code {reply} so the program fails fast instead of hanging.");
                    if (IsTeamTalkPort(port))
                        _log($"TeamTalk TCP login connection to {host}:{port} FAILED after {connectSw.ElapsedMilliseconds} ms. " +
                             "TeamTalk cannot even connect/login through the tunnel.");
                    try { await ReplyAsync(stream, reply, 0, ct); } catch { }
                    return;
                }
                try { upstream.NoDelay = true; } catch { }
                if (IsTeamTalkPort(port))
                    _log($"TeamTalk TCP channel to {host}:{port} opened in {connectSw.ElapsedMilliseconds} ms.");
                LogTcpDestination(host, port);
                if (IsTeamTalkPort(port) && TeamTalkLogOnce($"tcp-ok {host}:{port}"))
                    _log($"TeamTalk TCP login connection to {host}:{port} OK through the tunnel. " +
                         "If TeamTalk still fails, it is the UDP voice path, not login.");
                using (upstream)
                {
                    await ReplyAsync(stream, 0, 0, ct);
                    var up = upstream.GetStream();
                    var t1 = stream.CopyToAsync(up, ct);
                    var t2 = up.CopyToAsync(stream, ct);
                    await Task.WhenAny(t1, t2);
                }
            }
            else if (cmd == 3) // UDP ASSOCIATE
            {
                if (_udpgw is null || !_udpgw.IsConnected)
                {
                    _log("SOCKS5 UDP ASSOCIATE refused: UDP gateway (udpgw) is disabled or not connected. " +
                         "TCP programs and TCP DNS still work.");
                    await ReplyAsync(stream, 7, 0, ct);
                    return;
                }
                await HandleUdpAssociateAsync(client, stream, ct);
            }
            else
            {
                await ReplyAsync(stream, 7, 0, ct);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            _log($"SOCKS5 server connection error ({ex.GetType().Name}: {ex.Message})");
        }
    }

    private async Task HandleUdpAssociateAsync(TcpClient tcpClient, NetworkStream stream, CancellationToken ct)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        // Voice bursts should not be dropped by a small default buffer.
        try
        {
            udp.Client.ReceiveBufferSize = 1024 * 1024;
            udp.Client.SendBufferSize = 1024 * 1024;
        }
        catch { }
        int udpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        await ReplyAsync(stream, 0, udpPort, ct);
        int assoc = Interlocked.Increment(ref _associationCount);
        _log($"SOCKS5 UDP ASSOCIATE accepted on 127.0.0.1:{udpPort}, forwarding UDP via udpgw. Active associations: {assoc}.");

        // One udpgw flow (conid) per client socket (see UdpFlowKey).
        var flows = new Dictionary<string, (ushort Conid, DateTimeOffset LastSentUtc)>();
        var flowLock = new object();
        using var assocCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

        // Association lives as long as the TCP control connection.
        _ = Task.Run(async () =>
        {
            var buf = new byte[256];
            try { while (await stream.ReadAsync(buf, assocCts.Token) > 0) { } }
            catch { }
            assocCts.Cancel();
        }, assocCts.Token);

        try
        {
            while (!assocCts.IsCancellationRequested)
            {
                UdpReceiveResult datagram;
                try { datagram = await udp.ReceiveAsync(assocCts.Token); }
                catch { break; }
                if (!TryParseUdpDatagram(datagram.Buffer, out var destHost, out var destPort, out var payload))
                    continue;
                // Concurrent dispatch: one slow destination must not
                // head-of-line block voice/DNS behind it.
                _ = Task.Run(async () =>
                {
                IPEndPoint? destination = ResolveIpv4(destHost, destPort);
                if (destination is null) return;

                LogUdpDestination(destination);
                if (destination.Port == 53) LogDnsPacket(payload, isReply: false);
                string key = UdpFlowKey(datagram.RemoteEndPoint);
                ushort conid;
                bool rebind;
                lock (flowLock)
                {
                    var now = DateTimeOffset.UtcNow;
                    if (!flows.TryGetValue(key, out var flow))
                    {
                        var clientEp = datagram.RemoteEndPoint;
                        conid = _udpgw!.RegisterFlow((source, data) =>
                        {
                            if (source.Port == 53) LogDnsPacket(data, isReply: true);
                            if (IsTeamTalkPort(source.Port)
                                && TeamTalkLogOnce($"udp-reply {source}"))
                                _log($"TeamTalk UDP voice reply received from {source} through udpgw. " +
                                     "UDP voice path works end to end.");
                            var wrapped = WrapUdpDatagram(source, data);
                            try { udp.Send(wrapped, wrapped.Length, clientEp); } catch { }
                        });
                        rebind = true;
                        flows[key] = (conid, now);
                    }
                    else
                    {
                        conid = flow.Conid;
                        rebind = ShouldRebind(flow.LastSentUtc, now);
                        flows[key] = (conid, now);
                    }
                }
                try
                {
                    await _udpgw!.SendAsync(conid, destination, payload, rebind, assocCts.Token);
                }
                catch (Exception ex)
                {
                    _log($"UDP gateway send to {destination} failed: {ex.Message}");
                }
                }, assocCts.Token);
            }
        }
        finally
        {
            lock (flowLock)
            {
                foreach (var flow in flows.Values) _udpgw?.UnregisterFlow(flow.Conid);
                flows.Clear();
            }
            int left = Interlocked.Decrement(ref _associationCount);
            _log($"SOCKS5 UDP association closed. Active associations: {Math.Max(0, left)}.");
        }
    }

    /// <summary>
    /// v1.6 diagnostic: first 20 distinct DNS query names/types and
    /// replies (answers + rcode) crossing udpgw, so a hanging program's
    /// resolution is visible in the log. Warn-friendly, capped.
    /// </summary>
    private void LogDnsPacket(byte[] packet, bool isReply)
    {
        if (!DnsPacket.TryParse(packet, out var isResponse, out var name,
                out var qtype, out var rcode, out var answers))
            return;
        string key = (isReply ? "reply " : "query ") + name + " " + qtype;
        lock (_loggedUdpLock)
        {
            if (_loggedDnsQueries.Count >= 20 || !_loggedDnsQueries.Add(key)) return;
        }
        if (!isReply && !isResponse)
            _log($"DNS query seen: {name} {DnsPacket.QTypeName(qtype)}");
        else if (isReply && isResponse)
            _log($"DNS reply: {name} {DnsPacket.QTypeName(qtype)} rcode={rcode}" +
                 (answers.Count > 0 ? " answers=" + string.Join(",", answers) : " no A/AAAA answers"));
    }

    /// <summary>
    /// Diagnostic logging without flooding NVDA: first 30 distinct UDP
    /// destinations, plus TeamTalk ports 10333-10340 (Ziyad's server: 10335).
    /// </summary>
    private void LogUdpDestination(IPEndPoint destination)
    {
        if (IsTeamTalkPort(destination.Port)
            && TeamTalkLogOnce($"udp-seen {destination}"))
            _log($"TeamTalk UDP voice packets seen, destination {destination}. " +
                 "Watch for a TeamTalk UDP voice reply line; if none comes, " +
                 "packets go out but the server reply does not come back.");
        lock (_loggedUdpLock)
        {
            if (_loggedUdpDestinations.Count < 30 && _loggedUdpDestinations.Add(destination.ToString()))
                _log($"UDP destination seen: {destination}");
        }
    }

    /// <summary>First 30 distinct TCP destinations, for connect-stage diagnosis.</summary>
    private void LogTcpDestination(string host, int port)
    {
        lock (_loggedUdpLock)
        {
            if (_loggedTcpDestinations.Count < 30 && _loggedTcpDestinations.Add($"{host}:{port}"))
                _log($"TCP destination connected: {host}:{port}");
        }
    }

    /// <summary>IPv4 literal only, no inline local DNS (head-of-line
    /// + TUN DNS contamination). sing-box sends IP destinations;
    /// hostname UDP destinations are dropped and logged once.</summary>
    private IPEndPoint? ResolveIpv4(string host, int port)
    {
        if (IPAddress.TryParse(host, out var ip)
            && ip.AddressFamily == AddressFamily.InterNetwork)
            return new IPEndPoint(ip, port);
        lock (_loggedUdpLock)
        {
            if (_loggedUdpDestinations.Add("drop " + host))
                _log($"SOCKS5 UDP: destination {host}:{port} is not an IPv4 literal; datagram dropped (no local DNS in UDP path).");
        }
        return null;
    }

    /// <summary>SOCKS5 UDP header: RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT, then payload.</summary>
    public static bool TryParseUdpDatagram(byte[] buf, out string host, out int port, out byte[] payload)
    {
        host = ""; port = 0; payload = Array.Empty<byte>();
        if (buf.Length < 4 || buf[2] != 0) return false; // fragmented datagrams unsupported
        int at = 4;
        switch (buf[3])
        {
            case 1:
                if (buf.Length < at + 4 + 2) return false;
                host = new IPAddress(buf.AsSpan(at, 4)).ToString(); at += 4;
                break;
            case 4:
                if (buf.Length < at + 16 + 2) return false;
                host = new IPAddress(buf.AsSpan(at, 16)).ToString(); at += 16;
                break;
            case 3:
                if (buf.Length < at + 1) return false;
                int len = buf[at++];
                if (buf.Length < at + len + 2) return false;
                host = Encoding.ASCII.GetString(buf, at, len); at += len;
                break;
            default:
                return false;
        }
        port = (buf[at] << 8) | buf[at + 1];
        payload = buf[(at + 2)..];
        return true;
    }

    public static byte[] WrapUdpDatagram(IPEndPoint source, byte[] payload)
    {
        var addr = source.Address.GetAddressBytes();
        var buf = new byte[4 + addr.Length + 2 + payload.Length];
        buf[3] = (byte)(source.AddressFamily == AddressFamily.InterNetworkV6 ? 4 : 1);
        addr.CopyTo(buf.AsSpan(4));
        int portAt = 4 + addr.Length;
        buf[portAt] = (byte)(source.Port >> 8);
        buf[portAt + 1] = (byte)(source.Port & 0xFF);
        payload.CopyTo(buf.AsSpan(portAt + 2));
        return buf;
    }

    private static async Task<(string Host, int Port)> ReadAddressAsync(Stream stream, byte atyp, CancellationToken ct)
    {
        string host;
        switch (atyp)
        {
            case 1:
                var b4 = new byte[4];
                await SocksClient.ReadExactAsync(stream, b4, ct);
                host = new IPAddress(b4).ToString();
                break;
            case 4:
                var b6 = new byte[16];
                await SocksClient.ReadExactAsync(stream, b6, ct);
                host = new IPAddress(b6).ToString();
                break;
            case 3:
                var len = new byte[1];
                await SocksClient.ReadExactAsync(stream, len, ct);
                var name = new byte[len[0]];
                await SocksClient.ReadExactAsync(stream, name, ct);
                host = Encoding.ASCII.GetString(name);
                break;
            default:
                throw new InvalidDataException($"Unsupported SOCKS5 address type {atyp}.");
        }
        var portBuf = new byte[2];
        await SocksClient.ReadExactAsync(stream, portBuf, ct);
        return (host, (portBuf[0] << 8) | portBuf[1]);
    }

    private static async Task ReplyAsync(Stream stream, byte replyCode, int boundPort, CancellationToken ct)
    {
        await stream.WriteAsync(new byte[]
        {
            5, replyCode, 0, 1, 127, 0, 0, 1,
            (byte)(boundPort >> 8), (byte)(boundPort & 0xFF),
        }, ct);
    }
}

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace NegmaInjector.Core;

/// <summary>
/// badvpn-udpgw client protocol (the UDP gateway HTTP Injector-style SSH
/// servers run, usually on 127.0.0.1:7300 on the server, reached through an
/// SSH local forward). Wire format, from ambrop72/badvpn
/// protocol/udpgw_proto.h and protocol/packetproto.h:
///   uint16 LE body length | flags u8 | conid u16 LE |
///   address (IPv4 4 bytes or IPv6 16 bytes, network order) |
///   port u16 BE | UDP payload
/// Flags: keepalive 0x01, rebind 0x02, dns 0x04, ipv6 0x08.
/// The dns flag is deliberately NOT set: it means "ignore the address,
/// forward to the gateway's configured resolver" (transparent DNS).
/// Our DNS packets carry an explicit destination (1.1.1.1:53), so
/// generic forwarding is correct; setting the flag would silently
/// change which resolver answers. (Checked v1.6 re sing-box
/// "dns: bad rdata" repeats - not caused by this flag.)
/// Keepalive packets carry no address/payload. SSH dynamic SOCKS forwarding
/// itself has no UDP associate, which is why this gateway exists.
/// </summary>
public static class UdpGwProtocol
{
    public const byte FlagKeepalive = 0x01;
    public const byte FlagRebind = 0x02;
    public const byte FlagDns = 0x04;
    public const byte FlagIPv6 = 0x08;

    public static byte[] BuildPacket(ushort conid, IPEndPoint destination, ReadOnlySpan<byte> payload, bool rebind = false)
    {
        bool v6 = destination.AddressFamily == AddressFamily.InterNetworkV6;
        var addr = destination.Address.GetAddressBytes();
        int bodyLen = 3 + addr.Length + 2 + payload.Length;
        var buf = new byte[2 + bodyLen];
        buf[0] = (byte)(bodyLen & 0xFF);
        buf[1] = (byte)(bodyLen >> 8);
        buf[2] = (byte)((rebind ? FlagRebind : 0) | (v6 ? FlagIPv6 : 0));
        buf[3] = (byte)(conid & 0xFF);
        buf[4] = (byte)(conid >> 8);
        addr.CopyTo(buf.AsSpan(5));
        int portAt = 5 + addr.Length;
        buf[portAt] = (byte)(destination.Port >> 8);
        buf[portAt + 1] = (byte)(destination.Port & 0xFF);
        payload.CopyTo(buf.AsSpan(portAt + 2));
        return buf;
    }

    public static byte[] BuildKeepalive(ushort conid = 0)
        => new byte[] { 3, 0, FlagKeepalive, (byte)(conid & 0xFF), (byte)(conid >> 8) };

    /// <summary>Parse one message body (after the 2-byte length). False = malformed/keepalive.</summary>
    public static bool TryParseBody(ReadOnlySpan<byte> body, out ushort conid,
        out IPEndPoint? source, out byte[] payload)
    {
        conid = 0; source = null; payload = Array.Empty<byte>();
        if (body.Length < 3) return false;
        byte flags = body[0];
        conid = (ushort)(body[1] | (body[2] << 8));
        if ((flags & FlagKeepalive) != 0) return false;
        int addrLen = (flags & FlagIPv6) != 0 ? 16 : 4;
        if (body.Length < 3 + addrLen + 2) return false;
        var ip = new IPAddress(body.Slice(3, addrLen));
        int port = (body[3 + addrLen] << 8) | body[3 + addrLen + 1];
        source = new IPEndPoint(ip, port);
        payload = body[(3 + addrLen + 2)..].ToArray();
        return true;
    }
}

/// <summary>
/// One TCP connection to badvpn-udpgw (through the SSH local forward),
/// multiplexing UDP flows by conid. Replies are dispatched to the handler
/// registered for that conid.
/// </summary>
public sealed class UdpGwClient : IDisposable
{
    private readonly Action<string> _log;
    private readonly ConcurrentDictionary<ushort, Action<IPEndPoint, byte[]>> _handlers = new();
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private TcpClient? _tcp;
    private NetworkStream? _stream;
    private CancellationTokenSource? _cts;
    private int _nextConid;
    private int _firstReplyLogged;

    private volatile bool _alive;
    public bool IsConnected => _alive && _tcp?.Connected == true;
    public int FlowCount => _handlers.Count;

    public UdpGwClient(Action<string> log) => _log = log;

    public async Task ConnectAsync(int localForwardPort, CancellationToken ct)
    {
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _tcp = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        await _tcp.ConnectAsync(IPAddress.Loopback, localForwardPort, timeout.Token);
        _stream = _tcp.GetStream();
        // Probe: a keepalive write proves the forwarded channel opened.
        await SendRawAsync(UdpGwProtocol.BuildKeepalive(), timeout.Token);
        _alive = true;
        _ = ReadLoopAsync(_cts.Token);
        _ = KeepaliveLoopAsync(_cts.Token);
    }

    public ushort RegisterFlow(Action<IPEndPoint, byte[]> onReply)
    {
        ushort conid;
        do { conid = (ushort)Interlocked.Increment(ref _nextConid); }
        while (conid == 0 || !_handlers.TryAdd(conid, onReply));
        return conid;
    }

    public void UnregisterFlow(ushort conid) => _handlers.TryRemove(conid, out _);

    public async Task SendAsync(ushort conid, IPEndPoint destination, byte[] payload, bool rebind, CancellationToken ct)
    {
        if (_stream is null) throw new InvalidOperationException("UDP gateway is not connected.");
        await SendRawAsync(UdpGwProtocol.BuildPacket(conid, destination, payload, rebind), ct);
    }

    private async Task SendRawAsync(byte[] packet, CancellationToken ct)
    {
        await _sendLock.WaitAsync(ct);
        try { await _stream!.WriteAsync(packet, ct); }
        finally { _sendLock.Release(); }
    }

    private async Task KeepaliveLoopAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                await SendRawAsync(UdpGwProtocol.BuildKeepalive(), ct);
            }
        }
        catch { /* read loop reports the failure */ }
    }

    private async Task ReadLoopAsync(CancellationToken ct)
    {
        var lenBuf = new byte[2];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await SocksClient.ReadExactAsync(_stream!, lenBuf, ct);
                int bodyLen = lenBuf[0] | (lenBuf[1] << 8);
                if (bodyLen is < 3 or > 65535) throw new InvalidDataException($"Bad udpgw message length {bodyLen}.");
                var body = new byte[bodyLen];
                await SocksClient.ReadExactAsync(_stream!, body, ct);
                if (!UdpGwProtocol.TryParseBody(body, out var conid, out var source, out var payload))
                    continue;
                if (Interlocked.Exchange(ref _firstReplyLogged, 1) == 0)
                    _log($"UDP gateway: first UDP reply OK (from {source}). UDP through udpgw works.");
                if (_handlers.TryGetValue(conid, out var handler) && source is not null)
                {
                    try { handler(source, payload); } catch { }
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            if (!ct.IsCancellationRequested)
                _log($"UDP gateway connection closed ({ex.GetType().Name}: {ex.Message}). " +
                     "TCP tunnel still works; UDP programs and UDP DNS will not until reconnect.");
        }
        finally { _alive = false; }
    }

    public void Dispose()
    {
        _alive = false;
        try { _cts?.Cancel(); } catch { }
        try { _tcp?.Dispose(); } catch { }
        _handlers.Clear();
    }
}

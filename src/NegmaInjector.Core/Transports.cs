using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace NegmaInjector.Core;

public static class Transports
{
    public static async Task<Stream> ConnectAsync(Profile p, Action<string> log, CancellationToken ct)
    {
        switch (p.Mode)
        {
            case TunnelMode.SslSni:
            {
                log($"Connecting TCP to {p.ServerHost}:{p.ServerPort} ...");
                var tcp = new TcpClient();
                await tcp.ConnectAsync(p.ServerHost, p.ServerPort, ct);
                var sni = string.IsNullOrWhiteSpace(p.SniHost) ? p.ServerHost : p.SniHost.Trim();
                log($"Starting TLS with SNI host: {sni}");
                var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                    (sender, cert, chain, errors) =>
                    {
                        if (cert is not null)
                            log($"Server TLS certificate: {cert.Subject} (errors: {errors})");
                        if (errors == SslPolicyErrors.None) return true;
                        if (p.VerifyTlsCertificate)
                        {
                            log("TLS certificate verification FAILED and verify is on. Stopping.");
                            return false;
                        }
                        log("TLS certificate not verified (stunnel self-signed is normal). Continuing.");
                        return true;
                    });
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = sni,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                }, ct);
                log($"TLS connected. Protocol: {ssl.SslProtocol}, cipher: {ssl.NegotiatedCipherSuite}");
                return ssl;
            }
            case TunnelMode.PayloadProxy:
            {
                log($"Connecting TCP to proxy {p.ProxyHost}:{p.ProxyPort} ...");
                var tcp = new TcpClient();
                await tcp.ConnectAsync(p.ProxyHost, p.ProxyPort, ct);
                var stream = tcp.GetStream();
                var bytes = Payload.ExpandBytes(p.Payload, p.ServerHost, p.ServerPort);
                log($"Sending payload ({bytes.Length} bytes) for {p.ServerHost}:{p.ServerPort} ...");
                await stream.WriteAsync(bytes, ct);
                var (header, rest) = await ReadHttpHeaderAsync(stream, ct);
                var firstLine = header.Split('\n')[0].Trim();
                log($"Proxy answered: {firstLine}");
                if (!firstLine.Contains(" 200"))
                    throw new InvalidOperationException($"Proxy did not accept the payload: {firstLine}");
                return rest.Length == 0 ? stream : new PrefixStream(rest, stream);
            }
            default: // DirectSsh
            {
                log($"Connecting TCP to {p.ServerHost}:{p.ServerPort} ...");
                var tcp = new TcpClient();
                await tcp.ConnectAsync(p.ServerHost, p.ServerPort, ct);
                return tcp.GetStream();
            }
        }
    }

    internal static async Task<(string Header, byte[] Leftover)> ReadHttpHeaderAsync(Stream stream, CancellationToken ct)
    {
        var buf = new List<byte>();
        var one = new byte[1];
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (DateTime.UtcNow < deadline)
        {
            int n = await stream.ReadAsync(one, ct);
            if (n == 0) break;
            buf.Add(one[0]);
            int c = buf.Count;
            if (c >= 4 && buf[c - 4] == '\r' && buf[c - 3] == '\n' && buf[c - 2] == '\r' && buf[c - 1] == '\n')
                return (Encoding.ASCII.GetString(buf.ToArray()), Array.Empty<byte>());
            if (c > 65536) throw new InvalidOperationException("Proxy response header too large.");
        }
        throw new InvalidOperationException("Proxy closed the connection or timed out before answering the payload.");
    }
}

/// <summary>Stream that first replays leftover bytes, then reads the inner stream.</summary>
internal sealed class PrefixStream : Stream
{
    private readonly byte[] _prefix;
    private int _pos;
    private readonly Stream _inner;
    public PrefixStream(byte[] prefix, Stream inner) { _prefix = prefix; _inner = inner; }
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override void Flush() => _inner.Flush();
    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_pos < _prefix.Length)
        {
            int n = Math.Min(count, _prefix.Length - _pos);
            Array.Copy(_prefix, _pos, buffer, offset, n);
            _pos += n;
            return n;
        }
        return _inner.Read(buffer, offset, count);
    }
    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
    {
        if (_pos < _prefix.Length)
        {
            int n = Math.Min(buffer.Length, _prefix.Length - _pos);
            _prefix.AsMemory(_pos, n).CopyTo(buffer);
            _pos += n;
            return n;
        }
        return await _inner.ReadAsync(buffer, ct);
    }
    public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);
    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) =>
        _inner.WriteAsync(buffer, ct);
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    protected override void Dispose(bool disposing)
    {
        if (disposing) _inner.Dispose();
        base.Dispose(disposing);
    }
}

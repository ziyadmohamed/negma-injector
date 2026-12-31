using System.Net;
using System.Net.Sockets;
using Renci.SshNet;

namespace NegmaInjector.Core;

/// <summary>
/// Transport (TLS+SNI / payload / direct) -> loopback relay -> SSH -> local SOCKS5 + HTTP proxy.
/// SSH.NET connects to the loopback relay, so the SSH session rides inside our transport stream.
/// </summary>
public sealed class TunnelEngine : IDisposable
{
    private readonly Action<string> _log;
    private TcpListener? _relayListener;
    private SshClient? _ssh;
    private ForwardedPortDynamic? _socks;
    private ForwardedPortLocal? _udpgwForward;
    private UdpGwClient? _udpgw;
    private Socks5Server? _socksServer;
    private HttpProxyServer? _http;
    private CancellationTokenSource? _cts;
    private Task? _relayTask;

    public void ResetDiagnostics() => _socksServer?.ResetDiagnostics();
    public bool IsRunning => _ssh?.IsConnected == true;
    public event Action? Disconnected;

    public TunnelEngine(Action<string> log) => _log = log;

    public async Task StartAsync(Profile p, string sshPassword)
    {
        if (IsRunning) throw new InvalidOperationException("Already connected.");
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;

        // 1) Loopback relay that SSH.NET will dial; we forward it into the transport.
        _relayListener = new TcpListener(IPAddress.Loopback, 0);
        _relayListener.Start();
        int relayPort = ((IPEndPoint)_relayListener.LocalEndpoint).Port;
        var transportReady = new TaskCompletionSource<Stream>();
        _relayTask = Task.Run(async () =>
        {
            try
            {
                _log($"Relay listening on 127.0.0.1:{relayPort}, waiting for SSH client ...");
                using var local = await _relayListener.AcceptTcpClientAsync();
                _log("SSH client reached relay.");
                var remote = await Transports.ConnectAsync(p, _log, ct);
                transportReady.TrySetResult(remote);
                _log("Transport is open. SSH is starting inside it ...");
                await PumpBothAsync(local.GetStream(), remote, ct);
            }
            catch (OperationCanceledException) { }
            catch (Exception ex)
            {
                transportReady.TrySetException(ex);
                _log("Transport error: " + ex.Message);
            }
        }, ct);

        // 2) SSH over the relay.
        var auth = new PasswordAuthenticationMethod(p.SshUsername, sshPassword);
        var info = new ConnectionInfo("127.0.0.1", relayPort, p.SshUsername, auth)
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        _ssh = new SshClient(info);
        _ssh.HostKeyReceived += (_, e) =>
        {
            _log($"SSH host key: {e.HostKeyName}, fingerprint SHA256:{e.FingerPrintSHA256}");
            e.CanTrust = true; // first-use trust; fingerprint is in the log for checking
        };
        _ssh.ErrorOccurred += (_, e) =>
        {
            _log("SSH error: " + e.Exception.Message);
            Disconnected?.Invoke();
        };
        _ssh.KeepAliveInterval = TimeSpan.FromSeconds(30);

        await Task.Run(() => _ssh.Connect(), ct);
        _log($"SSH connected as {p.SshUsername}.");

        // 3) SSH dynamic forwarding on an internal port (TCP only: SSH has
        // no UDP associate). Our own SOCKS5 server fronts the public port
        // so UDP ASSOCIATE can go to badvpn-udpgw instead of being refused.
        int internalSocksPort = FreeLoopbackPort();
        _socks = new ForwardedPortDynamic("127.0.0.1", (uint)internalSocksPort);
        _socks.Exception += (_, e) => _log($"SOCKS5 (SSH dynamic forwarding) error ({e.Exception.GetType().Name}: {e.Exception.Message}). " +
            "This is the SSH server refusing or dropping a forwarded channel; the HTTP proxy log names the destination.");
        _ssh.AddForwardedPort(_socks);
        _socks.Start();

        // 3b) Optional UDP gateway: SSH local forward to udpgw on the server.
        if (p.UdpgwEnabled)
        {
            try
            {
                int forwardPort = FreeLoopbackPort();
                _udpgwForward = new ForwardedPortLocal("127.0.0.1", (uint)forwardPort, "127.0.0.1", (uint)p.UdpgwPort);
                _ssh.AddForwardedPort(_udpgwForward);
                _udpgwForward.Start();
                _udpgw = new UdpGwClient(_log);
                await _udpgw.ConnectAsync(forwardPort, ct);
                _log($"UDP gateway connected via SSH forward to server 127.0.0.1:{p.UdpgwPort} (badvpn-udpgw). " +
                     "UDP programs and UDP DNS can use the SOCKS5 port.");
            }
            catch (Exception ex)
            {
                _log($"UDP gateway (udpgw port {p.UdpgwPort}) not reachable ({ex.GetType().Name}: {ex.Message}). " +
                     "TCP tunnel still works and DNS uses TCP; UDP programs will not work. " +
                     "Check the udpgw port, or disable the UDP gateway in the profile.");
                try { _udpgw?.Dispose(); } catch { }
                try { _udpgwForward?.Stop(); } catch { }
                _udpgw = null; _udpgwForward = null;
            }
        }
        else
        {
            _log("UDP gateway disabled in profile. TCP programs and TCP DNS only.");
        }

        _socksServer = new Socks5Server(p.LocalSocksPort, internalSocksPort, _udpgw, _log);
        _socksServer.Start();
        _log($"SOCKS5 proxy ready at 127.0.0.1:{p.LocalSocksPort}");

        // 4) Local HTTP proxy (for browsers / Windows system proxy).
        _http = new HttpProxyServer(p.LocalHttpPort, internalSocksPort, _log);
        _http.Start();
        _log($"HTTP proxy ready at 127.0.0.1:{p.LocalHttpPort}");
        _log("Connected. Test paths separately: SOCKS5 direct = program proxy 127.0.0.1:" + p.LocalSocksPort +
            "; HTTP proxy / Windows system proxy = 127.0.0.1:" + p.LocalHttpPort +
            ". Or start system-wide mode for all programs.");
    }

    public void Stop()
    {
        try { _http?.Stop(); } catch { }
        try { _socksServer?.Stop(); } catch { }
        try { _udpgw?.Dispose(); } catch { }
        try { _udpgwForward?.Stop(); } catch { }
        try { _socks?.Stop(); } catch { }
        try { if (_ssh?.IsConnected == true) _ssh.Disconnect(); } catch { }
        try { _cts?.Cancel(); } catch { }
        try { _relayListener?.Stop(); } catch { }
        _http = null; _socksServer = null; _udpgw = null; _udpgwForward = null; _socks = null; _ssh = null;
        _log("Disconnected.");
    }

    private static int FreeLoopbackPort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private static async Task PumpBothAsync(Stream a, Stream b, CancellationToken ct)
    {
        var t1 = a.CopyToAsync(b, ct);
        var t2 = b.CopyToAsync(a, ct);
        await Task.WhenAny(t1, t2);
    }

    public void Dispose() => Stop();
}

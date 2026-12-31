namespace NegmaInjector.Core;

public enum TunnelMode
{
    /// <summary>TLS to server:stunnelPort with custom SNI (bug host), SSH inside. the common mode.</summary>
    SslSni,
    /// <summary>TCP to a remote HTTP proxy, send custom payload, SSH inside.</summary>
    PayloadProxy,
    /// <summary>Plain TCP to SSH server.</summary>
    DirectSsh,
}

public sealed class Profile
{
    public string Name { get; set; } = "My server";
    public TunnelMode Mode { get; set; } = TunnelMode.SslSni;

    // Server / stunnel
    public string ServerHost { get; set; } = "";
    public int ServerPort { get; set; } = 444;          // stunnel port (common stunnel port)
    public string SniHost { get; set; } = "";           // bug host sent as TLS SNI
    public bool VerifyTlsCertificate { get; set; } = false; // stunnel often self-signed

    // Payload-proxy mode
    public string ProxyHost { get; set; } = "";
    public int ProxyPort { get; set; } = 8080;
    public string Payload { get; set; } =
        "CONNECT [host_port] [protocol][crlf]Host: [host][crlf]X-Online-Host: [host][crlf]Connection: Keep-Alive[crlf][crlf]";

    // SSH
    public string SshUsername { get; set; } = "";
    /// <summary>DPAPI-encrypted (base64) on Windows. Never plaintext.</summary>
    public string SshPasswordProtected { get; set; } = "";

    // Local
    public int LocalSocksPort { get; set; } = 1080;
    public int LocalHttpPort { get; set; } = 8080;
    public string DnsServer { get; set; } = "1.1.1.1";

    // badvpn-udpgw on the SSH server (UDP for programs/DNS). SSH dynamic
    // forwarding has no UDP, so UDP rides this gateway through an SSH
    // local forward to 127.0.0.1:UdpgwPort on the server.
    public bool UdpgwEnabled { get; set; } = true;
    public int UdpgwPort { get; set; } = 7300;
}

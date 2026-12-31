using System.Text;

namespace NegmaInjector.Core;

public static class Payload
{
    public const string DefaultUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

    /// <summary>Expand HTTP Injector style placeholders.</summary>
    public static string Expand(string payload, string host, int port, string protocol = "HTTP/1.1", string? userAgent = null)
    {
        return payload
            .Replace("[host_port]", $"{host}:{port}", StringComparison.OrdinalIgnoreCase)
            .Replace("[host]", host, StringComparison.OrdinalIgnoreCase)
            .Replace("[port]", port.ToString(), StringComparison.OrdinalIgnoreCase)
            .Replace("[protocol]", protocol, StringComparison.OrdinalIgnoreCase)
            .Replace("[ua]", userAgent ?? DefaultUserAgent, StringComparison.OrdinalIgnoreCase)
            .Replace("[crlf]", "\r\n", StringComparison.OrdinalIgnoreCase)
            .Replace("[lf]", "\n", StringComparison.OrdinalIgnoreCase)
            .Replace("[cr]", "\r", StringComparison.OrdinalIgnoreCase);
    }

    public static byte[] ExpandBytes(string payload, string host, int port) =>
        Encoding.ASCII.GetBytes(Expand(payload, host, port));
}

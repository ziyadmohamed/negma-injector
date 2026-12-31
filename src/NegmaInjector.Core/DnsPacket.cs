using System.Net;
using System.Text;

namespace NegmaInjector.Core;

/// <summary>
/// Minimal DNS packet parser for diagnostic logging only (v1.6).
/// TeamTalk hung with no destination lines in the SOCKS log and DNS
/// queries were invisible, so we log query names/types and reply
/// answers/rcode for the first few DNS packets crossing udpgw.
/// Parsing is defensive: malformed packets return false, never throw.
/// </summary>
public static class DnsPacket
{
    public static bool TryParse(byte[] packet, out bool isResponse, out string name,
        out int qtype, out int rcode, out List<string> answers)
    {
        isResponse = false; name = ""; qtype = 0; rcode = 0; answers = new List<string>();
        try
        {
            if (packet.Length < 12) return false;
            int flags = (packet[2] << 8) | packet[3];
            isResponse = (flags & 0x8000) != 0;
            rcode = flags & 0x000F;
            int qd = (packet[4] << 8) | packet[5];
            int an = (packet[6] << 8) | packet[7];
            int at = 12;
            for (int i = 0; i < qd; i++)
            {
                var qname = ReadName(packet, ref at);
                if (qname is null || at + 4 > packet.Length) return false;
                if (i == 0)
                {
                    name = qname;
                    qtype = (packet[at] << 8) | packet[at + 1];
                }
                at += 4;
            }
            if (name.Length == 0) return false;
            for (int i = 0; i < an && at < packet.Length; i++)
            {
                if (ReadName(packet, ref at) is null) break;
                if (at + 10 > packet.Length) break;
                int type = (packet[at] << 8) | packet[at + 1];
                int rdlen = (packet[at + 8] << 8) | packet[at + 9];
                at += 10;
                if (at + rdlen > packet.Length) break;
                if (type == 1 && rdlen == 4)
                    answers.Add(new IPAddress(packet.AsSpan(at, 4)).ToString());
                else if (type == 28 && rdlen == 16)
                    answers.Add(new IPAddress(packet.AsSpan(at, 16)).ToString());
                at += rdlen;
            }
            return true;
        }
        catch { return false; }
    }

    private static string? ReadName(byte[] packet, ref int at)
    {
        var sb = new StringBuilder();
        int jumps = 0;
        int pos = at;
        bool jumped = false;
        while (true)
        {
            if (pos >= packet.Length) return null;
            int len = packet[pos];
            if (len == 0)
            {
                pos++;
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (pos + 1 >= packet.Length) return null;
                int ptr = ((len & 0x3F) << 8) | packet[pos + 1];
                if (!jumped) at = pos + 2;
                jumped = true;
                pos = ptr;
                if (++jumps > 10) return null;
                continue;
            }
            if ((len & 0xC0) != 0 || pos + 1 + len > packet.Length) return null;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet, pos + 1, len));
            pos += 1 + len;
        }
        if (!jumped) at = pos;
        return sb.ToString();
    }

    public static string QTypeName(int qtype) => qtype switch
    {
        1 => "A", 28 => "AAAA", 5 => "CNAME", 15 => "MX", 16 => "TXT",
        33 => "SRV", 65 => "HTTPS", _ => "type" + qtype,
    };
}

using System.Net;
using System.Text;

namespace SuperLulala.Backend;

// In-memory classification only: never retain or display packet contents,
// addresses, device names, or credentials. It does not send network traffic.
internal sealed class SsdpEvidence
{
    private int packets;
    private int gatewayPackets;
    private int namedLocation;
    private int otherAddress;
    private int acceptedLocation;

    internal void Observe(IPAddress sender, ReadOnlySpan<byte> packet, IPAddress gateway)
    {
        packets++;
        if (!sender.Equals(gateway)) return;
        gatewayPackets++;
        if (packet.Length == 0 || packet.Length > 8192) return;
        var lines = Encoding.ASCII.GetString(packet).Split(["\r\n"], StringSplitOptions.None);
        if (lines.Length == 0 || !(lines[0].Equals("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase) ||
            lines[0].StartsWith("HTTP/1.1 200 ", StringComparison.OrdinalIgnoreCase) ||
            lines[0].Equals("HTTP/1.0 200", StringComparison.OrdinalIgnoreCase) ||
            lines[0].StartsWith("HTTP/1.0 200 ", StringComparison.OrdinalIgnoreCase))) return;
        var locations = lines.Skip(1).Where(x => x.StartsWith("LOCATION:", StringComparison.OrdinalIgnoreCase))
            .Select(x => x[(x.IndexOf(':') + 1)..].Trim()).ToArray();
        if (locations.Length != 1 || !Uri.TryCreate(locations[0], UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || !string.IsNullOrEmpty(uri.UserInfo)) return;
        if (IPAddress.TryParse(uri.Host, out var ip))
        {
            if (ip.Equals(gateway)) acceptedLocation++;
            else otherAddress++;
        }
        else if (uri.HostNameType == UriHostNameType.Dns) namedLocation++;
    }

    // Called only when no eligible gateway location was selected. Both
    // multicast and unicast can time out without proving lack of support.
    internal string ExplainNoAcceptedLocations()
    {
        if (acceptedLocation > 0) return "已收到路由器回應，但無法確認設備位置；未變更路由器。";
        if (packets == 0) return "未收到路由器的探索回應，無法確認是否支援更換公網 IP；未變更路由器。";
        if (gatewayPackets == 0) return "收到其他位址的回應，但未收到目前閘道的回應；未變更路由器。";
        if (namedLocation > 0) return "路由器回應的設備位置使用名稱，目前無法確認管理服務的位置；未變更路由器。";
        if (otherAddress > 0) return "路由器回應的設備位置與目前閘道不同，無法確認管理服務；未變更路由器。";
        return "已收到路由器回應，但無法辨識設備位置；未變更路由器。";
    }
}

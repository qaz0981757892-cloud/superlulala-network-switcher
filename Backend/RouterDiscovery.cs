using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace SuperLulala.Backend;

/// <summary>唯讀探測直接閘道的 UPnP IGD 資訊；不登入、不變更設備設定。</summary>
public sealed record RouterDiscoveryResult(string Manufacturer, string Model, string WanService,
    string Actions, string Authority, string Explanation)
{
    public string ToDisplayText() => $"路由器廠牌：{Manufacturer}\r\n路由器型號：{Model}\r\nWAN 服務：{WanService}\r\n可辨識的管理動作：{Actions}\r\n路由器管理權限：{Authority}\r\n{Explanation}";
}

public static partial class RouterDiscovery
{
    private const int MaximumDocumentBytes = 262144;
    private static readonly IPEndPoint MulticastEndpoint = new(IPAddress.Parse("239.255.255.250"), 1900);
    private static RouterDiscoveryResult Unknown(string explanation) => new("未知", "未知", "未知", "未知", "未知", explanation);

    /// <summary>以指定無線網卡的唯一 IPv4 閘道發現設備。只讀取公開描述，不判定授權。</summary>
    public static async Task<RouterDiscoveryResult> DiscoverAsync(Guid adapterId, CancellationToken token = default)
    {
        try
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
            budget.CancelAfter(TimeSpan.FromSeconds(10));
            var adapters = NetworkInterface.GetAllNetworkInterfaces().Where(n => Guid.TryParse(n.Id, out var id) && id == adapterId && n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && n.OperationalStatus == OperationalStatus.Up).ToArray();
            if (adapters.Length != 1 || WlanAssociation.GetState(adapterId) != WlanAssociationState.Connected)
                return Unknown("無法確認指定 Wi-Fi 已關聯，沒有探測路由器。");
            var props = adapters[0].GetIPProperties();
            var index = props.GetIPv4Properties()?.Index ?? 0;
            var gatewayList = props.GatewayAddresses.Select(x => x.Address).Where(IsUsableIpv4).Distinct().ToArray();
            var localList = props.UnicastAddresses.Select(x => x.Address).Where(IsUsableIpv4).Distinct().ToArray();
            if (index <= 0 || gatewayList.Length != 1 || localList.Length != 1)
                return Unknown("無法唯一確認 Wi-Fi 的 IPv4 位址或預設閘道；未進行設備探測。");
            var gateway = gatewayList[0]; var local = localList[0];
            var locations = await FindDescriptionsAsync(local, gateway, budget.Token).ConfigureAwait(false);
            if (locations.Count == 0)
                return Unknown("未收到直接閘道的 UPnP 設備描述；這不代表設備不支援，也無法確認管理權限。");
            foreach (var location in locations)
            {
                try
                {
                    var xml = await ReadXmlAsync(location, local, gateway, index, budget.Token).ConfigureAwait(false);
                    var manufacturer = DeviceString(xml, "manufacturer");
                    var model = DeviceString(xml, "modelName");
                    var services = xml.Descendants().Where(x => x.Name.LocalName == "service").Select(x => new {
                        Type = x.Elements().FirstOrDefault(y => y.Name.LocalName == "serviceType")?.Value.Trim(),
                        Scpd = x.Elements().FirstOrDefault(y => y.Name.LocalName == "SCPDURL")?.Value.Trim()
                    }).Where(x => x.Type != null && (x.Type.StartsWith("urn:schemas-upnp-org:service:WANIPConnection:", StringComparison.Ordinal) || x.Type.StartsWith("urn:schemas-upnp-org:service:WANPPPConnection:", StringComparison.Ordinal))).ToArray();
                    if (services.Length != 1)
                        return new(manufacturer, model, services.Length == 0 ? "未確認" : "多個服務，無法唯一確認", "未知", "未知", "未能確認 WAN 管理方式或權限；未變更路由器設定。");
                    var service = services[0];
                    var serviceName = service.Type!.Contains("WANPPPConnection", StringComparison.Ordinal) ? "WAN PPP 連線服務" : "WAN IP 連線服務";
                    var actions = "未知";
                    if (!string.IsNullOrEmpty(service.Scpd) && Uri.TryCreate(location, service.Scpd, out var scpd) && IsGatewayUri(scpd, gateway))
                    {
                        try
                        {
                            var description = await ReadXmlAsync(scpd, local, gateway, index, budget.Token).ConfigureAwait(false);
                            var names = description.Descendants().Where(x => x.Name.LocalName == "action").Select(x => x.Elements().FirstOrDefault(y => y.Name.LocalName == "name")?.Value.Trim()).Where(x => x != null).ToHashSet(StringComparer.Ordinal);
                            actions = names.Contains("ForceTermination") && names.Contains("RequestConnection") ? "設備描述列有終止及重新連線動作" : "設備描述未同時列出終止及重新連線動作";
                        }
                        catch (Exception ex) when (ex is not OperationCanceledException) { }
                    }
                    return new(manufacturer, model, serviceName, actions, "未知", "唯讀偵測不代表具有管理授權，也不能保證 ISP 重新分配公網 IP；未變更路由器設定。");
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { }
            }
            return Unknown("已收到閘道回應，但無法安全讀取設備描述；未變更路由器設定。");
        }
        catch (OperationCanceledException) { return Unknown("設備偵測已逾時或取消；未變更路由器設定。"); }
        catch (Exception) { return Unknown("設備偵測未完成；未變更路由器設定。"); }
    }

    private static bool IsUsableIpv4(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any)) return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] is > 0 and < 224 && !(bytes[0] == 169 && bytes[1] == 254);
    }

    private static async Task<List<Uri>> FindDescriptionsAsync(IPAddress local, IPAddress gateway, CancellationToken token)
    {
        using var udp = new UdpClient(AddressFamily.InterNetwork);
        udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, local.GetAddressBytes());
        udp.Client.Bind(new IPEndPoint(local, 0));
        udp.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 1);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(4));
        // SSDP uses UDP, so repeat a small fixed set of searches. A root-device
        // reply is only a discovery hint; control discovery still validates the
        // responding gateway, LOCATION, IGD device type, and control URL.
        for (var attempt = 0; attempt < 2; attempt++)
        {
            foreach (var request in SearchRequests())
                await udp.SendAsync(request, MulticastEndpoint, deadline.Token).ConfigureAwait(false);
            if (attempt == 0) await Task.Delay(250, deadline.Token).ConfigureAwait(false);
        }
        var found = new HashSet<Uri>();
        try
        {
            // rootdevice searches may elicit responses from many unrelated
            // devices. Keep a bounded total without letting the first few
            // unrelated responses exhaust the gateway's discovery window.
            for (var n = 0; n < 256 && found.Count < 8; n++)
            {
                var packet = await udp.ReceiveAsync(deadline.Token).ConfigureAwait(false);
                if (!packet.RemoteEndPoint.Address.Equals(gateway) || packet.Buffer.Length > 8192) continue;
                var uri = ParseLocation(packet.Buffer, gateway);
                if (uri != null) found.Add(uri);
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
        return found.Take(8).ToList();
    }

    internal static byte[][] SearchRequests() => new[]
    {
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "upnp:rootdevice"
    }.Select(target => Encoding.ASCII.GetBytes($"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n")).ToArray();

    internal static Uri? ParseLocation(byte[] packet, IPAddress gateway)
    {
        var lines = Encoding.ASCII.GetString(packet).Split(["\r\n"], StringSplitOptions.None);
        if (lines.Length == 0 || !(lines[0].Equals("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase) || lines[0].StartsWith("HTTP/1.1 200 ", StringComparison.OrdinalIgnoreCase) || lines[0].Equals("HTTP/1.0 200", StringComparison.OrdinalIgnoreCase) || lines[0].StartsWith("HTTP/1.0 200 ", StringComparison.OrdinalIgnoreCase))) return null;
        var values = lines.Skip(1).Where(x => x.StartsWith("LOCATION:", StringComparison.OrdinalIgnoreCase)).Select(x => x[(x.IndexOf(':') + 1)..].Trim()).ToArray();
        return values.Length == 1 && Uri.TryCreate(values[0], UriKind.Absolute, out var uri) && IsGatewayUri(uri, gateway) ? uri : null;
    }

    private static bool IsGatewayUri(Uri uri, IPAddress gateway) => (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps) && string.IsNullOrEmpty(uri.UserInfo) && IPAddress.TryParse(uri.Host, out var address) && address.Equals(gateway);

    private static async Task<XDocument> ReadXmlAsync(Uri uri, IPAddress local, IPAddress gateway, int index, CancellationToken token)
    {
        if (!IsGatewayUri(uri, gateway)) throw new InvalidOperationException();
        using var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(2), ConnectCallback = async (context, ct) => {
            if (!IPAddress.TryParse(context.DnsEndPoint.Host, out var target) || !target.Equals(gateway)) throw new InvalidOperationException();
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(index));
                socket.Bind(new IPEndPoint(local, 0));
                await socket.ConnectAsync(new IPEndPoint(gateway, context.DnsEndPoint.Port), ct).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch { socket.Dispose(); throw; }
        } };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(3) };
        using var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > MaximumDocumentBytes) throw new InvalidOperationException();
        using var stream = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        var chunk = new byte[8192];
        while (true)
        {
            var n = await stream.ReadAsync(chunk, token).ConfigureAwait(false);
            if (n == 0) break;
            if (buffer.Length + n > MaximumDocumentBytes) throw new InvalidOperationException();
            buffer.Write(chunk, 0, n);
        }
        buffer.Position = 0;
        using var reader = XmlReader.Create(buffer, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaximumDocumentBytes });
        return XDocument.Load(reader, LoadOptions.None);
    }

    private static string DeviceString(XDocument document, string name)
    {
        var device = document.Descendants().FirstOrDefault(x => x.Name.LocalName == "device");
        var value = device?.Elements().FirstOrDefault(x => x.Name.LocalName == name)?.Value.Trim();
        // Device-supplied text is not trusted as markup or as Chinese UI text.
        return string.IsNullOrWhiteSpace(value) || value.Length > 80 || value.Any(c => c < 0x20 || c > 0x7e) ? "未知" : value;
    }
}

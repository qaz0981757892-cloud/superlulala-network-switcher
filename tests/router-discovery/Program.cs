using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using SuperLulala.Backend;
var gateway = IPAddress.Parse("192.0.2.1");
byte[] Packet(string headers) => Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n" + headers + "\r\n\r\n");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.1:8080/device.xml"), gateway) is null) throw new Exception("閘道位置解析失敗");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.2/device.xml"), gateway) is not null) throw new Exception("不應接受其他設備");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.1/device.xml\r\nLOCATION: http://192.0.2.1/other"), gateway) is not null) throw new Exception("不應接受重複位置");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://user@192.0.2.1/device.xml"), gateway) is not null) throw new Exception("不應接受內嵌使用者名稱");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://router.invalid:8080/device.xml"), gateway) is null) throw new Exception("閘道提供的合法主機名稱應可辨識。");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: file:///192.0.2.1/device.xml"), gateway) is not null) throw new Exception("不應接受非 HTTP 網址");
if (RouterDiscovery.ParseLocation(Encoding.ASCII.GetBytes("HTTP/1.1 2000 INVALID\r\nLOCATION: http://192.0.2.1/device.xml\r\n\r\n"), gateway) is not null) throw new Exception("不應接受無效的狀態碼");
var requests = RouterDiscovery.SearchRequests().Select(Encoding.ASCII.GetString).ToArray();
if (requests.Length != 3 || !requests.Any(x => x.Contains("ST: upnp:rootdevice\r\n")) ||
    !requests.Any(x => x.Contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n")) ||
    !requests.Any(x => x.Contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n")))
    throw new Exception("SSDP 搜尋目標不完整。");
var document = XDocument.Parse("<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><SCPDURL>/description.xml</SCPDURL><controlURL>/control</controlURL></service></serviceList></device></root>");
var location = new Uri("http://192.0.2.1:8080/device.xml");
if (RouterDiscovery.ParseWanServices(document, location, gateway).Count != 1) throw new Exception("有效 IGD 描述未被接受。");
var hostnameLocation = new Uri("http://router.invalid:8080/device.xml");
if (RouterDiscovery.ParseWanServices(document, hostnameLocation, gateway).Count != 1) throw new Exception("同一主機名稱的合法 IGD 描述未被接受。");
if (RouterDiscovery.IsTrustedGatewayUri(new Uri("http://other.invalid:8080/control"), hostnameLocation, gateway) ||
    RouterDiscovery.IsTrustedGatewayUri(new Uri("http://192.0.2.2:8080/control"), hostnameLocation, gateway) ||
    RouterDiscovery.IsTrustedGatewayUri(new Uri("http://user@router.invalid:8080/control"), hostnameLocation, gateway))
    throw new Exception("不得信任其他主機、其他 IP 或使用者資訊。");
var permittedOtherPort = new XDocument(document);
permittedOtherPort.Descendants().Single(x => x.Name.LocalName == "controlURL").Value = "http://router.invalid:9090/control";
if (RouterDiscovery.ParseWanServices(permittedOtherPort, hostnameLocation, gateway).Count != 1) throw new Exception("相同閘道主機的合法不同連接埠不應被拒絕。");
var hostnameSpoof = new XDocument(document);
hostnameSpoof.Descendants().Single(x => x.Name.LocalName == "controlURL").Value = "http://other.invalid:8080/control";
if (RouterDiscovery.ParseWanServices(hostnameSpoof, hostnameLocation, gateway).Count != 0) throw new Exception("不得接受不同主機名稱的控制網址。");
var literalGateway = new XDocument(document);
literalGateway.Descendants().Single(x => x.Name.LocalName == "controlURL").Value = "http://192.0.2.1:9090/control";
if (RouterDiscovery.ParseWanServices(literalGateway, hostnameLocation, gateway).Count != 1) throw new Exception("閘道數字 IP 的合法不同連接埠不應被拒絕。");
var otherRoot = XDocument.Parse(document.ToString().Replace("InternetGatewayDevice:1", "MediaServer:1"));
if (RouterDiscovery.ParseWanServices(otherRoot, location, gateway).Count != 0) throw new Exception("非 IGD 根設備不應被接受。");
var otherControl = new XDocument(document);
otherControl.Descendants().Single(x => x.Name.LocalName == "controlURL").Value = "http://192.0.2.2/control";
if (RouterDiscovery.ParseWanServices(otherControl, location, gateway).Count != 0) throw new Exception("非直接閘道控制網址不應被接受。");
static void ExpectReason(WanDiscoveryEvidence evidence, string expected)
{
    var reason = RouterDiscovery.ExplainWanDiscovery(evidence);
    if (reason is null || !reason.Contains(expected) || !reason.Contains("未變更路由器")) throw new Exception("設備偵測原因不正確。");
}
ExpectReason(new(0, 0, 0, 0, 0, 0, 0), "未取得");
ExpectReason(new(1, 0, 1, 0, 0, 0, 0), "無法讀取或解析設備描述");
ExpectReason(new(1, 1, 0, 0, 0, 0, 0), "無法確認 WAN 連線服務");
ExpectReason(new(1, 1, 0, 1, 1, 0, 0), "未同時列出");
ExpectReason(new(1, 1, 0, 2, 2, 0, 2), "多個具有重新連線動作的 WAN 服務");
ExpectReason(new(1, 1, 0, 2, 1, 1, 1), "部分設備或 WAN 服務描述無法讀取");
if (RouterDiscovery.ExplainWanDiscovery(new(1, 1, 0, 1, 1, 0, 1)) is not null) throw new Exception("唯一完整候選不應被拒絕。");
var result = await RouterDiscovery.DiscoverAsync(Guid.NewGuid());
if (result.Manufacturer != "未知" || result.Authority != "未知") throw new Exception("未知網卡不應判為已授權");

// UDP fixture stays on loopback and verifies bounded production search packets.
using (var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
using (var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8)))
{
    var endpoint = (IPEndPoint)receiver.Client.LocalEndPoint!;
    var sending = RouterDiscovery.SendSearchesAsync(sender, endpoint, endpoint, timeout.Token);
    var observed = new List<string>();
    for (var i = 0; i < 12; i++) observed.Add(Encoding.ASCII.GetString((await receiver.ReceiveAsync(timeout.Token)).Buffer));
    await sending;
    if (observed.Count(x => x.Contains($"HOST: 127.0.0.1:{endpoint.Port}\r\n") && !x.Contains("MX:")) != 6 ||
        observed.Count(x => x.Contains("HOST: 239.255.255.250:1900\r\n") && x.Contains("MX: 2")) != 6)
        throw new Exception("單播或多播 SSDP 搜尋封包不正確。");
}

// Even when multicast cannot be configured, the bounded gateway-only search remains available.
using (var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
using (var sender = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8)))
{
    var endpoint = (IPEndPoint)receiver.Client.LocalEndPoint!;
    var sending = RouterDiscovery.SendSearchesAsync(sender, endpoint, endpoint, timeout.Token, false);
    for (var i = 0; i < 6; i++)
    {
        var request = Encoding.ASCII.GetString((await receiver.ReceiveAsync(timeout.Token)).Buffer);
        if (!request.Contains($"HOST: 127.0.0.1:{endpoint.Port}\r\n") || request.Contains("MX:"))
            throw new Exception("停用多播後只能傳送直接閘道搜尋。");
    }
    await sending;
}

// Model Windows surfacing ICMP port-unreachable on ReceiveAsync before a
// legitimate multicast reply arrives. No network or real gateway is used.
var receivedCalls = 0;
ValueTask<UdpReceiveResult> ReceiveWithIcmp(CancellationToken _) => ++receivedCalls switch
{
    1 => ValueTask.FromException<UdpReceiveResult>(new SocketException((int)SocketError.ConnectionReset)),
    2 => ValueTask.FromException<UdpReceiveResult>(new SocketException((int)SocketError.ConnectionRefused)),
    3 => ValueTask.FromResult(new UdpReceiveResult(Packet("LOCATION: http://router.invalid:8080/device.xml"), new IPEndPoint(gateway, 1900))),
    _ => ValueTask.FromException<UdpReceiveResult>(new OperationCanceledException())
};
var afterIcmp = await RouterDiscovery.ReceiveDescriptionsAsync(ReceiveWithIcmp, gateway, CancellationToken.None, CancellationToken.None);
if (afterIcmp.Count != 1 || afterIcmp[0].Host != "router.invalid" || receivedCalls != 4)
    throw new Exception("單播錯誤後應繼續接收直接閘道的有效回應。");
var errors = 0;
ValueTask<UdpReceiveResult> AlwaysReset(CancellationToken _) { errors++; return ValueTask.FromException<UdpReceiveResult>(new SocketException((int)SocketError.ConnectionReset)); }
var noReplies = await RouterDiscovery.ReceiveDescriptionsAsync(AlwaysReset, gateway, CancellationToken.None, CancellationToken.None);
if (errors != 32 || noReplies.Count != 0) throw new Exception("重複 socket 錯誤必須有限次處理。");
var evidence = new SsdpEvidence();
var evidenceCalls = 0;
ValueTask<UdpReceiveResult> ReceiveOther(CancellationToken _) => ++evidenceCalls == 1
    ? ValueTask.FromResult(new UdpReceiveResult(Packet("LOCATION: http://192.0.2.1/device.xml"), new IPEndPoint(IPAddress.Parse("192.0.2.2"), 1900)))
    : ValueTask.FromException<UdpReceiveResult>(new OperationCanceledException());
var otherOnly = await RouterDiscovery.ReceiveDescriptionsAsync(ReceiveOther, gateway, CancellationToken.None, CancellationToken.None, evidence);
if (otherOnly.Count != 0 || !evidence.ExplainNoAcceptedLocations().Contains("其他位址"))
    throw new Exception("其他位址回應不得當成閘道，且應提供正確的結果分類。");
try
{
    await RouterDiscovery.ReceiveDescriptionsAsync(_ => ValueTask.FromException<UdpReceiveResult>(new SocketException((int)SocketError.NetworkDown)), gateway, CancellationToken.None, CancellationToken.None);
    throw new Exception("網路介面失效不得被視為可忽略的單播錯誤。");
}
catch (SocketException error) when (error.SocketErrorCode == SocketError.NetworkDown) { }

// The hostname cannot resolve; successful HTTP proves the handler connected to
// the loopback gateway directly, without resolving or connecting to the name.
var loopback = NetworkInterface.GetAllNetworkInterfaces().First(n => n.NetworkInterfaceType == NetworkInterfaceType.Loopback &&
    n.GetIPProperties().UnicastAddresses.Any(x => x.Address.Equals(IPAddress.Loopback)));
var loopbackIndex = loopback.GetIPProperties().GetIPv4Properties()!.Index;
using (var socket = new UdpClient(AddressFamily.InterNetwork))
    RouterDiscovery.BindSearchSocket(socket, IPAddress.Loopback, IPAddress.Loopback, loopbackIndex);
using (var socket = new UdpClient(AddressFamily.InterNetwork))
{
    try { RouterDiscovery.BindSearchSocket(socket, IPAddress.Loopback, IPAddress.Loopback, 0); throw new Exception("無效網卡不得傳送探索封包。"); }
    catch (InvalidOperationException) { }
}
using (var listener = new TcpListener(IPAddress.Loopback, 0))
{
    listener.Start();
    var port = ((IPEndPoint)listener.LocalEndpoint).Port;
    var endpointUri = new Uri($"http://router.invalid:{port}/device.xml");
    var active = true;
    using (var gatedHandler = RouterDiscovery.CreateGatewayHandler(endpointUri, endpointUri, IPAddress.Loopback, IPAddress.Loopback, loopbackIndex, () => active))
    using (var gated = new HttpClient(gatedHandler) { Timeout = TimeSpan.FromSeconds(2) })
    {
        active = false;
        var blocked = false;
        try { await gated.GetAsync(endpointUri); } catch (Exception) { blocked = true; }
        if (!blocked) throw new Exception("閘道身分變更後不得建立連線。");
    }
    var serve = Task.Run(async () =>
    {
        using var connection = await listener.AcceptTcpClientAsync();
        using var stream = connection.GetStream();
        using var reader = new StreamReader(stream, Encoding.ASCII, false, 1024, true);
        var headers = new List<string>();
        string? line;
        while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync())) headers.Add(line);
        if (!headers.Any(x => x.Equals($"Host: router.invalid:{port}", StringComparison.OrdinalIgnoreCase)))
            throw new Exception("固定閘道 HTTP 請求未保留設備主機名稱。");
        await stream.WriteAsync(Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"));
    });
    using var handler = RouterDiscovery.CreateGatewayHandler(endpointUri, endpointUri, IPAddress.Loopback, IPAddress.Loopback, loopbackIndex);
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
    if (await client.GetStringAsync(endpointUri) != "OK") throw new Exception("主機名稱請求未固定連接閘道。");
    await serve;
}
Console.WriteLine("通過：SSDP 單播／多播、閘道主機名稱限制、固定閘道連線及 IGD 描述驗證。");

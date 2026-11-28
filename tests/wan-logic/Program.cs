using System.Net;
using System.Net.Sockets;
using SuperLulala.Backend;

const string service = "urn:schemas-upnp-org:service:WANIPConnection:1";
static Task Delay(int _) => Task.CompletedTask;
static Task<bool> Healthy() => Task.FromResult(true);
var syntheticGateway = IPAddress.Parse("192.0.2.1");
static byte[] Packet(string location) => System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nLOCATION: " + location + "\r\n\r\n");
if (RouterDiscovery.ParseLocation(Packet("http://192.0.2.1:1234/device.xml"), syntheticGateway) is null ||
    RouterDiscovery.ParseLocation(Packet("http://192.0.2.2/device.xml"), syntheticGateway) is not null ||
    RouterDiscovery.ParseLocation(Packet("http://name.example/device.xml"), syntheticGateway) is not null ||
    RouterDiscovery.ParseLocation(Packet("http://user@192.0.2.1/device.xml"), syntheticGateway) is not null)
    throw new Exception("設備描述必須限制於直接閘道。");
var location = new Uri("http://192.0.2.1:1234/device.xml");
string Description(string control, string deviceType = "InternetGatewayDevice") =>
    $"<root><device><deviceType>urn:schemas-upnp-org:device:{deviceType}:1</deviceType><serviceList><service><serviceType>{service}</serviceType><SCPDURL>/service.xml</SCPDURL><controlURL>{control}</controlURL></service></serviceList></device></root>";
var valid = System.Xml.Linq.XDocument.Parse(Description("/control"));
if (RouterDiscovery.ParseWanServices(valid, location, syntheticGateway).Count != 1 ||
    RouterDiscovery.ParseWanServices(System.Xml.Linq.XDocument.Parse(Description("http://192.0.2.2/control")), location, syntheticGateway).Count != 0 ||
    RouterDiscovery.ParseWanServices(System.Xml.Linq.XDocument.Parse(Description("/control", "MediaServer")), location, syntheticGateway).Count != 0 ||
    RouterDiscovery.ParseWanServices(System.Xml.Linq.XDocument.Parse(Description("/control").Replace("<root>", "<root><URLBase>http://192.0.2.2/</URLBase>")), location, syntheticGateway).Count != 0)
    throw new Exception("閘道服務描述驗證失敗。");

var calls = new List<string>();
var responses = new Queue<string?>(new[] { "8.8.8.8", "8.8.8.8" });
var unchanged = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(WanActionResult.Succeeded); }, Healthy, Delay);
if (unchanged.Success || !unchanged.Message.Contains("公網 IP 未變更") || calls.Count != 2)
    throw new Exception("相同 IP 不應判定成功。");

responses = new Queue<string?>(new[] { "8.8.8.8", "1.1.1.1" }); calls.Clear();
var changed = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(WanActionResult.Succeeded); }, Healthy, Delay);
if (!changed.Success || changed.Before != "8.8.8.8" || changed.After != "1.1.1.1") throw new Exception("變更驗證結果不正確。");

responses = new Queue<string?>(new[] { "8.8.8.8", "1.1.1.1" }); calls.Clear();
var failedAction = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(action == "ForceTermination" ? WanActionResult.Failed : WanActionResult.Succeeded); }, Healthy, Delay);
if (failedAction.Success || !calls.Contains("RequestConnection")) throw new Exception("失敗後必須嘗試重新連線且不得誤報成功。");

responses = new Queue<string?>(new[] { "8.8.8.8", "1.1.1.1" }); calls.Clear();
var failedReconnect = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(action == "ForceTermination" ? WanActionResult.Succeeded : WanActionResult.Failed); }, Healthy, Delay);
if (failedReconnect.Success || calls.Count(x => x == "RequestConnection") != 2) throw new Exception("重新連線失敗不應報成功，且重試次數必須受限。");

responses = new Queue<string?>(new[] { "8.8.8.8", "1.1.1.1" });
var failedHealth = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    _ => Task.FromResult(WanActionResult.Succeeded), () => Task.FromResult(false), Delay);
if (failedHealth.Success) throw new Exception("HTTPS 無法確認時不得報成功。");
var beforeUnknownCalls = 0;
var beforeUnknown = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult<string?>(null),
    _ => { beforeUnknownCalls++; return Task.FromResult(WanActionResult.Succeeded); }, Healthy, Delay);
if (beforeUnknown.Success || beforeUnknownCalls != 0) throw new Exception("原始 IP 未知時不得操作路由器。");

responses = new Queue<string?>(new[] { "8.8.8.8", "8.8.8.8" }); calls.Clear();
var denied = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(WanActionResult.Rejected); }, Healthy, Delay);
if (denied.Success || !denied.Message.Contains("管理權限") || !denied.Message.Contains("公網 IP 未變更") ||
    calls.Count(x => x == "RequestConnection") != 0) throw new Exception("設備拒絕時未正確顯示權限原因或錯誤地再次操作。");
responses = new Queue<string?>(new[] { "8.8.8.8", "8.8.8.8" }); calls.Clear();
var notSent = await WanIpOperations.ChangeCoreAsync(() => true, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); return Task.FromResult(WanActionResult.NotSent); }, Healthy, Delay);
if (notSent.Success || !notSent.Message.Contains("未送出") || calls.Count != 1)
    throw new Exception("尚未送出管理動作時不得再要求重新連線。");
responses = new Queue<string?>(new[] { "8.8.8.8" }); calls.Clear();
var targetUnchanged = true;
var moved = await WanIpOperations.ChangeCoreAsync(() => targetUnchanged, () => Task.FromResult(responses.Dequeue()),
    action => { calls.Add(action); targetUnchanged = false; return Task.FromResult(WanActionResult.Succeeded); }, Healthy, Delay);
if (moved.Success || calls.Contains("RequestConnection") || !moved.Message.Contains("閘道已變更"))
    throw new Exception("閘道已變更時不得對未知設備發送重新連線。");

using var portProbe = new TcpListener(IPAddress.Loopback, 0); portProbe.Start();
var port = ((IPEndPoint)portProbe.LocalEndpoint).Port; portProbe.Stop();
using var server = new HttpListener(); server.Prefixes.Add($"http://127.0.0.1:{port}/"); server.Start();
var serve = Task.Run(async () =>
{
    for (var i = 0; i < 5; i++)
    {
        var request = await server.GetContextAsync();
        var action = request.Request.Headers["SOAPACTION"];
        if (action != $"\"{service}#RequestConnection\"") throw new Exception("SOAP 動作標頭錯誤。");
        using var input = new StreamReader(request.Request.InputStream);
        if (!(await input.ReadToEndAsync()).Contains("RequestConnection")) throw new Exception("SOAP 動作內容錯誤。");
        var body = i switch {
            0 => $"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:RequestConnectionResponse xmlns:u=\"{service}\"/></s:Body></s:Envelope>",
            3 => "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><detail><UPnPError><errorCode>606</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>",
            _ => ""
        };
        var payload = System.Text.Encoding.UTF8.GetBytes(body);
        request.Response.StatusCode = i switch { 0 => 200, 1 => 401, 2 => 403, _ => 500 };
        request.Response.ContentLength64 = payload.Length;
        await request.Response.OutputStream.WriteAsync(payload); request.Response.Close();
    }
});
using var client = new HttpClient();
if (await WanIpOperations.SendSoapAsync(client, new Uri($"http://127.0.0.1:{port}/"), service, "RequestConnection") != WanActionResult.Succeeded)
    throw new Exception("本機 SOAP 回應驗證失敗。");
for (var i = 0; i < 3; i++)
    if (await WanIpOperations.SendSoapAsync(client, new Uri($"http://127.0.0.1:{port}/"), service, "RequestConnection") != WanActionResult.Rejected)
        throw new Exception("本機 SOAP 拒絕授權回應辨識失敗。");
if (await WanIpOperations.SendSoapAsync(client, new Uri($"http://127.0.0.1:{port}/"), service, "RequestConnection") != WanActionResult.Failed)
    throw new Exception("已送出但未得到有效回應應列為不確定。");
await serve;
using var closedPort = new TcpListener(IPAddress.Loopback, 0); closedPort.Start();
var unusedPort = ((IPEndPoint)closedPort.LocalEndpoint).Port; closedPort.Stop();
if (await WanIpOperations.SendSoapAsync(client, new Uri($"http://127.0.0.1:{unusedPort}/"), service, "RequestConnection") != WanActionResult.NotSent)
    throw new Exception("連線建立失敗時不應判定已送出。");
using var abortServer = new TcpListener(IPAddress.Loopback, 0); abortServer.Start();
var abortPort = ((IPEndPoint)abortServer.LocalEndpoint).Port;
var abortTask = Task.Run(async () =>
{
    using var incoming = await abortServer.AcceptSocketAsync();
    incoming.LingerState = new LingerOption(true, 0);
});
var connected = false;
using var abortHandler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false,
    ConnectCallback = async (_, token) => {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try {
            await socket.ConnectAsync(new IPEndPoint(IPAddress.Loopback, abortPort), token);
            connected = true;
            return new NetworkStream(socket, true);
        } catch { socket.Dispose(); throw; }
    }
};
using var abortClient = new HttpClient(abortHandler);
var uncertain = await WanIpOperations.SendSoapAsync(abortClient, new Uri($"http://127.0.0.1:{abortPort}/"), service, "ForceTermination", () => connected);
await abortTask;
if (!connected || uncertain != WanActionResult.Failed) throw new Exception("TCP 已連線但回應中斷時，應視為可能已送出。");
Console.WriteLine("通過：合成 IP 前後比對、失敗時重新連線、有限重試及本機 SOAP 協定。未操作真實路由器。");

using System.Net;
using System.Net.Sockets;
using SuperLulala.UI;
using SuperLulala.Backend;

using var reserved = new TcpListener(IPAddress.Loopback, 0);
reserved.Start();
var port = ((IPEndPoint)reserved.LocalEndpoint).Port;
reserved.Stop();
using var server = new HttpListener();
server.Prefixes.Add($"http://127.0.0.1:{port}/");
server.Start();
var serve = Task.Run(async () => {
    foreach (var code in new[] { 403, 429, 500, 302 })
    {
        var context = await server.GetContextAsync();
        context.Response.StatusCode = code;
        if (code == 302) context.Response.RedirectLocation = "http://127.0.0.1:1/";
        context.Response.Close();
    }
});
var result = await Diagnostics.TestWebsiteAsync($"http://127.0.0.1:{port}/");
if (!result.Contains("403") || !result.Contains("不代表整體網路斷線")) throw new Exception("403 診斷測試失敗");
foreach (var code in new[] { 429, 500, 302 })
{
    var response = await Diagnostics.TestWebsiteAsync($"http://127.0.0.1:{port}/");
    if (!response.Contains(code.ToString())) throw new Exception($"HTTP {code} 診斷測試失敗");
}
await serve;
var dns = await Diagnostics.TestDnsAsync("localhost");
if (!dns.Contains("解析成功")) throw new Exception("本機 DNS 測試失敗");
var invalid = await Diagnostics.TestWebsiteAsync("not a URL");
if (!invalid.Contains("請輸入")) throw new Exception("網址驗證測試失敗");
var unknown = await ConnectivityProbe.CheckAsync(Guid.NewGuid().ToString());
if (unknown.Complete || unknown.Wifi != ProbeState.Unknown) throw new Exception("未知網卡不得判為安全");
if (WlanAssociation.GetState(Guid.Empty) != WlanAssociationState.Unknown ||
    WlanAssociation.GetState(Guid.NewGuid()) != WlanAssociationState.Unknown)
    throw new Exception("未知 WLAN 介面不得判為已連線");
Console.WriteLine("通過：HTTP 狀態診斷、本機 DNS 解析、無效網址、未知網卡及 WLAN 狀態處理。");

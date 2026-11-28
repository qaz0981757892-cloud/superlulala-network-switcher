using System.Net;
using System.Net.Sockets;
using System.Reflection;
using SuperLulala.Backend;

var query = typeof(NetworkSafetyService).GetMethod("PublicAddressAsync", BindingFlags.Static | BindingFlags.NonPublic)
    ?? throw new InvalidOperationException("找不到公網 IP 查詢功能。");
async Task<string> Read(string endpoint, AddressFamily family) =>
    await (Task<string>)(query.Invoke(null, [endpoint, family]) ?? throw new InvalidOperationException("無法啟動查詢。"));
var ipv4 = await Read("https://api.ipify.org", AddressFamily.InterNetwork);
var ipv6 = await Read("https://api6.ipify.org", AddressFamily.InterNetworkV6);
static bool Valid(string value, AddressFamily family) => value == "未知" || IPAddress.TryParse(value, out var ip) && ip.AddressFamily == family;
if (!Valid(ipv4, AddressFamily.InterNetwork) || !Valid(ipv6, AddressFamily.InterNetworkV6))
    throw new InvalidOperationException("查詢結果的 IP 版本不正確。");
if (ipv4 == "未知" && ipv6 == "未知") throw new InvalidOperationException("無法查詢公網 IP，請確認測試環境的網際網路。");
Console.WriteLine($"通過：系統出口公網 IPv4 {(ipv4 == "未知" ? "未取得" : "已取得") }；IPv6 {(ipv6 == "未知" ? "未取得" : "已取得") }。未輸出實際位址。");

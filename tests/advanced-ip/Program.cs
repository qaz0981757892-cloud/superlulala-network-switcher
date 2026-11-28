using SuperLulala.Backend;

static string Input(string a, string m, string g) => System.Text.Json.JsonSerializer.Serialize(new { address = a, mask = m, gateway = g });
var good = AdvancedIpOperations.ValidateStatic(Input("192.0.2.10", "255.255.255.0", "192.0.2.1"));
if (good.Prefix != 24 || good.Address != "192.0.2.10" || good.Gateway != "192.0.2.1") throw new Exception("有效輸入未正確解析。");
var bad = new[] {
    Input("192.0.2.10", "255.0.255.0", "192.0.2.1"),
    Input("192.0.2.10", "255.255.255.0", "192.0.3.1"),
    Input("192.0.2.0", "255.255.255.0", "192.0.2.1"),
    Input("192.0.2.255", "255.255.255.0", "192.0.2.1"),
    Input("192.0.2.1", "255.255.255.0", "192.0.2.1"),
    Input("127.0.0.2", "255.255.255.0", "127.0.0.1"),
    Input("169.254.1.3", "255.255.0.0", "169.254.1.1"),
    Input("192.0.2.1", "255.255.255.255", "192.0.2.2"),
    Input("192.0.2", "255.255.255.0", "192.0.2.1"),
    Input("192.000.002.010", "255.255.255.0", "192.0.2.1")
};
foreach (var input in bad)
{
    try { AdvancedIpOperations.ValidateStatic(input); throw new Exception("錯誤的 IPv4 設定未被拒絕。"); }
    catch (ArgumentException) { }
}
Console.WriteLine("通過：IPv4、遮罩、廣播與閘道輸入驗證。");

var id = Guid.NewGuid();
var adapter = new OriginalAdapterIdentity(id, "合成", "合成", "合成裝置", "", true, 11, 12);
var interfaces = new[] {
    new OriginalIpInterface("ActiveStore", "IPv4", 11, "Enabled", "ControlledByDHCP", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled"),
    new OriginalIpInterface("ActiveStore", "IPv6", 12, "Enabled", "Enabled", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled") };
var route = new OriginalRoute("ActiveStore", "IPv4", 11, "198.51.100.0/24", "198.18.42.1", 1, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var dns = new DnsSnapshot(id, new DnsFamily(true, ["192.0.2.10"]), new DnsFamily(false, ["2001:db8::1"]));
var original = new OriginalConfigurationSnapshot(1, DateTimeOffset.UtcNow, adapter, interfaces, [], [route], dns, []);
AdvancedIpOperations.ValidateRenewalResult(original, original with { Dns = dns with { Ipv4 = new DnsFamily(true, ["192.0.2.11"]) } });
static void MustReject(Action action) { try { action(); } catch (InvalidOperationException) { return; } throw new Exception("未拒絕不一致的 DHCP 更新結果。"); }
MustReject(() => AdvancedIpOperations.ValidateRenewalResult(original, original with { Routes = [] }));
MustReject(() => AdvancedIpOperations.ValidateRenewalResult(original, original with { Routes = [route with { RouteMetric = 2 }] }));
MustReject(() => AdvancedIpOperations.ValidateRenewalResult(original, original with { Adapter = adapter with { PnpDeviceId = "其他裝置" } }));
MustReject(() => AdvancedIpOperations.ValidateRenewalResult(original, original with { Dns = dns with { Ipv6 = new DnsFamily(false, ["2001:db8::2"]) } }));
MustReject(() => AdvancedIpOperations.ValidateRenewalResult(original, original with { Interfaces = [interfaces[0] with { Dhcp = "Disabled" }, interfaces[1]] }));
Console.WriteLine("通過：DHCP 更新後手動路由、網卡身分與 DNS 模式的合成檢查；自動 DNS 可隨租約變更。");

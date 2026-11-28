using SuperLulala.Backend;

var id = Guid.NewGuid();
var adapter = new OriginalAdapterIdentity(id, "合成", "合成", "合成裝置", "00-00-00-00-00-00", true, 11, 11);
var interfaces = new[] {
    new OriginalIpInterface("ActiveStore", "IPv4", 11, "Enabled", "ControlledByDHCP", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled"),
    new OriginalIpInterface("ActiveStore", "IPv6", 11, "Enabled", "Enabled", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled") };
var snapshot = new OriginalConfigurationSnapshot(1, DateTimeOffset.UtcNow, adapter, interfaces, [], [],
    new DnsSnapshot(id, new DnsFamily(true, []), new DnsFamily(true, [])), ["合成測試資料"]);
var v4Active = new OriginalIpAddress("ActiveStore", "IPv4", 11, "198.18.42.2", 24, "Manual", "Manual", "Preferred", false, long.MaxValue, long.MaxValue);
var v4Persistent = v4Active with { Store = "PersistentStore" };
var v4Extra = v4Active with { Address = "198.18.42.3" };
var v6Scoped = new OriginalIpAddress("PersistentStore", "IPv6", 11, "2001:db8::2%12", 64, "Manual", "Manual", "Preferred", false, long.MaxValue, long.MaxValue);
var scopedRoute = new OriginalRoute("PersistentStore", "IPv6", 11, "::/0", "fe80::1%12", 33, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var unscopedRoute = scopedRoute with { NextHop = "fe80::1" };
var extraRoute = new OriginalRoute("PersistentStore", "IPv4", 11, "198.51.100.0/24", "198.18.42.1", 1, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var activeV4Default = new OriginalRoute("ActiveStore", "IPv4", 11, "0.0.0.0/0", "198.18.42.1", 1, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var activeV6Default = unscopedRoute with { Store = "ActiveStore" };

static void MustReject(Action action, string reason)
{
    try { action(); } catch (InvalidOperationException) { return; }
    throw new Exception(reason);
}

IpConfiguration.EnsureRestorable(snapshot);
IpConfiguration.EnsureRestorable(snapshot with { Routes = [unscopedRoute] });
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Routes = [scopedRoute] }), "有範圍識別碼的 IPv6 閘道未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Addresses = [v6Scoped] }), "有範圍識別碼的 IPv6 位址未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Addresses = [v4Active] }), "僅在 ActiveStore 的 IPv4 手動位址未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Addresses = [v4Persistent, v4Active, v4Extra] }), "額外 ActiveStore IPv4 手動位址未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Routes = [extraRoute] }), "額外持久路由未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Routes = [extraRoute with { Store = "ActiveStore" }] }), "額外活動手動路由未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Routes = [activeV4Default] }), "未保存的 IPv4 手動預設路由未遭拒絕。");
MustReject(() => IpConfiguration.EnsureRestorable(snapshot with { Routes = [activeV6Default] }), "未保存的 IPv6 手動預設路由未遭拒絕。");
IpConfiguration.ValidateSameSettings(snapshot, snapshot);
MustReject(() => IpConfiguration.ValidateSameSettings(snapshot, snapshot with { Dns = new DnsSnapshot(id, new DnsFamily(false, ["1.1.1.1"]), new DnsFamily(true, [])) }), "兩次 DNS 設定不一致時未遭拒絕。");
Console.WriteLine("通過：IPv6 範圍識別碼、IPv4 暫存手動位址、額外路由及兩次快照差異檢查。");

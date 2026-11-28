using SuperLulala.Backend;

var id = Guid.NewGuid();
var adapter = new OriginalAdapterIdentity(id, "合成", "合成", "合成裝置", "", true, 11, 12);
var interfaces = new[] {
    new OriginalIpInterface("ActiveStore", "IPv4", 11, "Enabled", "ControlledByDHCP", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled"),
    new OriginalIpInterface("ActiveStore", "IPv6", 12, "Enabled", "Enabled", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled") };
var route = new OriginalRoute("ActiveStore", "IPv4", 11, "198.51.100.0/24", "198.18.42.1", 1, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var dns = new DnsSnapshot(id, new DnsFamily(true, []), new DnsFamily(false, ["2001:db8::1"]));
var snapshot = new OriginalConfigurationSnapshot(1, DateTimeOffset.UtcNow, adapter, interfaces, [], [route], dns, []);
static void Reject(Action action) { try { action(); } catch (InvalidOperationException) { return; } throw new Exception("未拒絕不一致或無法完整還原的設定。"); }

IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot);
Reject(() => IpConfiguration.EnsureRestorable(snapshot));
Reject(() => IpConfiguration.ValidateSameSettings(snapshot, snapshot));
Reject(() => IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot with { Adapter = adapter with { PnpDeviceId = "其他裝置" } }));
Reject(() => IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot with { Adapter = adapter with { Ipv6Index = 13 } }));
Reject(() => IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot with { Adapter = adapter with { HardwareInterface = false } }));
Reject(() => IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot with { Dns = dns with { AdapterId = Guid.NewGuid() } }));
Reject(() => IpConfiguration.ValidateSameIdentityAndDns(snapshot, snapshot with { Dns = dns with { Ipv6 = new DnsFamily(true, []) } }));
Console.WriteLine("通過：合成額外手動路由可用於 DNS 基線；IP 完整還原仍遭拒絕，身分及 DNS 差異遭拒絕。");

using System.Text.Json;
using SuperLulala.Backend;

static void Check(bool condition, string message) { if (!condition) throw new Exception(message); }
static void MustReject(Action action, string message)
{
    try { action(); } catch (InvalidOperationException) { return; }
    throw new Exception(message);
}
var id = Guid.NewGuid();
var adapter = new OriginalAdapterIdentity(id, "合成", "合成", "合成裝置", "00-00-00-00-00-00", true, 11, 11);
var interfaces = new[] {
    new OriginalIpInterface("ActiveStore", "IPv4", 11, "Enabled", "ControlledByDHCP", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled"),
    new OriginalIpInterface("ActiveStore", "IPv6", 11, "Enabled", "Enabled", "Enabled", 25, "Connected", "Disabled", "Disabled", "Disabled") };
var snapshot = new OriginalConfigurationSnapshot(1, DateTimeOffset.UtcNow, adapter, interfaces, [], [],
    new DnsSnapshot(id, new DnsFamily(true, []), new DnsFamily(true, [])), ["合成測試資料"]);
var secondInterfaces = new[] { interfaces[0] with { Dhcp = "Disabled" }, interfaces[1] };
var manual = new OriginalIpAddress("PersistentStore", "IPv4", 11, "198.18.0.2", 24,
    "Manual", "Manual", "Preferred", false, long.MaxValue, long.MaxValue);
var changedIp = snapshot with { Interfaces = secondInterfaces, Addresses = [manual] };
Check(NetworkSafetyService.VerifyCapturesForIp(snapshot, snapshot), "相同且可還原的快照應通過完整 IP 驗證。");
Check(!NetworkSafetyService.VerifyCapturesForIp(snapshot, changedIp), "兩次 IP 設定不同不得啟用完整 IP 還原。");
var changedDns = snapshot with { Dns = new DnsSnapshot(id, new DnsFamily(false, ["1.1.1.1"]), new DnsFamily(true, [])) };
MustReject(() => NetworkSafetyService.VerifyCapturesForIp(snapshot, changedDns), "DNS 不一致不得保存基線。");
MustReject(() => NetworkSafetyService.VerifyCapturesForIp(snapshot, snapshot with { Adapter = adapter with { PnpDeviceId = "其他合成裝置" } }), "網卡身分不一致不得保存基線。");

const string purpose = "超級嚕啦啦換網路版首次原始設定";
BaselineEnvelope Parse(BaselineEnvelope value)
{
    using var stream = new MemoryStream(JsonSerializer.SerializeToUtf8Bytes(value));
    return BaselineStore.Parse(stream);
}
var dnsOnly = Parse(new BaselineEnvelope(2, purpose, DateTimeOffset.UtcNow, snapshot, false));
Check(dnsOnly.IpRestoreVerified == false && !NetworkSafetyService.CanRestoreIp(dnsOnly, out _), "DNS 專屬能力經持久化後不得啟用 IP 還原。");
var full = Parse(new BaselineEnvelope(2, purpose, DateTimeOffset.UtcNow, snapshot, true));
Check(NetworkSafetyService.CanRestoreIp(full, out _), "已驗證的版本 2 基線應支援 IP 還原。");
var legacy = Parse(new BaselineEnvelope(1, purpose, DateTimeOffset.UtcNow, snapshot));
Check(NetworkSafetyService.CanRestoreIp(legacy, out _), "舊版已驗證基線應保持相容。");
var extraRoute = new OriginalRoute("PersistentStore", "IPv4", 11, "198.51.100.0/24", "198.18.0.1", 1, "NetMgmt", "No", "Alive", long.MaxValue, long.MaxValue);
var legacyDnsOnly = Parse(new BaselineEnvelope(1, purpose, DateTimeOffset.UtcNow, snapshot with { Routes = [extraRoute] }));
Check(!NetworkSafetyService.CanRestoreIp(legacyDnsOnly, out _), "舊版 DNS 專屬基線不得繞過 IP 安全檢查。");
MustReject(() => Parse(new BaselineEnvelope(2, purpose, DateTimeOffset.UtcNow, snapshot)), "版本 2 缺少驗證狀態時必須拒絕。");
#if DEBUG
// Exercise the real on-disk store separately from all production settings.
var parent = Path.Combine(Path.GetFullPath(".."), "baseline-v104");
Directory.CreateDirectory(parent);
var root = Path.Combine(parent, Guid.NewGuid().ToString("N"));
var store = BaselineStore.CreateForTesting(root);
store.SaveFirst(snapshot, false);
var savedPath = Path.Combine(root, "original-configuration-v1.json");
var hashBefore = System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(savedPath));
Check(store.Load().IpRestoreVerified == false, "重讀後必須保留 DNS 專屬狀態。");
try { store.SaveFirst(snapshot, true); throw new Exception("不得覆蓋第一次保存的原始設定。"); }
catch (IOException) { }
Check(hashBefore.SequenceEqual(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(savedPath))), "重複保存不得變更原始設定。");
Console.WriteLine("通過：獨立本機原始設定重讀及拒絕覆寫。");
#endif
Console.WriteLine("通過：DNS 身分比對、IP 不一致降級、能力持久化及舊版基線相容；均為合成測試，未修改網路。");

using SuperLulala.Backend;
using System.Net.NetworkInformation;

static WifiRouteCandidate R(string family, int index, long cost, bool connected = true, bool physical = true) => new(family, index, cost, connected, physical);
static void Verify(bool condition, string message) { if (!condition) throw new Exception(message); }

var none = WifiRouteSelector.Select([]);
Verify(none.Kind == WifiRouteSelectionKind.NoRoute, "沒有候選路由時應回報無路由。");
var same = WifiRouteSelector.Select([R("IPv4", 7, 15), R("IPv4", 7, 15)]);
Verify(same.Kind == WifiRouteSelectionKind.Selected && same.Index == 7, "同一介面的同成本路由不可當成介面歧義。");
var minimum = WifiRouteSelector.Select([R("IPv4", 7, 20), R("IPv4", 7, 10), R("IPv4", 8, 15)]);
Verify(minimum.Kind == WifiRouteSelectionKind.Selected && minimum.Index == 7, "每個介面應以最低路由成本比較。");
var tie = WifiRouteSelector.Select([R("IPv4", 7, 10), R("IPv4", 8, 10), R("IPv6", 9, 1)]);
Verify(tie.Kind == WifiRouteSelectionKind.Ambiguous, "不同 IPv4 介面同成本時不可改選 IPv6 或任意指定介面。");
var fallback = WifiRouteSelector.Select([R("IPv4", 7, 1, false), R("IPv6", 8, 10)]);
Verify(fallback.Kind == WifiRouteSelectionKind.Selected && fallback.Family == "IPv6" && fallback.Index == 8, "沒有已連線的 IPv4 路由時應檢查 IPv6。");
var virtualWinner = WifiRouteSelector.Select([R("IPv4", 7, 1, true, false), R("IPv4", 8, 20)]);
Verify(virtualWinner.Kind == WifiRouteSelectionKind.Selected && virtualWinner.Index == 7 && !virtualWinner.Physical, "主要路由屬虛擬介面時不可略過並誤選 Wi-Fi。");
var inconsistent = WifiRouteSelector.Select([R("IPv4", 7, 1, true, false), R("IPv4", 7, 2, true, true)]);
Verify(inconsistent.Kind == WifiRouteSelectionKind.Selected && !inconsistent.Physical, "同介面的實體屬性不一致時不可認定安全。");
Verify(WifiRouteSelector.Select([R("unknown", 7, 1)]).Kind == WifiRouteSelectionKind.Invalid, "無效路由資料不得選取網卡。");
Verify(WifiRouteSelector.SelectJson("[]").Kind == WifiRouteSelectionKind.NoRoute, "空的 PowerShell JSON 陣列應代表沒有路由。");
var singleJson = "[{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":15,\"Connected\":true,\"Physical\":true}]";
Verify(WifiRouteSelector.SelectJson(singleJson).Index == 7, "單筆 PowerShell JSON 陣列解析失敗。");
var multiJson = "[{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":15,\"Connected\":false,\"Physical\":true},{\"Family\":\"IPv6\",\"Index\":8,\"Cost\":30,\"Connected\":true,\"Physical\":true}]";
Verify(WifiRouteSelector.SelectJson(multiJson).Family == "IPv6", "多筆 PowerShell JSON 及回退解析失敗。");
foreach (var invalidJson in new[] {
    "{}", "[{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":1,\"Connected\":true}]",
    "[{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":1,\"Connected\":true,\"Physical\":true,\"Physical\":false}]",
    "[{\"Family\":\"IPv4\",\"Index\":\"7\",\"Cost\":1,\"Connected\":true,\"Physical\":true}]"
})
{
    try { WifiRouteSelector.SelectJson(invalidJson); throw new Exception("不完整的 PowerShell 資料不得接受。"); }
    catch (FormatException) { }
}
var oneId = Guid.NewGuid(); var twoId = Guid.NewGuid();
var envelope = WifiRouteSelector.ObserveJson($"{{\"Candidates\":[],\"PhysicalAdapters\":[{{\"Index\":7,\"Id\":\"{oneId}\"}}]}}");
Verify(envelope.Route.Kind == WifiRouteSelectionKind.NoRoute && envelope.PhysicalAdapters.Single().Index == 7 && envelope.PhysicalAdapters.Single().Id == oneId, "空路由資料與實體網卡識別資訊解析失敗。");
OfflineWifiCandidate W(Guid id, WlanAssociationState state, bool physical = true) => new(id, physical, true, true, state);
var one = WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected)]);
Verify(one.Kind == OfflineWifiSelectionKind.Selected && one.Id == oneId, "無路由且唯一實體 Wi-Fi 已關聯時應可辨識。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected), W(twoId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Ambiguous, "兩張已關聯 Wi-Fi 時不得任意選取。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected), W(twoId, WlanAssociationState.Unknown)]).Kind == OfflineWifiSelectionKind.Unknown, "另一張實體 Wi-Fi 的關聯狀態未知時不得任意選取。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected, false)]).Kind == OfflineWifiSelectionKind.None, "虛擬 Wi-Fi 不可作為實體網卡。");
Verify(WifiRouteSelector.SelectOffline(virtualWinner, [W(oneId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Unknown, "有已連線競爭路由時不得使用無路由回退。");
Verify(WifiRouteSelector.SelectOffline(tie, [W(oneId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Unknown, "競爭路由歧義時不得使用無路由回退。");
var singleEnvelope = $"{{\"Candidates\":[{{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":15,\"Connected\":true,\"Physical\":true}}],\"PhysicalAdapters\":[{{\"Index\":7,\"Id\":\"{oneId}\"}}]}}";
Verify(WifiRouteSelector.ObserveJson(singleEnvelope).Route.Index == 7, "單筆完整 PowerShell 資料解析失敗。");
try { WifiRouteSelector.ObserveJson(singleEnvelope.Replace("\"Physical\":true", "\"Physical\":false")); throw new Exception("實體索引與路由資料不一致時不得接受。"); }
catch (FormatException) { }
var other = new FakeWifi(twoId);
var target = new FakeWifi(oneId);
Verify(ReferenceEquals(WifiRouteSelector.FindRouteAdapter([other, target], oneId), target), "無關無線網卡不應阻止依 GUID 識別目標。");
Verify(other.IpReads == 0 && target.IpReads == 0, "依 GUID 辨識時不可讀取無關網卡或目標網卡的 IP 屬性。");
Verify(WifiRouteSelector.FindPhysicalWifiAdapters([other, target], new HashSet<Guid> { oneId }).SequenceEqual(new[] { target }), "離線回退須先依 GUID 排除無關虛擬網卡。");
Verify(other.IpReads == 0, "離線回退不可讀取無關網卡的 IP 屬性。");
Verify(WifiRouteSelector.FindRouteAdapter([target, new FakeWifi(oneId)], oneId) is null, "重複 GUID 不得任意選取。");
Console.WriteLine("通過：路由去重、歧義、IPv6 回退、離線唯一 Wi-Fi 判定及 PowerShell JSON 解析。");

sealed class FakeWifi(Guid id) : NetworkInterface
{
    internal int IpReads { get; private set; }
    public override string Id => id.ToString();
    public override string Name => "test";
    public override string Description => "test";
    public override NetworkInterfaceType NetworkInterfaceType => NetworkInterfaceType.Wireless80211;
    public override OperationalStatus OperationalStatus => OperationalStatus.Up;
    public override long Speed => 0;
    public override bool IsReceiveOnly => false;
    public override bool SupportsMulticast => true;
    public override IPInterfaceProperties GetIPProperties() { IpReads++; throw new NetworkInformationException(); }
    public override IPv4InterfaceStatistics GetIPv4Statistics() => throw new NotSupportedException();
    public override PhysicalAddress GetPhysicalAddress() => PhysicalAddress.None;
    public override bool Supports(NetworkInterfaceComponent networkInterfaceComponent) => false;
}

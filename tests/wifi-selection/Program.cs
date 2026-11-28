using SuperLulala.Backend;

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
var envelope = WifiRouteSelector.ObserveJson("{\"Candidates\":[],\"PhysicalIndexes\":[7]}");
Verify(envelope.Route.Kind == WifiRouteSelectionKind.NoRoute && envelope.PhysicalIndexes.SequenceEqual(new[] { 7 }), "空路由資料與實體網卡索引解析失敗。");
var oneId = Guid.NewGuid(); var twoId = Guid.NewGuid();
OfflineWifiCandidate W(Guid id, WlanAssociationState state, bool physical = true) => new(id, physical, true, true, state);
var one = WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected)]);
Verify(one.Kind == OfflineWifiSelectionKind.Selected && one.Id == oneId, "無路由且唯一實體 Wi-Fi 已關聯時應可辨識。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected), W(twoId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Ambiguous, "兩張已關聯 Wi-Fi 時不得任意選取。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected), W(twoId, WlanAssociationState.Unknown)]).Kind == OfflineWifiSelectionKind.Unknown, "另一張實體 Wi-Fi 的關聯狀態未知時不得任意選取。");
Verify(WifiRouteSelector.SelectOffline(envelope.Route, [W(oneId, WlanAssociationState.Connected, false)]).Kind == OfflineWifiSelectionKind.None, "虛擬 Wi-Fi 不可作為實體網卡。");
Verify(WifiRouteSelector.SelectOffline(virtualWinner, [W(oneId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Unknown, "有已連線競爭路由時不得使用無路由回退。");
Verify(WifiRouteSelector.SelectOffline(tie, [W(oneId, WlanAssociationState.Connected)]).Kind == OfflineWifiSelectionKind.Unknown, "競爭路由歧義時不得使用無路由回退。");
var singleEnvelope = "{\"Candidates\":[{\"Family\":\"IPv4\",\"Index\":7,\"Cost\":15,\"Connected\":true,\"Physical\":true}],\"PhysicalIndexes\":[7]}";
Verify(WifiRouteSelector.ObserveJson(singleEnvelope).Route.Index == 7, "單筆完整 PowerShell 資料解析失敗。");
try { WifiRouteSelector.ObserveJson(singleEnvelope.Replace("[7]", "[8]")); throw new Exception("實體索引與路由資料不一致時不得接受。"); }
catch (FormatException) { }
Console.WriteLine("通過：路由去重、歧義、IPv6 回退、離線唯一 Wi-Fi 判定及 PowerShell JSON 解析。");

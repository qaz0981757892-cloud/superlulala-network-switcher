using SuperLulala.Backend;

var id = Guid.NewGuid();
var before = new DnsSnapshot(id, new(true, []), new(false, ["2001:4860:4860::8888"]));
var cloudflare = DnsOperations.MakeDesired(before, "Cloudflare", null, null, before, true).Target;
if (cloudflare.Ipv4.Servers[0] != "1.1.1.1" || cloudflare.Ipv6.Servers[0] != "2606:4700:4700::1111")
    throw new Exception("供應商雙協定 DNS 資料錯誤。");
var ipv4 = DnsOperations.MakeDesired(before, "Custom", "8.8.8.8", null, before, true);
if (ipv4.Target.Ipv6 != before.Ipv6 || !ipv4.Detail.Contains("IPv6 DNS 保持原設定"))
    throw new Exception("自訂 IPv4 時未保留並說明 IPv6。");
var automatic = DnsOperations.MakeDesired(before, "Automatic", null, null, before, true).Target;
if (!automatic.Ipv4.Automatic || !automatic.Ipv6.Automatic) throw new Exception("自動取得 DNS 設定錯誤。");
if (DnsOperations.MakeDesired(before, "Original", null, null, before, true).Target != before)
    throw new Exception("原始 DNS 設定錯誤。");
try { DnsOperations.MakeDesired(before, "Custom", "224.1.1.1", null, before, true); throw new Exception("錯誤位址未遭拒絕。"); }
catch (InvalidOperationException) { }
try { DnsOperations.MakeDesired(before, "Custom", "fe80::1%9", null, before, true); throw new Exception("含範圍識別碼的鏈路本機 IPv6 DNS 未遭拒絕。"); }
catch (InvalidOperationException) { }
try { DnsOperations.MakeDesired(before, "Original", null, null, before with { AdapterId = Guid.NewGuid() }, true); throw new Exception("錯誤網卡未遭拒絕。"); }
catch (InvalidOperationException) { }
if (DnsPolicyGuard.CanSafelyChange(Guid.Empty, out _)) throw new Exception("無效網卡不得通過 DNS 安全檢查。");
Console.WriteLine("通過：DNS 選項、IPv6 保留、錯誤位址及網卡識別檢查。");

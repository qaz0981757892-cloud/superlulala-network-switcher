using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using SuperLulala.UI;

namespace SuperLulala.Backend;

public sealed class NetworkSafetyService : IUiBackend
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    private readonly SemaphoreSlim operation = new(1, 1);
    private readonly BaselineStore baseline = BaselineStore.Create();
    private static string[] Addresses(IEnumerable<IPAddress> addresses) => addresses.Select(a => a.ToString()).ToArray();

    private static string RunPowerShell(string script)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var p = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) p.ArgumentList.Add(arg);
        using var child = Process.Start(p) ?? throw new InvalidOperationException("無法偵測網路。");
        var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
        if (!child.WaitForExit(7000)) { try { child.Kill(true); } catch { } throw new TimeoutException("網路偵測逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (child.ExitCode != 0) throw new InvalidOperationException("無法偵測網路。");
        return stdout.Result.Trim();
    }

    private static NetworkInterface? ActiveWifi()
    {
        const string script = """
            $ErrorActionPreference='Stop'
            $family='IPv4'
            $routes=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
            if ($routes.Count -eq 0) { $family='IPv6'; $routes=@(Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue) }
            $candidates=@($routes | ForEach-Object {
                $i=Get-NetIPInterface -AddressFamily $family -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
                if ($null -ne $i -and $i.ConnectionState -eq 'Connected') {
                    [PSCustomObject]@{ idx=[int]$_.InterfaceIndex; cost=([int]$_.RouteMetric+[int]$i.InterfaceMetric) }
                }
            } | Sort-Object cost)
            if ($candidates.Count -eq 0 -or ($candidates.Count -gt 1 -and $candidates[0].cost -eq $candidates[1].cost)) { exit 2 }
            $index=$candidates[0].idx
            $adapter=Get-NetAdapter -InterfaceIndex $index -Physical -ErrorAction Stop
            if ($adapter.Status -ne 'Up') { exit 2 }
            Write-Output "$family|$index"
            """;
        int index; string family;
        try
        {
            var parts = RunPowerShell(script).Split('|');
            if (parts.Length != 2 || (parts[0] != "IPv4" && parts[0] != "IPv6") || !int.TryParse(parts[1], out index)) return null;
            family = parts[0];
        }
        catch { return null; }
        try
        {
            var adapters = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && n.OperationalStatus == OperationalStatus.Up && (family == "IPv4" ? n.GetIPProperties().GetIPv4Properties()?.Index : n.GetIPProperties().GetIPv6Properties()?.Index) == index && Guid.TryParse(n.Id, out _)).ToArray();
            if (adapters.Length != 1 || WlanAssociation.GetState(adapters[0].Id) != WlanAssociationState.Connected) return null;
            return adapters[0];
        }
        catch { return null; }
    }

    private OriginalConfigurationSnapshot EnsureBaseline(NetworkInterface wifi)
    {
        var id = Guid.Parse(wifi.Id);
        if (!baseline.Exists())
        {
            if (!DnsPolicyGuard.CanSafelyChange(id, out var reason)) throw new InvalidOperationException(reason);
            var first = OriginalConfiguration.Capture(id);
            var second = OriginalConfiguration.Capture(id);
            IpConfiguration.ValidateSameSettings(first, second);
            try { baseline.SaveFirst(first); }
            catch (IOException) when (baseline.Exists()) { }
        }
        var saved = baseline.Load().Snapshot;
        if (saved.Adapter.InterfaceGuid != id) throw new InvalidOperationException("目前 Wi-Fi 並非首次記錄的網卡，未變更設定。");
        IpConfiguration.EnsureRestorable(saved);
        return saved;
    }

    public Task InitializeAsync() => Task.Run(() =>
    {
        try { var wifi = ActiveWifi(); if (wifi != null) EnsureBaseline(wifi); }
        catch { ActivityLog.Write("無法保存或驗證原始設定；未變更網路。"); }
    });

    private static async Task<string> PublicAddressAsync(string url, AddressFamily family)
    {
        try
        {
            var value = (await Http.GetStringAsync(url)).Trim();
            return IPAddress.TryParse(value, out var ip) && ip.AddressFamily == family ? ip.ToString() : "未知";
        }
        catch { return "未知"; }
    }

    public async Task<UiStatus> GetStatusAsync()
    {
        var wifi = await Task.Run(ActiveWifi);
        var v4 = PublicAddressAsync("https://api.ipify.org", AddressFamily.InterNetwork);
        var v6 = PublicAddressAsync("https://api6.ipify.org", AddressFamily.InterNetworkV6);
        var router = wifi == null ? null : RouterDiscovery.DiscoverAsync(Guid.Parse(wifi.Id));
        var restoreState = "尚未保存原始設定";
        try
        {
            if (!baseline.Exists() && wifi != null) await Task.Run(() => EnsureBaseline(wifi));
            if (baseline.Exists())
            {
                var saved = await Task.Run(() => baseline.Load().Snapshot);
                IpConfiguration.EnsureRestorable(saved);
                restoreState = wifi != null && Guid.Parse(wifi.Id) != saved.Adapter.InterfaceGuid
                    ? "已保存，屬於另一張 Wi-Fi 網卡" : "原始設定已保存";
            }
        }
        catch { restoreState = "原始設定無法保存或驗證"; }
        var dns = "未知"; var details = "無法確認目前使用中的 Wi-Fi 網卡；不會修改任何網卡。";
        if (wifi != null)
        {
            var p = wifi.GetIPProperties();
            dns = p.DnsAddresses.Count == 0 ? "未知" : string.Join("、", Addresses(p.DnsAddresses));
            details = $"介面：{wifi.Name}\r\n狀態：Wi-Fi 已關聯；外網連線狀態未知\r\n公網 IP：系統出口查詢結果，尚未確認屬於此 Wi-Fi\r\n區域網路 IP：{string.Join("、", p.UnicastAddresses.Select(x => $"{x.Address}/{x.PrefixLength}"))}\r\n預設閘道：{string.Join("、", Addresses(p.GatewayAddresses.Select(g => g.Address)))}\r\nDNS：{dns}\r\nIPv4 DHCP：{(p.GetIPv4Properties()?.IsDhcpEnabled == true ? "開啟" : "未開啟或未知")}\r\n{(await router!).ToDisplayText()}";
        }
        return new UiStatus(wifi == null ? "無法確認 Wi-Fi" : "Wi-Fi 已關聯；外網狀態未知", await v4, await v6, dns, details,
            restoreState);
    }

    private static string DescribeDns(DnsSnapshot s)
    {
        static string Describe(DnsFamily f) => f.Automatic ? "自動" : string.Join("、", f.Servers);
        return $"IPv4：{Describe(s.Ipv4)}；IPv6：{Describe(s.Ipv6)}";
    }

    private static string Explain(Exception error, string fallback) => error.Message switch
    {
        "原始 IPv4 混用自動取得與手動設定，無法安全還原。" => error.Message,
        "原始 IPv4 設定過於複雜，無法安全還原。" => error.Message,
        "IPv4 包含未保存的手動位址，無法安全還原。" => error.Message,
        "IPv4 包含未保存的手動預設路由，無法安全還原。" => error.Message,
        "IPv6 包含多個手動位址或閘道，無法安全還原。" => error.Message,
        "IPv6 包含未保存的手動位址，無法安全還原。" => error.Message,
        "IPv6 包含未保存的手動預設路由，無法安全還原。" => error.Message,
        "IPv6 位址或閘道包含介面範圍識別碼，無法安全還原。" => error.Message,
        "原始設定含有額外的持久路由，目前無法確保完整還原。" => error.Message,
        "原始設定含有額外的手動路由，目前無法確保完整還原。" => error.Message,
        "原始設定在讀取期間發生變化，請重新偵測。" => error.Message,
        "手動 IPv6 DNS 含鏈路本機位址或範圍識別碼，無法安全還原。" => error.Message,
        "目前 Wi-Fi 並非首次記錄的網卡，未變更設定。" => error.Message,
        "原始網卡已變更或無法確認身分，未套用設定。" => error.Message,
        _ => fallback
    };

    public async Task<UiResult> ApplyDnsAsync(string mode, string? primary, string? secondary)
    {
        if (!await operation.WaitAsync(0)) return new(false, "另一項操作正在進行，請稍候。");
        var began = false;
        try
        {
            var wifi = await Task.Run(ActiveWifi);
            if (wifi == null) return new(false, "無法確認正在使用的 Wi-Fi 網卡，未修改 DNS。請在設定中重新偵測。");
            var id = Guid.Parse(wifi.Id);
            if (!DnsPolicyGuard.CanSafelyChange(id, out var dnsReason)) return new(false, dnsReason);
            var saved = await Task.Run(() => EnsureBaseline(wifi));
            await Task.Run(() => IpConfiguration.ValidateTarget(saved));
            var before = await Task.Run(() => DnsNative.Read(id));
            began = true;
            var result = await DnsOperations.ApplyAsync(id, mode, primary, secondary, saved.Dns);
            string after;
            try { after = DescribeDns(await Task.Run(() => DnsNative.Read(id))); } catch { after = "未知"; }
            ActivityLog.Write($"DNS 變更：前 {DescribeDns(before)}；後 {after}；{result.Message}");
            return result;
        }
        catch (Exception error)
        {
            var message = began ? "DNS 變更狀態無法確認；請使用「恢復原始設定」。" : Explain(error, "無法安全確認原始設定或 Wi-Fi 網卡身分，未開始 DNS 變更。");
            ActivityLog.Write(message);
            return new(false, message);
        }
        finally { operation.Release(); }
    }

    public async Task<UiResult> RestoreOriginalAsync()
    {
        if (!await operation.WaitAsync(0)) return new(false, "另一項操作正在進行，請稍候。");
        try
        {
            // No Internet, DNS lookup, default route or live WLAN association is required.
            if (!baseline.Exists()) return new(false, "尚未記錄原始設定，無法還原。請先在 Wi-Fi 正常連線時啟動並重新偵測。");
            var saved = await Task.Run(() => baseline.Load().Snapshot);
            await Task.Run(() => IpConfiguration.ValidateTarget(saved));
            var id = saved.Adapter.InterfaceGuid;
            string before;
            try { before = DescribeDns(await Task.Run(() => DnsNative.Read(id))); } catch { before = "未知"; }
            bool ipOk = false, dnsOk = false, adapterEnabled = false;
            var dnsReason = "";
            try { adapterEnabled = await Task.Run(() => IpConfiguration.Restore(saved)); ipOk = true; } catch { }
            try
            {
                if (DnsPolicyGuard.CanSafelyChange(id, out dnsReason))
                { await Task.Run(() => DnsNative.Write(saved.Dns)); dnsOk = true; }
            }
            catch { }
            string after;
            try { after = DescribeDns(await Task.Run(() => DnsNative.Read(id))); } catch { after = "未知"; }
            ActivityLog.Write($"恢復原始設定：IP {(ipOk ? "成功" : "未確認")}；DNS {(dnsOk ? "成功" : "未確認")}；DNS 前 {before}；後 {after}。");
            if (ipOk && dnsOk) return new(true, "已還原並讀回原始 IP 取得方式與 DNS 設定。" + (adapterEnabled ? "原本停用的 Wi-Fi 網卡已重新啟用。" : "") + "電信商不保證重新分配原本的公網 IP。");
            return new(false, $"還原未完全確認：IP {(ipOk ? "已還原" : "未確認")}；DNS {(dnsOk ? "已還原" : "未確認")}。{(ipOk ? "" : "原始 Wi-Fi 網卡可能已重新啟用，請檢查網路狀態。")}{(string.IsNullOrEmpty(dnsReason) ? "請再次嘗試還原。" : dnsReason)} 原本的公網 IP 不保證能取回。");
        }
        catch (Exception error)
        {
            ActivityLog.Write("恢復原始設定未完成：原始資料或網卡身分無法確認。");
            return new(false, Explain(error, "無法確認原始設定或原本的 Wi-Fi 網卡，未開始還原；請確認網卡仍可使用。"));
        }
        finally { operation.Release(); }
    }

    public async Task<UiResult> ApplyAdvancedAsync(string operationName, string? value)
    {
        if (operationName is not ("public-ip" or "dhcp-renew" or "automatic-ip" or "custom-ip" or "wifi-reconnect"))
            return new(false, "不支援此項操作，未變更網路設定。");
        if (!await operation.WaitAsync(0)) return new(false, "另一項操作正在進行，請稍候。");
        var began = false;
        try
        {
            var wifi = await Task.Run(ActiveWifi);
            if (wifi == null) return new(false, "無法確認正在使用的 Wi-Fi 網卡，未變更網路設定。請重新偵測。");
            var original = await Task.Run(() => EnsureBaseline(wifi));
            await Task.Run(() => IpConfiguration.ValidateTarget(original));
            if (operationName != "public-ip")
            {
                static string LocalV4(NetworkInterface adapter) => string.Join("、", adapter.GetIPProperties().UnicastAddresses
                    .Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork).Select(x => x.Address.ToString()));
                var before = LocalV4(wifi);
                began = true;
                var advanced = await AdvancedIpOperations.ApplyAsync(original, operationName, value);
                string after;
                try { after = LocalV4(NetworkInterface.GetAllNetworkInterfaces().Single(x => Guid.TryParse(x.Id, out var g) && g == original.Adapter.InterfaceGuid)); }
                catch { after = "未知"; }
                ActivityLog.Write($"區域網路操作：前 {before}；後 {after}；{advanced.Message}");
                return advanced;
            }
            var found = await RouterDiscovery.DiscoverControlAsync(Guid.Parse(wifi.Id));
            if (found.Target == null)
            {
                ActivityLog.Write("未執行公網 IP 變更：" + found.Explanation);
                return new(false, found.Explanation);
            }
            began = true;
            var result = await WanIpOperations.ChangeAsync(found.Target);
            ActivityLog.Write($"公網 IP 變更：前 {result.Before ?? "未知"}；後 {result.After ?? "未知"}；{result.Message}");
            return new(result.Success, result.Message + $"\r\n變更前：{result.Before ?? "未知"}\r\n變更後：{result.After ?? "未知"}");
        }
        catch (Exception error)
        {
            var message = began ? "網路設定變更狀態無法確認，請檢查網路或使用「恢復原始設定」。" : Explain(error, "無法確認原始設定或網卡資訊，未變更網路設定。");
            ActivityLog.Write(message);
            return new(false, message);
        }
        finally { operation.Release(); }
    }

    public Task<string> GetLogAsync() => Task.FromResult(ActivityLog.Read());

    public static int RunGuard(string transactionId) => RecoveryJournal.Guard(transactionId);
}

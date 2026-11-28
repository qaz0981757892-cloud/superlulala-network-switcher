using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using SuperLulala.UI;

namespace SuperLulala.Backend;

internal sealed record WifiDetectionResult(NetworkInterface? Adapter, string Reason);

public sealed class NetworkSafetyService : IUiBackend
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    private readonly SemaphoreSlim operation = new(1, 1);
    private readonly BaselineStore baseline = BaselineStore.Create();
    private readonly object routerLock = new();
    private Guid routerAdapter;
    private DateTimeOffset routerStarted;
    private Task<RouterDiscoveryResult>? routerTask;
    private static string[] Addresses(IEnumerable<IPAddress> addresses) => addresses.Select(a => a.ToString()).ToArray();

    private static string RunPowerShell(string script)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var p = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) p.ArgumentList.Add(arg);
        using var child = Process.Start(p) ?? throw new InvalidOperationException("無法偵測網路。");
        var stdout = child.StandardOutput.ReadToEndAsync(); var stderr = child.StandardError.ReadToEndAsync();
        if (!child.WaitForExit(15000)) { try { child.Kill(true); } catch { } throw new TimeoutException("網路偵測逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (child.ExitCode != 0) throw new InvalidOperationException("無法偵測網路。");
        return stdout.Result.Trim();
    }

    private static NetworkInterface? ActiveWifi() => DetectActiveWifi().Adapter;

    internal static WifiDetectionResult DetectActiveWifi()
    {
        const string script = """
            $ErrorActionPreference='Stop'
            [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
            try { $physical=@(Get-NetAdapter -IncludeHidden -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { [PSCustomObject]@{ Index=[int]$_.ifIndex; Id=[string]$_.InterfaceGuid } }) }
            catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $physical=@() } else { throw } }
            $candidates=[Collections.Generic.List[object]]::new()
            foreach ($definition in @(@{Family='IPv4'; Prefix='0.0.0.0/0'}, @{Family='IPv6'; Prefix='::/0'})) {
                $family=$definition.Family
                try { $routes=@(Get-NetRoute -AddressFamily $family -DestinationPrefix $definition.Prefix -PolicyStore ActiveStore -ErrorAction Stop) }
                catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { $routes=@() } else { throw } }
                foreach ($route in $routes) {
                    try { $ip=@(Get-NetIPInterface -AddressFamily $family -InterfaceIndex $route.InterfaceIndex -PolicyStore ActiveStore -ErrorAction Stop) }
                    catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { continue } else { throw } }
                    if ($ip.Count -ne 1) { throw 'interface information is ambiguous' }
                    $idx=[int]$route.InterfaceIndex
                    $candidates.Add([PSCustomObject]@{ Family=$family; Index=$idx; Cost=([long]$route.RouteMetric+[long]$ip[0].InterfaceMetric); Connected=($ip[0].ConnectionState -eq 'Connected'); Physical=($physical.Index -contains $idx) })
                }
            }
            $observation=[PSCustomObject]@{ Candidates=@($candidates.ToArray()); PhysicalAdapters=@($physical) }
            ConvertTo-Json -InputObject $observation -Compress -Depth 4
            """;
        WifiRouteObservation observation;
        try
        {
            var json = RunPowerShell(script);
            observation = WifiRouteSelector.ObserveJson(json);
        }
        catch (TimeoutException) { return new(null, "讀取 Windows 網路資訊逾時，請重新偵測。"); }
        catch { return new(null, "無法讀取 Windows 網路資訊，請重新偵測。"); }
        var selected = observation.Route;
        if (selected.Kind == WifiRouteSelectionKind.NoRoute) return DetectOnlyConnectedWifi(selected, observation.PhysicalAdapters);
        if (selected.Kind == WifiRouteSelectionKind.Ambiguous) return new(null, "多張網卡的主要路由優先順序相同，無法安全確認目前使用的 Wi-Fi。");
        if (selected.Kind != WifiRouteSelectionKind.Selected) return new(null, "Windows 網路路由資訊不完整，無法確認目前使用的 Wi-Fi。");
        if (!selected.Physical) return new(null, "主要網路路由並非可確認的實體 Wi-Fi，未變更網路設定。");
        try
        {
            var physical = observation.PhysicalAdapters.SingleOrDefault(a => a.Index == selected.Index);
            if (physical == null || !IndexMatchesGuid(physical.Index, physical.Id))
                return new(null, "無法確認主要路由的網卡識別資料，未變更網路設定。");
            var adapter = WifiRouteSelector.FindRouteAdapter(NetworkInterface.GetAllNetworkInterfaces(), physical.Id);
            if (adapter == null) return new(null, "主要網路路由並非可確認的實體 Wi-Fi，未變更網路設定。");
            if (WlanAssociation.GetState(physical.Id) != WlanAssociationState.Connected)
                return new(null, "無法確認 Wi-Fi 已關聯；請確認無線連線並重新偵測。");
            return new(adapter, "已辨識 Wi-Fi 網卡。");
        }
        catch { return new(null, "無法讀取 Wi-Fi 網卡狀態，請重新偵測。"); }
    }

    // A broken DHCP lease can remove all default routes while Wi-Fi remains
    // associated. In that case only a uniquely identified physical WLAN may be
    // used; any unknown or additional associated WLAN is treated as ambiguous.
    private static WifiDetectionResult DetectOnlyConnectedWifi(WifiRouteSelection routes, IReadOnlyCollection<WifiPhysicalAdapter> physicalAdapters)
    {
        try
        {
            var physicalIds = physicalAdapters.Select(x => x.Id).ToHashSet();
            var adapters = WifiRouteSelector.FindPhysicalWifiAdapters(NetworkInterface.GetAllNetworkInterfaces(), physicalIds);
            var candidates = new List<OfflineWifiCandidate>();
            foreach (var adapter in adapters)
            {
                if (!Guid.TryParse(adapter.Id, out var id) || id == Guid.Empty)
                    return new(null, "無法確認已啟用無線網卡的識別資料。");
                var physical = physicalAdapters.SingleOrDefault(x => x.Id == id);
                if (physical == null || !IndexMatchesGuid(physical.Index, id))
                    return new(null, "無法確認已啟用無線網卡的介面索引。");
                candidates.Add(new(id, true, true, true, WlanAssociation.GetState(id)));
            }
            var result = WifiRouteSelector.SelectOffline(routes, candidates);
            if (result.Kind == OfflineWifiSelectionKind.Unknown)
                return new(null, "沒有可用的預設路由，且無法確認所有實體 Wi-Fi 的關聯狀態。");
            if (result.Kind == OfflineWifiSelectionKind.Ambiguous)
                return new(null, "沒有可用的預設路由，且多張實體 Wi-Fi 已關聯，無法安全選擇網卡。");
            if (result.Kind != OfflineWifiSelectionKind.Selected)
                return new(null, "沒有可用的預設路由，也沒有可確認已關聯的實體 Wi-Fi 網卡。");
            var match = adapters.Single(x => Guid.TryParse(x.Id, out var id) && id == result.Id);
            return new(match, "已辨識唯一已關聯的實體 Wi-Fi；目前沒有可用的預設路由。");
        }
        catch { return new(null, "沒有可用的預設路由，且無法讀取 Wi-Fi 網卡狀態。"); }
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint ConvertInterfaceIndexToLuid(uint index, out ulong luid);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint ConvertInterfaceLuidToGuid(in ulong luid, out Guid guid);
    private static bool IndexMatchesGuid(int index, Guid guid) => OperatingSystem.IsWindows() && index > 0 && guid != Guid.Empty &&
        ConvertInterfaceIndexToLuid((uint)index, out var luid) == 0 && ConvertInterfaceLuidToGuid(in luid, out var actual) == 0 && actual == guid;

    // The stage text and the exception whitelist are fixed by this program.
    // Never include a Windows exception, adapter name or network address here.
    private sealed class BaselineStageException(string safeMessage) : Exception(safeMessage);

    internal static T BaselineStep<T>(Func<T> action, string safeFallback)
    {
        try { return action(); }
        catch (BaselineStageException) { throw; }
        catch (Exception error) { throw new BaselineStageException(Explain(error, safeFallback)); }
    }

    private BaselineEnvelope ReadBaseline()
    {
        var saved = BaselineStep(() => baseline.Load(),
            "無法讀取或驗證已保存的原始設定，未變更網路。");
        return saved;
    }

    internal static bool CanRestoreIp(BaselineEnvelope saved, out string reason)
    {
        try { IpConfiguration.EnsureRestorable(saved.Snapshot); }
        catch (Exception error)
        {
            reason = Explain(error, "原始 IP 設定無法確認可完整還原。");
            return false;
        }
        if (saved.IpRestoreVerified != true)
        {
            reason = "首次保存時未能確認 IP 設定一致且可完整還原。";
            return false;
        }
        reason = "";
        return true;
    }

    internal static bool VerifyCapturesForIp(OriginalConfigurationSnapshot first, OriginalConfigurationSnapshot second)
    {
        // A mismatch of identity or DNS must prevent *any* baseline creation.
        IpConfiguration.ValidateSameIdentityAndDns(first, second);
        try { IpConfiguration.ValidateSameSettings(first, second); return true; }
        catch (Exception) { return false; }
    }

    private BaselineEnvelope EnsureBaseline(NetworkInterface wifi)
    {
        var id = Guid.Parse(wifi.Id);
        if (!baseline.Exists())
        {
            BaselineStep(() => { if (!DnsPolicyGuard.CanSafelyChange(id, out var reason)) throw new InvalidOperationException(reason); return true; },
                "無法確認此網卡的 DNS 進階設定，為避免無法還原，未修改 DNS。");
            var first = BaselineStep(() => OriginalConfiguration.Capture(id),
                "讀取目前網路設定失敗，無法保存原始設定；未變更網路。");
            var second = BaselineStep(() => OriginalConfiguration.Capture(id),
                "再次讀取目前網路設定失敗，無法確認原始設定；未變更網路。");
            var verifiedIp = BaselineStep(() => VerifyCapturesForIp(first, second),
                "無法確認原始網卡身分或 DNS 設定一致，未變更網路。");
            BaselineStep(() =>
            {
                try { baseline.SaveFirst(first, verifiedIp); }
                catch (IOException) when (baseline.Exists()) { }
                return true;
            }, "無法保存原始設定，請檢查本機儲存空間及權限；未變更網路。");
        }
        var saved = ReadBaseline();
        if (saved.Snapshot.Adapter.InterfaceGuid != id) throw new InvalidOperationException("目前 Wi-Fi 並非首次記錄的網卡，未變更設定。");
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
        var v4 = PublicAddressAsync("https://api.ipify.org", AddressFamily.InterNetwork);
        var v6 = PublicAddressAsync("https://api6.ipify.org", AddressFamily.InterNetworkV6);
        var detection = await Task.Run(DetectActiveWifi);
        var wifi = detection.Adapter;
        var router = wifi == null ? null : CachedRouterDiscovery(Guid.Parse(wifi.Id));
        var restoreState = "尚未保存原始設定";
        var baselineDetail = "";
        try
        {
            if (!baseline.Exists() && wifi != null) await Task.Run(() => EnsureBaseline(wifi));
            if (baseline.Exists())
            {
                var saved = await Task.Run(ReadBaseline);
                restoreState = wifi != null && Guid.Parse(wifi.Id) != saved.Snapshot.Adapter.InterfaceGuid
                    ? "已保存，屬於另一張 Wi-Fi 網卡" : "原始設定已保存";
                if (!CanRestoreIp(saved, out var ipReason))
                {
                    if (wifi == null || Guid.Parse(wifi.Id) == saved.Snapshot.Adapter.InterfaceGuid)
                        restoreState = "原始 DNS 已保存；IP 還原受限制";
                    baselineDetail = ipReason + " DNS 可在安全檢查通過後單獨還原；IP 設定不會因此變更。";
                }
            }
        }
        catch (Exception error) { restoreState = "原始設定無法保存或驗證"; baselineDetail = Explain(error, "無法完整讀取或驗證原始網路設定，暫停會修改 IP 或 DNS 的操作。"); }
        var dns = "未知"; var details = detection.Reason + " 不會修改任何網卡。";
        if (wifi != null)
        {
            var adapterName = "未知"; var localIp = "未知"; var gateways = "未知"; var dhcp = "未知";
            try { adapterName = wifi.Name; } catch { }
            try
            {
                var p = wifi.GetIPProperties();
                try { if (p.DnsAddresses.Count > 0) dns = string.Join("、", Addresses(p.DnsAddresses)); } catch { }
                try { var ips = p.UnicastAddresses.Select(x => $"{x.Address}/{x.PrefixLength}").ToArray(); if (ips.Length > 0) localIp = string.Join("、", ips); } catch { }
                try { var items = Addresses(p.GatewayAddresses.Select(g => g.Address)); if (items.Length > 0) gateways = string.Join("、", items); } catch { }
                try
                {
                    if (wifi.Supports(NetworkInterfaceComponent.IPv4) && p.GetIPv4Properties() is { } v4properties)
                        dhcp = v4properties.IsDhcpEnabled ? "開啟" : "未開啟";
                }
                catch { }
            }
            catch { }
            var routerDetails = router!.IsCompletedSuccessfully ? router.Result.ToDisplayText() : "路由器資訊偵測中；請稍後重新偵測網路。";
            details = $"介面：{adapterName}\r\n狀態：Wi-Fi 已關聯；外網連線狀態未知\r\n公網 IP：系統出口查詢結果，尚未確認屬於此 Wi-Fi\r\n區域網路 IP：{localIp}\r\n預設閘道：{gateways}\r\nDNS：{dns}\r\nIPv4 DHCP：{dhcp}\r\n{routerDetails}";
        }
        if (!string.IsNullOrEmpty(baselineDetail)) details += "\r\n原始設定：" + baselineDetail;
        return new UiStatus(wifi == null ? "無法確認 Wi-Fi" : "Wi-Fi 已關聯；外網狀態未知", await v4, await v6, dns, details,
            restoreState);
    }

    private Task<RouterDiscoveryResult> CachedRouterDiscovery(Guid id)
    {
        lock (routerLock)
        {
            if (routerTask == null || routerAdapter != id || DateTimeOffset.UtcNow - routerStarted > TimeSpan.FromMinutes(1))
            {
                routerAdapter = id;
                routerStarted = DateTimeOffset.UtcNow;
                routerTask = RouterDiscovery.DiscoverAsync(id);
            }
            return routerTask;
        }
    }

    private static string DescribeDns(DnsSnapshot s)
    {
        static string Describe(DnsFamily f) => f.Automatic ? "自動" : string.Join("、", f.Servers);
        return $"IPv4：{Describe(s.Ipv4)}；IPv6：{Describe(s.Ipv6)}";
    }

    internal static string Explain(Exception error, string fallback) => error switch
    {
        BaselineStageException stage => stage.Message,
        _ => ExplainKnown(error, fallback)
    };

    private static string ExplainKnown(Exception error, string fallback) => error.Message switch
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
        "原始設定含有額外路由，目前無法確保完整還原。" => error.Message,
        "原始設定在讀取期間發生變化，請重新偵測。" => error.Message,
        "手動 IPv6 DNS 含鏈路本機位址或範圍識別碼，無法安全還原。" => error.Message,
        "目前 Wi-Fi 並非首次記錄的網卡，未變更設定。" => error.Message,
        "原始網卡已變更或無法確認身分，未套用設定。" => error.Message,
        "無法辨識 IPv4 介面。" => "無法讀取此 Wi-Fi 的 IPv4 設定，未變更網路。",
        "無法辨識 IPv6 介面。" => "無法讀取此 Wi-Fi 的 IPv6 設定，為確保能還原而未變更網路。",
        "此網卡使用加密 DNS 或設定檔專屬 DNS；目前無法完整保存並還原這些設定，因此未修改 DNS。" => error.Message,
        "此網卡的目前 DNS 具有加密 DNS 相關設定；目前無法完整保存並還原這些設定，因此未修改 DNS。" => error.Message,
        "無法確認此網卡的 DNS 進階設定，為避免無法還原，未修改 DNS。" => error.Message,
        "上層資料夾的擁有者不安全。" => "原始設定資料夾的上層擁有者無法通過安全檢查，未變更網路。",
        "上層資料夾的存取權限不安全。" => "原始設定資料夾的上層存取權限無法通過安全檢查，未變更網路。",
        "原始設定的擁有者或權限不安全。" => "原始設定資料的擁有者或權限無法通過安全檢查，未變更網路。",
        "原始設定的存取權限不安全。" => "原始設定資料的存取權限無法通過安全檢查，未變更網路。",
        "資料夾路徑的安全性無法確認。" => "無法確認原始設定資料夾路徑的安全性，未變更網路。",
        "資料夾的安全性無法確認。" => "無法確認原始設定資料夾的安全性，未變更網路。",
        "原始設定檔案的安全性無法確認。" => "無法確認原始設定檔案的安全性，未變更網路。",
        "原始 IPv4 位址格式不受支援。" => "原始 IPv4 位址設定不受支援，無法確認可安全還原。",
        "原始 IPv4 閘道格式不受支援。" => "原始 IPv4 閘道設定不受支援，無法確認可安全還原。",
        "原始 IPv6 取得方式無法確認。" => "無法確認原始 IPv6 取得方式，未變更網路。",
        "IPv6 手動位址設定不受支援。" => "原始 IPv6 手動位址設定不受支援，無法確認可安全還原。",
        "IPv6 手動閘道設定不受支援。" => "原始 IPv6 手動閘道設定不受支援，無法確認可安全還原。",
        "讀取網路設定逾時。" => "讀取原始網路設定逾時，未變更網路；請重新偵測。",
        _ => fallback
    };

    public async Task<UiResult> ApplyDnsAsync(string mode, string? primary, string? secondary)
    {
        if (!await operation.WaitAsync(0)) return new(false, "另一項操作正在進行，請稍候。");
        var began = false;
        try
        {
            var detection = await Task.Run(DetectActiveWifi);
            var wifi = detection.Adapter;
            if (wifi == null) return new(false, detection.Reason + " 未修改 DNS，請在設定中重新偵測。");
            var id = Guid.Parse(wifi.Id);
            if (!DnsPolicyGuard.CanSafelyChange(id, out var dnsReason)) return new(false, dnsReason);
            var saved = await Task.Run(() => EnsureBaseline(wifi));
            await Task.Run(() => IpConfiguration.ValidateAdapterIdentity(saved.Snapshot));
            var before = await Task.Run(() => DnsNative.Read(id));
            began = true;
            var result = await DnsOperations.ApplyAsync(id, mode, primary, secondary, saved.Snapshot.Dns);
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
            var envelope = await Task.Run(ReadBaseline);
            var saved = envelope.Snapshot;
            await Task.Run(() => IpConfiguration.ValidateAdapterIdentity(saved));
            var id = saved.Adapter.InterfaceGuid;
            string before;
            try { before = DescribeDns(await Task.Run(() => DnsNative.Read(id))); } catch { before = "未知"; }
            var ipAllowed = CanRestoreIp(envelope, out var ipReason);
            var dnsReason = "";
            var (ipOk, dnsOk, adapterEnabled) = await RestoreSelectedAsync(ipAllowed,
                () => Task.Run(() => IpConfiguration.Restore(saved)),
                () => Task.Run(() =>
                {
                    IpConfiguration.ValidateAdapterIdentity(saved);
                    if (!DnsPolicyGuard.CanSafelyChange(id, out dnsReason)) return false;
                    DnsNative.Write(saved.Dns);
                    return true;
                }));
            string after;
            try { after = DescribeDns(await Task.Run(() => DnsNative.Read(id))); } catch { after = "未知"; }
            ActivityLog.Write($"恢復原始設定：IP {(ipOk ? "成功" : "未確認")}；DNS {(dnsOk ? "成功" : "未確認")}；DNS 前 {before}；後 {after}。");
            if (ipOk && dnsOk) return new(true, "已還原並讀回原始 IP 取得方式與 DNS 設定。" + (adapterEnabled ? "原本停用的 Wi-Fi 網卡已重新啟用。" : "") + "電信商不保證重新分配原本的公網 IP。");
            if (!ipAllowed)
                return new(false, $"{(dnsOk ? "已還原原始 DNS。" : "DNS 尚未確認還原。") }IP 設定未還原，以免影響現有路由。{ipReason}{(string.IsNullOrEmpty(dnsReason) ? "" : dnsReason)} 原本的公網 IP 不保證能取回。");
            return new(false, $"還原未完全確認：IP {(ipOk ? "已還原" : "未確認")}；DNS {(dnsOk ? "已還原" : "未確認")}。{(ipOk ? "" : "原始 Wi-Fi 網卡可能已重新啟用，請檢查網路狀態。")}{(string.IsNullOrEmpty(dnsReason) ? "請再次嘗試還原。" : dnsReason)} 原本的公網 IP 不保證能取回。");
        }
        catch (Exception error)
        {
            ActivityLog.Write("恢復原始設定未完成：原始資料或網卡身分無法確認。");
            return new(false, Explain(error, "無法確認原始設定或原本的 Wi-Fi 網卡，未開始還原；請確認網卡仍可使用。"));
        }
        finally { operation.Release(); }
    }

    // Separately testable orchestration; no network action is performed here.
    internal static async Task<(bool IpOk, bool DnsOk, bool AdapterEnabled)> RestoreSelectedAsync(
        bool allowIp, Func<Task<bool>> restoreIp, Func<Task<bool>> restoreDns)
    {
        var ipOk = false; var dnsOk = false; var adapterEnabled = false;
        if (allowIp) { try { adapterEnabled = await restoreIp(); ipOk = true; } catch { } }
        try { dnsOk = await restoreDns(); } catch { }
        return (ipOk, dnsOk, adapterEnabled);
    }

    public async Task<UiResult> ApplyAdvancedAsync(string operationName, string? value)
    {
        if (operationName is not ("public-ip" or "dhcp-renew" or "automatic-ip" or "custom-ip" or "wifi-reconnect"))
            return new(false, "不支援此項操作，未變更網路設定。");
        if (!await operation.WaitAsync(0)) return new(false, "另一項操作正在進行，請稍候。");
        var began = false;
        try
        {
            var detection = await Task.Run(DetectActiveWifi);
            var wifi = detection.Adapter;
            if (wifi == null) return new(false, detection.Reason + " 未變更網路設定，請重新偵測。");
            if (operationName == "wifi-reconnect")
            {
                var reconnect = await WifiReconnect.RunAsync(Guid.Parse(wifi.Id));
                ActivityLog.Write("Wi-Fi 重新連線：" + reconnect.Message);
                return reconnect;
            }
            if (operationName != "public-ip")
            {
                var envelope = await Task.Run(() => EnsureBaseline(wifi));
                var original = envelope.Snapshot;
                if (operationName == "dhcp-renew")
                    await Task.Run(() => IpConfiguration.ValidateAdapterIdentity(original));
                else
                {
                    if (!CanRestoreIp(envelope, out var reason)) return new(false, reason + " 未變更 IP 設定。");
                    await Task.Run(() => IpConfiguration.ValidateTarget(original));
                }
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

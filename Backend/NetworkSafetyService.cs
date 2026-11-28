using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using SuperLulala.UI;

namespace SuperLulala.Backend;

// The transaction and full-configuration recovery have not passed acceptance.
// All modifying entry points stay fail-closed until they have done so.
public sealed class NetworkSafetyService : IUiBackend
{
    private static readonly bool RecoveryValidated = false;
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(5) };
    // Preliminary diagnostics are deliberately kept separate from the future
    // complete, schema-validated first-run recovery snapshot.
    private readonly string originalPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SuperLulalaNetworkSwitcher", "preliminary-observation.json");
    private static string[] Addresses(IEnumerable<IPAddress> addresses) => addresses.Select(a => a.ToString()).ToArray();

    private sealed record Original(Guid AdapterId, string AdapterDescription, string[] Addresses, string[] Gateways,
        string[] EffectiveDns, bool? DhcpV4, DnsSnapshot Dns, DateTimeOffset RecordedAt);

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
            $candidates=@(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | ForEach-Object {
                $i=Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
                if ($null -ne $i -and $i.ConnectionState -eq 'Connected') {
                    [PSCustomObject]@{ idx=[int]$_.InterfaceIndex; cost=([int]$_.RouteMetric+[int]$i.InterfaceMetric) }
                }
            } | Sort-Object cost)
            if ($candidates.Count -eq 0 -or ($candidates.Count -gt 1 -and $candidates[0].cost -eq $candidates[1].cost)) { exit 2 }
            $index=$candidates[0].idx
            $adapter=Get-NetAdapter -InterfaceIndex $index -Physical -ErrorAction Stop
            if ($adapter.Status -ne 'Up') { exit 2 }
            Write-Output $index
            """;
        int index;
        try { if (!int.TryParse(RunPowerShell(script), out index)) return null; }
        catch { return null; }
        var adapters = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && n.OperationalStatus == OperationalStatus.Up && n.GetIPProperties().GetIPv4Properties()?.Index == index && Guid.TryParse(n.Id, out _)).ToArray();
        if (adapters.Length != 1 || WlanAssociation.GetState(adapters[0].Id) != WlanAssociationState.Connected) return null;
        return adapters[0];
    }

    private void SaveOriginalIfPossible()
    {
        if (File.Exists(originalPath)) return;
        var adapter = ActiveWifi();
        if (adapter == null) return;
        var id = Guid.Parse(adapter.Id);
        var p = adapter.GetIPProperties();
        var data = new Original(id, adapter.Description,
            p.UnicastAddresses.Select(a => $"{a.Address}/{a.PrefixLength}").ToArray(),
            Addresses(p.GatewayAddresses.Select(g => g.Address)), Addresses(p.DnsAddresses),
            p.GetIPv4Properties()?.IsDhcpEnabled, DnsNative.Read(id), DateTimeOffset.Now);
        Directory.CreateDirectory(Path.GetDirectoryName(originalPath)!);
        try
        {
            using var stream = new FileStream(originalPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough);
            JsonSerializer.Serialize(stream, data); stream.Flush(true);
        }
        catch (IOException) when (File.Exists(originalPath)) { }
    }

    public Task InitializeAsync() => Task.Run(() => { try { SaveOriginalIfPossible(); } catch { } });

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
        var dns = "未知"; var details = "無法確認目前使用中的 Wi-Fi 網卡；不會修改任何網卡。";
        if (wifi != null)
        {
            var p = wifi.GetIPProperties();
            dns = p.DnsAddresses.Count == 0 ? "未知" : string.Join("、", Addresses(p.DnsAddresses));
            details = $"介面：{wifi.Name}\r\n狀態：Wi-Fi 已關聯；外網連線狀態未知\r\n公網 IP：系統出口查詢結果，尚未確認屬於此 Wi-Fi\r\n區域網路 IP：{string.Join("、", p.UnicastAddresses.Select(x => $"{x.Address}/{x.PrefixLength}"))}\r\n預設閘道：{string.Join("、", Addresses(p.GatewayAddresses.Select(g => g.Address)))}\r\nDNS：{dns}\r\nIPv4 DHCP：{(p.GetIPv4Properties()?.IsDhcpEnabled == true ? "開啟" : "未開啟或未知")}\r\n路由器品牌、型號及 WAN 類型：未知";
        }
        return new UiStatus(wifi == null ? "無法確認 Wi-Fi" : "Wi-Fi 已關聯；外網狀態未知", await v4, await v6, dns, details,
            "自動還原尚未通過驗證，已停用網路修改");
    }

    public Task<UiResult> ApplyDnsAsync(string mode, string? primary, string? secondary)
    {
        // Never bypass this gate solely because code compiles. The recovery
        // transaction and its privileged scheduled copy still require validation.
        if (!RecoveryValidated) return Task.FromResult(new UiResult(false, "安全保護尚未完成實機驗證，因此目前不會修改 DNS。"));
        return Task.FromResult(new UiResult(false, "此功能尚未完成安全整合。"));
    }

    public Task<UiResult> RestoreOriginalAsync() => Task.FromResult(new UiResult(false,
        "完整原始 IP、DHCP、閘道及 DNS 還原尚未完成安全驗證，目前不會變更設定。原本的公網 IP 也無法保證由電信商重新分配。"));

    public Task<UiResult> ApplyAdvancedAsync(string operation, string? value) => Task.FromResult(new UiResult(false,
        operation == "public-ip" ? "無法確認設備是否支援或是否具有管理權限，因此未執行公網 IP 變更。" : "此功能尚未完成安全驗證，目前不會變更設定。"));

    public Task<string> GetLogAsync() => Task.FromResult("目前沒有已完成的網路變更。安全保護尚未通過完整驗證。");

    public static int RunGuard(string transactionId) => RecoveryJournal.Guard(transactionId);
}

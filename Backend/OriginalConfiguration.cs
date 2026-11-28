using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Text;
using System.Text.Json;

namespace SuperLulala.Backend;

// An observation, not a recovery transaction or a verified backup. Windows has
// active and persistent configuration stores; dynamic addresses and routes must
// never be replayed as static settings. Collection is not an atomic OS snapshot.
// No method in this file changes networking or declares restoration supported.
internal sealed record OriginalAdapterIdentity(Guid InterfaceGuid, string Name,
    string Description, string PnpDeviceId, string MacAddress, bool HardwareInterface,
    uint Ipv4Index, uint Ipv6Index);

internal sealed record OriginalIpInterface(string Store, string Family, uint Index,
    string Dhcp, string RouterDiscovery, string AutomaticMetric, uint InterfaceMetric,
    string ConnectionState, string ManagedAddressConfiguration,
    string OtherStatefulConfiguration, string IgnoreDefaultRoutes);

internal sealed record OriginalIpAddress(string Store, string Family, uint Index,
    string Address, byte PrefixLength, string PrefixOrigin, string SuffixOrigin,
    string AddressState, bool SkipAsSource, long ValidLifetimeTicks,
    long PreferredLifetimeTicks);

internal sealed record OriginalRoute(string Store, string Family, uint Index,
    string DestinationPrefix, string NextHop, uint RouteMetric, string Protocol,
    string Publish, string State, long ValidLifetimeTicks, long PreferredLifetimeTicks);

internal sealed record OriginalConfigurationSnapshot(int SchemaVersion,
    DateTimeOffset CapturedAt, OriginalAdapterIdentity Adapter,
    OriginalIpInterface[] Interfaces, OriginalIpAddress[] Addresses,
    OriginalRoute[] Routes, DnsSnapshot Dns, string[] UnverifiedAreas);

internal sealed record OriginalRestorationAssessment(bool CanRestore, string[] Reasons);

internal static class OriginalConfiguration
{
    private sealed record Collected(OriginalAdapterIdentity Adapter,
        OriginalIpInterface[] Interfaces, OriginalIpAddress[] Addresses,
        OriginalRoute[] Routes);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 32
    };

    // Only captures one explicitly identified physical Wi-Fi card. Returned data
    // contains sensitive local addresses/identifiers: keep it out of logs, Git,
    // releases and telemetry. Persistent storage and tamper resistance are not
    // implemented here, so callers must not call this a first-run backup.
    internal static OriginalConfigurationSnapshot Capture(Guid adapterId)
    {
        if (!OperatingSystem.IsWindows() || adapterId == Guid.Empty)
            throw new InvalidOperationException("無法辨識指定的 Windows Wi-Fi 網卡。");
        var nic = FindWifi(adapterId);
        var props = nic.GetIPProperties();
        var i4 = props.GetIPv4Properties()?.Index ?? throw new InvalidOperationException("無法辨識 IPv4 介面。");
        var i6 = props.GetIPv6Properties()?.Index ?? throw new InvalidOperationException("無法辨識 IPv6 介面。");
        if (i4 <= 0 || i6 <= 0) throw new InvalidOperationException("無法確認網卡索引。");

        var dnsBefore = DnsNative.Read(adapterId);
        var id = adapterId.ToString("D");
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
            $target = [Guid]'{{id}}'
            $v4 = [uint32]{{i4}}
            $v6 = [uint32]{{i6}}
            $found = @(Get-NetAdapter -IncludeHidden | Where-Object { [Guid]$_.InterfaceGuid -eq $target })
            if ($found.Count -ne 1 -or -not $found[0].HardwareInterface) { throw 'adapter identity unavailable' }
            $a = $found[0]
            $interfaces = @(); $addresses = @(); $routes = @()
            foreach ($store in @('ActiveStore', 'PersistentStore')) {
                foreach ($x in @(Get-NetIPInterface -PolicyStore $store)) {
                    if (("$($x.AddressFamily)" -eq 'IPv4' -and $x.InterfaceIndex -eq $v4) -or
                        ("$($x.AddressFamily)" -eq 'IPv6' -and $x.InterfaceIndex -eq $v6)) {
                        $interfaces += [PSCustomObject]@{ Store=$store; Family="$($x.AddressFamily)"; Index=[uint32]$x.InterfaceIndex;
                            Dhcp="$($x.Dhcp)"; RouterDiscovery="$($x.RouterDiscovery)"; AutomaticMetric="$($x.AutomaticMetric)";
                            InterfaceMetric=[uint32]$x.InterfaceMetric; ConnectionState="$($x.ConnectionState)";
                            ManagedAddressConfiguration="$($x.ManagedAddressConfiguration)"; OtherStatefulConfiguration="$($x.OtherStatefulConfiguration)";
                            IgnoreDefaultRoutes="$($x.IgnoreDefaultRoutes)" }
                    }
                }
                foreach ($x in @(Get-NetIPAddress -PolicyStore $store)) {
                    if (("$($x.AddressFamily)" -eq 'IPv4' -and $x.InterfaceIndex -eq $v4) -or
                        ("$($x.AddressFamily)" -eq 'IPv6' -and $x.InterfaceIndex -eq $v6)) {
                        $addresses += [PSCustomObject]@{ Store=$store; Family="$($x.AddressFamily)"; Index=[uint32]$x.InterfaceIndex;
                            Address="$($x.IPAddress)"; PrefixLength=[byte]$x.PrefixLength; PrefixOrigin="$($x.PrefixOrigin)";
                            SuffixOrigin="$($x.SuffixOrigin)"; AddressState="$($x.AddressState)"; SkipAsSource=[bool]$x.SkipAsSource;
                            ValidLifetimeTicks=[long]$x.ValidLifetime.Ticks; PreferredLifetimeTicks=[long]$x.PreferredLifetime.Ticks }
                    }
                }
                foreach ($x in @(Get-NetRoute -PolicyStore $store)) {
                    if (("$($x.AddressFamily)" -eq 'IPv4' -and $x.InterfaceIndex -eq $v4) -or
                        ("$($x.AddressFamily)" -eq 'IPv6' -and $x.InterfaceIndex -eq $v6)) {
                        $routes += [PSCustomObject]@{ Store=$store; Family="$($x.AddressFamily)"; Index=[uint32]$x.InterfaceIndex;
                            DestinationPrefix="$($x.DestinationPrefix)"; NextHop="$($x.NextHop)"; RouteMetric=[uint32]$x.RouteMetric;
                            Protocol="$($x.Protocol)"; Publish="$($x.Publish)"; State="$($x.State)";
                            ValidLifetimeTicks=[long]$x.ValidLifetime.Ticks; PreferredLifetimeTicks=[long]$x.PreferredLifetime.Ticks }
                    }
                }
            }
            [PSCustomObject]@{ Adapter=[PSCustomObject]@{ InterfaceGuid="$target"; Name="$($a.Name)";
                Description="$($a.InterfaceDescription)"; PnpDeviceId="$($a.PnPDeviceID)"; MacAddress="$($a.MacAddress)";
                HardwareInterface=[bool]$a.HardwareInterface; Ipv4Index=$v4; Ipv6Index=$v6 };
                Interfaces=@($interfaces); Addresses=@($addresses); Routes=@($routes) } | ConvertTo-Json -Depth 7 -Compress
            """;
        var collected = JsonSerializer.Deserialize<Collected>(RunReadOnlyPowerShell(script), JsonOptions)
            ?? throw new InvalidOperationException("無法讀取網路設定資料。");
        if (collected.Adapter is null || collected.Adapter.InterfaceGuid != adapterId ||
            !collected.Adapter.HardwareInterface || string.IsNullOrWhiteSpace(collected.Adapter.PnpDeviceId) ||
            collected.Interfaces is null || collected.Addresses is null || collected.Routes is null ||
            collected.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.Index == (uint)i4) != 1 ||
            collected.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.Index == (uint)i6) != 1)
            throw new InvalidOperationException("網卡身分或 IP 設定資料不完整。");

        var after = FindWifi(adapterId).GetIPProperties();
        if (after.GetIPv4Properties()?.Index != i4 || after.GetIPv6Properties()?.Index != i6 ||
            !EqualDns(dnsBefore, DnsNative.Read(adapterId)))
            throw new InvalidOperationException("讀取時網卡或 DNS 設定發生變化，請重試。");

        return new OriginalConfigurationSnapshot(1, DateTimeOffset.UtcNow, collected.Adapter,
            collected.Interfaces, collected.Addresses, collected.Routes, dnsBefore,
            ["IP／路由與 DNS 非原子讀取，尚未證明可完整重建。",
             "DNS 原則、介面加密 DNS、介面額外 DNS 參數尚未完整保存。",
             "尚未實作安全持久保存、離線完整還原與保護程序整合。"]);
    }

    // The project currently lacks a verified full IP/DNS restoration engine,
    // so even a successfully collected observation cannot authorize a change.
    internal static OriginalRestorationAssessment AssessRestorability(OriginalConfigurationSnapshot? snapshot)
    {
        if (snapshot is null) return new(false, ["沒有完整、可驗證的原始設定。"]);
        if (snapshot.SchemaVersion != 1 || snapshot.Adapter is null || snapshot.Adapter.InterfaceGuid == Guid.Empty)
            return new(false, ["原始設定格式或網卡身分無法確認。"]);
        return new(false, ["完整還原與本機保護尚未完成實機驗證，不能安全修改網路。"]);
    }

    private static NetworkInterface FindWifi(Guid id)
    {
        var matches = NetworkInterface.GetAllNetworkInterfaces().Where(n =>
            n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 &&
            Guid.TryParse(n.Id, out var guid) && guid == id).ToArray();
        return matches.Length == 1 ? matches[0] : throw new InvalidOperationException("找不到指定的 Wi-Fi 網卡。");
    }

    private static bool EqualDns(DnsSnapshot a, DnsSnapshot b) => a.AdapterId == b.AdapterId &&
        EqualFamily(a.Ipv4, b.Ipv4) && EqualFamily(a.Ipv6, b.Ipv6);

    private static bool EqualFamily(DnsFamily a, DnsFamily b) => a.Automatic == b.Automatic &&
        a.Servers.SequenceEqual(b.Servers, StringComparer.OrdinalIgnoreCase);

    private static string RunReadOnlyPowerShell(string script)
    {
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8, StandardErrorEncoding = Encoding.UTF8 };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand",
            Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("無法讀取網路設定。");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15000))
        {
            try { process.Kill(true); } catch { }
            throw new TimeoutException("讀取網路設定逾時。");
        }
        Task.WaitAll(stdout, stderr);
        if (process.ExitCode != 0 || stdout.Result.Length > 2_000_000)
            throw new InvalidOperationException("無法完整讀取網路設定。");
        return stdout.Result;
    }
}

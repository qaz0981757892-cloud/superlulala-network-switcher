using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;

namespace SuperLulala.Backend;

// This component restores only settings it can unambiguously represent. It never
// disables IPv6 or converts DHCP, SLAAC or temporary addresses into static ones.
internal static class IpConfiguration
{
    private sealed record V4Plan(bool Automatic, string? Address, byte Prefix, string? Gateway, uint Metric);
    private sealed record V6Plan(string Dhcp, string RouterDiscovery, string? Address, byte Prefix, string? Gateway, uint Metric);
    private sealed record AdapterInfo(Guid Id, string PnpId, int Index, string Status, bool Physical);

    private static V4Plan Plan(OriginalConfigurationSnapshot snapshot)
    {
        var i = snapshot.Interfaces.SingleOrDefault(x => x.Store == "ActiveStore" && x.Family == "IPv4")
            ?? throw new InvalidOperationException("原始 IPv4 設定不完整，無法還原。");
        var manual = snapshot.Addresses.Where(x => x.Store == "PersistentStore" && x.Family == "IPv4" && x.PrefixOrigin.Equals("Manual", StringComparison.OrdinalIgnoreCase)).ToArray();
        var activeOnly = snapshot.Addresses.Where(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.PrefixOrigin.Equals("Manual", StringComparison.OrdinalIgnoreCase))
            .Any(x => !manual.Any(y => IPAddress.TryParse(x.Address, out var a) && IPAddress.TryParse(y.Address, out var b) && a.Equals(b) && x.PrefixLength == y.PrefixLength && x.SkipAsSource == y.SkipAsSource));
        if (activeOnly) throw new InvalidOperationException("IPv4 包含未保存的手動位址，無法安全還原。");
        var defaults = snapshot.Routes.Where(x => x.Store == "PersistentStore" && x.Family == "IPv4" && x.DestinationPrefix == "0.0.0.0/0").ToArray();
        if (snapshot.Routes.Where(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.DestinationPrefix == "0.0.0.0/0" && x.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase))
            .Any(x => !defaults.Any(y => x.NextHop == y.NextHop && x.RouteMetric == y.RouteMetric)))
            throw new InvalidOperationException("IPv4 包含未保存的手動預設路由，無法安全還原。");
        if (i.Dhcp.Equals("Enabled", StringComparison.OrdinalIgnoreCase))
        {
            if (manual.Length != 0 || defaults.Length != 0) throw new InvalidOperationException("原始 IPv4 混用自動取得與手動設定，無法安全還原。");
            return new(true, null, 0, null, 0);
        }
        if (!i.Dhcp.Equals("Disabled", StringComparison.OrdinalIgnoreCase) || manual.Length != 1 || defaults.Length > 1)
            throw new InvalidOperationException("原始 IPv4 設定過於複雜，無法安全還原。");
        var a = manual[0];
        if (!IPAddress.TryParse(a.Address, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetwork || a.PrefixLength > 32 || a.SkipAsSource || a.ValidLifetimeTicks != long.MaxValue || a.PreferredLifetimeTicks != long.MaxValue)
            throw new InvalidOperationException("原始 IPv4 位址格式不受支援。");
        string? gateway = null;
        uint metric = 0;
        if (defaults.Length == 1)
        {
            gateway = defaults[0].NextHop; metric = defaults[0].RouteMetric;
            // Some netsh-created persistent routes report an empty protocol.
            // In that case require a matching active NetMgmt route.
            var verifiedProtocol = defaults[0].Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase) ||
                (string.IsNullOrWhiteSpace(defaults[0].Protocol) && snapshot.Routes.Any(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.DestinationPrefix == "0.0.0.0/0" && x.NextHop == gateway && x.RouteMetric == metric && x.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase)));
            if (!verifiedProtocol || defaults[0].ValidLifetimeTicks != long.MaxValue || defaults[0].PreferredLifetimeTicks != long.MaxValue || !IPAddress.TryParse(gateway, out var gw) || gw.AddressFamily != AddressFamily.InterNetwork || gw.Equals(IPAddress.Any))
                throw new InvalidOperationException("原始 IPv4 閘道格式不受支援。");
        }
        return new(false, a.Address, a.PrefixLength, gateway, metric);
    }

    internal static void EnsureRestorable(OriginalConfigurationSnapshot snapshot)
    {
        ValidateSnapshotIdentity(snapshot);
        if (snapshot.Routes.Any(x => x.Store == "PersistentStore" &&
            (x.Family == "IPv4" && x.DestinationPrefix != "0.0.0.0/0" || x.Family == "IPv6" && x.DestinationPrefix != "::/0")))
            throw new InvalidOperationException("原始設定含有額外的持久路由，目前無法確保完整還原。");
        if (snapshot.Routes.Any(x => x.Store == "ActiveStore" && x.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase) &&
            (x.Family == "IPv4" && x.DestinationPrefix != "0.0.0.0/0" || x.Family == "IPv6" && x.DestinationPrefix != "::/0")))
            throw new InvalidOperationException("原始設定含有額外路由，目前無法確保完整還原。");
        _ = Plan(snapshot);
        _ = PlanV6(snapshot);
    }

    internal static void ValidateSameSettings(OriginalConfigurationSnapshot first, OriginalConfigurationSnapshot second)
    {
        EnsureRestorable(first);
        EnsureRestorable(second);
        ValidateSameIdentityAndDns(first, second);
        if (Plan(first) != Plan(second) || PlanV6(first) != PlanV6(second))
            throw new InvalidOperationException("原始設定在讀取期間發生變化，請重新偵測。");
    }

    private static void ValidateSnapshotIdentity(OriginalConfigurationSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (snapshot.Adapter is null || snapshot.Adapter.InterfaceGuid == Guid.Empty || !snapshot.Adapter.HardwareInterface ||
            string.IsNullOrWhiteSpace(snapshot.Adapter.PnpDeviceId) || snapshot.Adapter.Ipv4Index == 0 || snapshot.Adapter.Ipv6Index == 0 ||
            snapshot.Dns is null || snapshot.Dns.AdapterId != snapshot.Adapter.InterfaceGuid || snapshot.Dns.Ipv4 is null || snapshot.Dns.Ipv6 is null ||
            snapshot.Dns.Ipv4.Servers is null || snapshot.Dns.Ipv6.Servers is null)
            throw new InvalidOperationException("原始網卡身分或 DNS 設定無法確認。");
    }

    // DNS may be changed independently of whether the IP configuration can be
    // reconstructed; compare both captures without treating routes as restored.
    internal static void ValidateSameIdentityAndDns(OriginalConfigurationSnapshot first, OriginalConfigurationSnapshot second)
    {
        ValidateSnapshotIdentity(first);
        ValidateSnapshotIdentity(second);
        static bool SameDns(DnsFamily a, DnsFamily b) => a.Automatic == b.Automatic &&
            a.Servers.SequenceEqual(b.Servers, StringComparer.OrdinalIgnoreCase);
        if (first.Adapter.InterfaceGuid != second.Adapter.InterfaceGuid ||
            !string.Equals(first.Adapter.PnpDeviceId, second.Adapter.PnpDeviceId, StringComparison.OrdinalIgnoreCase) ||
            first.Adapter.Ipv4Index != second.Adapter.Ipv4Index || first.Adapter.Ipv6Index != second.Adapter.Ipv6Index ||
            !SameDns(first.Dns.Ipv4, second.Dns.Ipv4) || !SameDns(first.Dns.Ipv6, second.Dns.Ipv6))
            throw new InvalidOperationException("原始網卡或 DNS 設定在讀取期間發生變化，請重新偵測。");
    }

    private static V6Plan PlanV6(OriginalConfigurationSnapshot snapshot)
    {
        var ipv6 = snapshot.Interfaces.SingleOrDefault(x => x.Store == "ActiveStore" && x.Family == "IPv6");
        if (ipv6 == null || !new[] { "Enabled", "Disabled" }.Contains(ipv6.Dhcp, StringComparer.OrdinalIgnoreCase) ||
            !new[] { "Enabled", "Disabled", "ControlledByDHCP" }.Contains(ipv6.RouterDiscovery, StringComparer.OrdinalIgnoreCase))
            throw new InvalidOperationException("原始 IPv6 取得方式無法確認。");
        var addresses = snapshot.Addresses.Where(x => x.Store == "PersistentStore" && x.Family == "IPv6" && x.PrefixOrigin.Equals("Manual", StringComparison.OrdinalIgnoreCase)).ToArray();
        var routes = snapshot.Routes.Where(x => x.Store == "PersistentStore" && x.Family == "IPv6" && x.DestinationPrefix == "::/0").ToArray();
        if (addresses.Length > 1 || routes.Length > 1) throw new InvalidOperationException("IPv6 包含多個手動位址或閘道，無法安全還原。");
        if (snapshot.Routes.Where(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.DestinationPrefix == "::/0" && x.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase))
            .Any(x => !routes.Any(y => x.NextHop == y.NextHop && x.RouteMetric == y.RouteMetric)))
            throw new InvalidOperationException("IPv6 包含未保存的手動預設路由，無法安全還原。");
        var activeOnly = snapshot.Addresses.Where(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.PrefixOrigin.Equals("Manual", StringComparison.OrdinalIgnoreCase))
            .Any(x => !addresses.Any(y => IPAddress.TryParse(x.Address, out var a) && IPAddress.TryParse(y.Address, out var b) && a.Equals(b) && x.PrefixLength == y.PrefixLength));
        if (activeOnly) throw new InvalidOperationException("IPv6 包含未保存的手動位址，無法安全還原。");
        string? address = null, gateway = null; byte prefix = 0; uint metric = 0;
        if (addresses.Length == 1)
        {
            if (addresses[0].Address.Contains('%')) throw new InvalidOperationException("IPv6 位址或閘道包含介面範圍識別碼，無法安全還原。");
            if (!IPAddress.TryParse(addresses[0].Address, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetworkV6 || addresses[0].PrefixLength > 128 || addresses[0].SkipAsSource || addresses[0].ValidLifetimeTicks != long.MaxValue || addresses[0].PreferredLifetimeTicks != long.MaxValue || parsed.IsIPv6LinkLocal || parsed.IsIPv6Multicast)
                throw new InvalidOperationException("IPv6 手動位址設定不受支援。");
            address = parsed.ToString(); prefix = addresses[0].PrefixLength;
        }
        if (routes.Length == 1)
        {
            var route = routes[0];
            if (route.NextHop.Contains('%')) throw new InvalidOperationException("IPv6 位址或閘道包含介面範圍識別碼，無法安全還原。");
            var verifiedProtocol = route.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase) ||
                (string.IsNullOrWhiteSpace(route.Protocol) && snapshot.Routes.Any(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.DestinationPrefix == "::/0" && x.NextHop == route.NextHop && x.RouteMetric == route.RouteMetric && x.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase)));
            if (!verifiedProtocol || route.ValidLifetimeTicks != long.MaxValue || route.PreferredLifetimeTicks != long.MaxValue || !IPAddress.TryParse(route.NextHop, out var parsed) || parsed.AddressFamily != AddressFamily.InterNetworkV6 || parsed.Equals(IPAddress.IPv6Any))
                throw new InvalidOperationException("IPv6 手動閘道設定不受支援。");
            gateway = parsed.ToString(); metric = routes[0].RouteMetric;
        }
        return new(ipv6.Dhcp.ToLowerInvariant(), ipv6.RouterDiscovery.ToLowerInvariant(), address, prefix, gateway, metric);
    }

    // Does not require WLAN association, gateway reachability or the Internet.
    internal static void ValidateTarget(OriginalConfigurationSnapshot original)
    {
        EnsureRestorable(original);
        ValidateAdapterIdentity(original);
    }

    // DNS-only operations still require an exact, unique physical device.
    internal static void ValidateAdapterIdentity(OriginalConfigurationSnapshot original)
    {
        ValidateSnapshotIdentity(original);
        var current = ReadAdapter(original.Adapter.InterfaceGuid);
        // Wi-Fi may legitimately use randomized hardware addresses. The saved
        // interface GUID and physical PnP identity identify the target instead.
        if (!current.Physical || !string.Equals(current.PnpId, original.Adapter.PnpDeviceId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("原始網卡已變更或無法確認身分，未套用設定。");
    }

    // Does not rely on WLAN association, gateway reachability, DNS or Internet.
    // It fails rather than modifying a different or replaced adapter.
    internal static bool Restore(OriginalConfigurationSnapshot original)
    {
        ValidateTarget(original);
        var adapterId = original.Adapter.InterfaceGuid;
        var adapter = ReadAdapter(adapterId);
        var enabled = false;
        if (adapter.Status.Equals("Disabled", StringComparison.OrdinalIgnoreCase))
        {
            EnableOriginalAdapter(original);
            enabled = true;
        }
        var current = OriginalConfiguration.Capture(adapterId);
        // Other software may have added routes since the first snapshot. Do
        // not reset IP settings if those current routes cannot be preserved.
        EnsureRestorable(current);
        var desiredV6 = PlanV6(original);
        var currentV6 = PlanV6(current);
        if (desiredV6 != currentV6)
        {
            RestoreV6(original, desiredV6, currentV6);
            current = OriginalConfiguration.Capture(adapterId);
            if (PlanV6(current) != desiredV6) throw new InvalidOperationException("IPv6 寫入後讀回結果不一致，請再次執行還原。");
        }
        var desired = Plan(original);
        V4Plan? currentV4 = null;
        try { currentV4 = Plan(current); } catch (InvalidOperationException) { }
        if (desired == currentV4) return enabled;
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(x => Guid.TryParse(x.Id, out var id) && id == adapterId && x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            ?? throw new InvalidOperationException("找不到原始 Wi-Fi 網卡，未修改 IP 設定。");
        var index = nic.GetIPProperties().GetIPv4Properties()?.Index ?? throw new InvalidOperationException("無法確認原始網卡的 IPv4 索引。");
        var args = new List<string> { "interface", "ipv4", "set", "address", $"name={index}" };
        if (desired.Automatic) args.Add("source=dhcp");
        else
        {
            args.Add("source=static"); args.Add($"address={desired.Address}/{desired.Prefix}");
            args.Add($"gateway={desired.Gateway ?? "none"}");
            if (desired.Gateway != null) args.Add($"gwmetric={desired.Metric}");
            args.Add("store=persistent");
        }
        RunNetsh(args);
        var after = OriginalConfiguration.Capture(adapterId);
        if (Plan(after) != desired) throw new InvalidOperationException("IPv4 寫入後讀回結果不一致，請再次執行還原。");
        if (PlanV6(original) != PlanV6(after))
            throw new InvalidOperationException("IPv4 已還原，但 IPv6 狀態與原始設定不同，請檢查網路設定。");
        return enabled;
    }

    private static AdapterInfo ReadAdapter(Guid id)
    {
        var script = $$"""
            $ErrorActionPreference='Stop'
            [Console]::OutputEncoding=New-Object System.Text.UTF8Encoding $false
            $target=[Guid]'{{id:D}}'
            $a=@(Get-NetAdapter -IncludeHidden | Where-Object { $parsed=[Guid]::Empty; [Guid]::TryParse([string]$_.InterfaceGuid, [ref]$parsed) -and $parsed -eq $target })
            if ($a.Count -ne 1) { throw 'adapter identity unavailable' }
            [PSCustomObject]@{ Id="$target"; PnpId="$($a[0].PnPDeviceID)"; Index=[int]$a[0].ifIndex; Status="$($a[0].Status)"; Physical=[bool]$a[0].HardwareInterface } | ConvertTo-Json -Compress
            """;
        var json = RunPowerShell(script);
        var result = JsonSerializer.Deserialize<AdapterInfo>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        if (result == null || result.Id != id || result.Index <= 0 || string.IsNullOrWhiteSpace(result.PnpId))
            throw new InvalidOperationException("無法確認原始網卡身分。");
        return result;
    }

    private static void EnableOriginalAdapter(OriginalConfigurationSnapshot original)
    {
        var id = original.Adapter.InterfaceGuid;
        var pnp = Convert.ToBase64String(Encoding.UTF8.GetBytes(original.Adapter.PnpDeviceId));
        var script = $$"""
            $ErrorActionPreference='Stop'
            $target=[Guid]'{{id:D}}'; $pnp=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{pnp}}'))
            $a=@(Get-NetAdapter -IncludeHidden | Where-Object { $parsed=[Guid]::Empty; [Guid]::TryParse([string]$_.InterfaceGuid, [ref]$parsed) -and $parsed -eq $target })
            if ($a.Count -ne 1 -or $a[0].PnPDeviceID -ne $pnp -or -not $a[0].HardwareInterface -or "$($a[0].Status)" -ne 'Disabled') { throw 'adapter identity unavailable' }
            $a[0] | Enable-NetAdapter -Confirm:$false -ErrorAction Stop
            """;
        _ = RunPowerShell(script);
        var refreshed = ReadAdapter(id);
        if (refreshed.Status.Equals("Disabled", StringComparison.OrdinalIgnoreCase) || !refreshed.Physical ||
            !string.Equals(refreshed.PnpId, original.Adapter.PnpDeviceId, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("無法重新啟用原始 Wi-Fi 網卡。");
    }

    private static string RunPowerShell(string script)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8 };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("無法確認原始 Wi-Fi 網卡。");
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(25000)) { try { process.Kill(true); } catch { } throw new TimeoutException("處理原始網卡逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (process.ExitCode != 0) throw new InvalidOperationException("無法安全處理原始 Wi-Fi 網卡。");
        return stdout.Result.Trim();
    }

    private static void RestoreV6(OriginalConfigurationSnapshot original, V6Plan desired, V6Plan current)
    {
        var id = original.Adapter.InterfaceGuid;
        var nic = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(x => Guid.TryParse(x.Id, out var g) && g == id && x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            ?? throw new InvalidOperationException("找不到原始 Wi-Fi 網卡，未修改 IPv6 設定。");
        var index = nic.GetIPProperties().GetIPv6Properties()?.Index ?? throw new InvalidOperationException("無法確認原始網卡的 IPv6 索引。");
        var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { Guid = id.ToString("D"), Pnp = original.Adapter.PnpDeviceId, Index = index, Desired = desired, Current = current })));
        var script = $$"""
            $ErrorActionPreference='Stop'
            $d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{{payload}}')) | ConvertFrom-Json
            $target=[Guid]$d.Guid
            $a=@(Get-NetAdapter -IncludeHidden | Where-Object { $parsed=[Guid]::Empty; [Guid]::TryParse([string]$_.InterfaceGuid, [ref]$parsed) -and $parsed -eq $target })
            if ($a.Count -ne 1 -or -not $a[0].HardwareInterface -or $a[0].PnPDeviceID -ne $d.Pnp -or $a[0].ifIndex -ne $d.Index) { throw 'adapter changed' }
            $ix=[uint32]$d.Index
            if ($d.Current.Gateway -and ($d.Current.Gateway -ne $d.Desired.Gateway -or $d.Current.Metric -ne $d.Desired.Metric)) {
                Remove-NetRoute -InterfaceIndex $ix -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $d.Current.Gateway -Protocol NetMgmt -Confirm:$false -ErrorAction Stop
            }
            if ($d.Current.Address -and ($d.Current.Address -ne $d.Desired.Address -or $d.Current.Prefix -ne $d.Desired.Prefix)) {
                Remove-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv6 -IPAddress $d.Current.Address -PrefixOrigin Manual -Confirm:$false -ErrorAction Stop
            }
            if ($d.Desired.Address -and ($d.Current.Address -ne $d.Desired.Address -or $d.Current.Prefix -ne $d.Desired.Prefix)) {
                New-NetIPAddress -InterfaceIndex $ix -AddressFamily IPv6 -IPAddress $d.Desired.Address -PrefixLength ([byte]$d.Desired.Prefix) -ErrorAction Stop | Out-Null
            }
            if ($d.Desired.Gateway -and ($d.Current.Gateway -ne $d.Desired.Gateway -or $d.Current.Metric -ne $d.Desired.Metric)) {
                New-NetRoute -InterfaceIndex $ix -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $d.Desired.Gateway -RouteMetric ([uint32]$d.Desired.Metric) -ErrorAction Stop | Out-Null
            }
            if ($d.Current.Dhcp -ne $d.Desired.Dhcp -or $d.Current.RouterDiscovery -ne $d.Desired.RouterDiscovery) {
                Set-NetIPInterface -InterfaceIndex $ix -AddressFamily IPv6 -Dhcp $d.Desired.Dhcp -RouterDiscovery $d.Desired.RouterDiscovery -ErrorAction Stop
            }
            """;
        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("無法啟動 IPv6 還原工具。");
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(25000)) { try { process.Kill(true); } catch { } throw new TimeoutException("IPv6 還原逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (process.ExitCode != 0) throw new InvalidOperationException("Windows 未接受原始 IPv6 設定。");
    }

    private static void RunNetsh(IEnumerable<string> args)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var p = Process.Start(start) ?? throw new InvalidOperationException("無法啟動 Windows 網路設定工具。");
        var stdout = p.StandardOutput.ReadToEndAsync(); var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(15000)) { try { p.Kill(true); } catch { } throw new TimeoutException("IPv4 設定逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (p.ExitCode != 0) throw new InvalidOperationException("Windows 未接受原始 IPv4 設定。");
    }
}

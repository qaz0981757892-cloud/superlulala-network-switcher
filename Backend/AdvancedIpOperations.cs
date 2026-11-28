using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.Json;
using SuperLulala.UI;

namespace SuperLulala.Backend;

// This component changes only IPv4 on the selected Wi-Fi interface. The caller
// must first establish that original is the immutable first-run baseline and
// that this GUID is the active Wi-Fi selected for this operation.
internal static class AdvancedIpOperations
{
    private sealed record Input(string? address, string? mask, string? gateway);
    private sealed record StaticPlan(string Address, byte Prefix, string Gateway);

    internal static async Task<UiResult> ApplyAsync(OriginalConfigurationSnapshot original, string operation, string? value)
    {
        if (operation is not ("dhcp-renew" or "automatic-ip" or "custom-ip"))
            return new(false, "不支援此項操作，未變更網路設定。");
        StaticPlan? target = null;
        if (operation == "custom-ip")
        {
            try { target = ParseStaticPlan(value); }
            catch { return new(false, "請輸入有效的 IPv4、連續子網路遮罩與同一網段的閘道；未變更網路設定。"); }
        }

        OriginalConfigurationSnapshot before;
        try
        {
            if (operation == "dhcp-renew") IpConfiguration.ValidateAdapterIdentity(original);
            else IpConfiguration.ValidateTarget(original);
            var id = original.Adapter.InterfaceGuid;
            var nic = Wifi(id);
            if (WlanAssociation.GetState(id) != WlanAssociationState.Connected || nic.OperationalStatus != OperationalStatus.Up)
                return new(false, "無法確認原始 Wi-Fi 目前已連線；未變更網路設定。");
            if (operation != "dhcp-renew" && !DnsPolicyGuard.CanSafelyChange(id, out var reason)) return new(false, reason);
            before = OriginalConfiguration.Capture(id);
            if (operation == "dhcp-renew") IpConfiguration.ValidateAdapterIdentity(before);
            else IpConfiguration.EnsureRestorable(before);
            if (operation == "dhcp-renew" && !IsDhcp(before))
                return new(false, "目前 IPv4 並非自動取得，無法更新 DHCP 租約；未變更網路設定。");
        }
        catch (Exception error) { return new(false, NetworkSafetyService.Explain(error, "無法確認原始設定或目前網卡狀態，未變更網路設定。")); }

        try
        {
            var result = await Task.Run(() => ChangeAndVerify(before, operation, target)).ConfigureAwait(false);
            return result;
        }
        catch (Exception)
        {
            if (operation == "dhcp-renew")
                return new(false, "DHCP 租約更新未完成，或更新後設定及額外路由無法完整確認；Windows 可能已變更區域網路設定，請檢查網路狀態。此操作未自動還原。");
            // No periodic monitoring is performed. Rollback here is only an
            // immediate attempt after a reported write/readback failure.
            var ipRestored = false; var dnsRestored = false;
            try { await Task.Run(() => IpConfiguration.Restore(before)).ConfigureAwait(false); ipRestored = true; } catch { }
            try { await Task.Run(() => DnsNative.Write(before.Dns)).ConfigureAwait(false); dnsRestored = true; } catch { }
            return new(false, ipRestored && dnsRestored
                ? "設定未能完成或讀回驗證；已嘗試還原並確認操作前的 IP 與 DNS 設定。"
                : "設定未能完成，操作前的 IP 或 DNS 未能確認已還原；請使用「恢復原始設定」。");
        }
    }

    private static UiResult ChangeAndVerify(OriginalConfigurationSnapshot before, string operation, StaticPlan? target)
    {
        var id = before.Adapter.InterfaceGuid;
        var nic = Wifi(id);
        var index = nic.GetIPProperties().GetIPv4Properties()?.Index ?? throw new InvalidOperationException();
        if (operation == "dhcp-renew")
        {
            IpConfiguration.ValidateAdapterIdentity(before);
            if (!IsDhcp(before) || index != before.Adapter.Ipv4Index) throw new InvalidOperationException();
            var previous = V4Addresses(nic);
            var map = FindInterfaceMap(id, index);
            if (IpRenewAddress(ref map) != 0) throw new InvalidOperationException();
            var refreshed = OriginalConfiguration.Capture(id);
            IpConfiguration.ValidateAdapterIdentity(refreshed);
            ValidateRenewalResult(before, refreshed);
            var next = V4Addresses(Wifi(id));
            return new(true, previous == next ? "已要求 Windows 更新 DHCP 租約；區域網路 IP 未變更。公網 IP 未受此操作驗證。" : "已更新 DHCP 租約並讀回區域網路 IP。此操作不代表公網 IP 已變更。");
        }

        var args = new List<string> { "interface", "ipv4", "set", "address", $"name={index}" };
        if (operation == "automatic-ip") args.Add("source=dhcp");
        else
        {
            if (target == null) throw new InvalidOperationException();
            args.Add("source=static"); args.Add($"address={target.Address}/{target.Prefix}");
            args.Add($"gateway={target.Gateway}"); args.Add("store=persistent");
        }
        RunNetsh(args);
        var after = OriginalConfiguration.Capture(id);
        if (!SameDns(before.Dns, after.Dns)) throw new InvalidOperationException();
        if (operation == "automatic-ip")
        {
            if (!IsDhcp(after)) throw new InvalidOperationException();
            return new(true, "已設定為自動取得 IPv4，並讀回確認。這不代表公網 IP 已變更。");
        }
        if (IsDhcp(after) || target == null || !MatchesStatic(after, target)) throw new InvalidOperationException();
        return new(true, "已設定並讀回自訂區域網路 IPv4、子網路遮罩與閘道。這不代表公網 IP 已變更。");
    }

    internal static (string Address, byte Prefix, string Gateway) ValidateStatic(string? json)
    {
        var p = ParseStaticPlan(json); return (p.Address, p.Prefix, p.Gateway);
    }

    private static StaticPlan ParseStaticPlan(string? json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > 2048) throw new ArgumentException();
        var i = JsonSerializer.Deserialize<Input>(json) ?? throw new ArgumentException();
        if (!StrictV4(i.address, out var ip) || !StrictV4(i.mask, out var mask) || !StrictV4(i.gateway, out var gateway))
            throw new ArgumentException();
        var ipBytes = ip.GetAddressBytes(); var maskBytes = mask.GetAddressBytes(); var gatewayBytes = gateway.GetAddressBytes();
        static bool IsUnicast(byte[] x) => x[0] is > 0 and < 224 && x[0] != 127 && !(x[0] == 169 && x[1] == 254);
        if (!IsUnicast(ipBytes) || !IsUnicast(gatewayBytes) || ip.Equals(gateway)) throw new ArgumentException();
        uint m = ToUInt(maskBytes), a = ToUInt(ipBytes), g = ToUInt(gatewayBytes);
        var prefix = 0; var sawZero = false;
        for (var bit = 31; bit >= 0; bit--)
        {
            var set = (m & (1u << bit)) != 0;
            if (!set) sawZero = true;
            else { if (sawZero) throw new ArgumentException(); prefix++; }
        }
        if (prefix is < 1 or > 30 || (a & m) != (g & m)) throw new ArgumentException();
        var hostMask = ~m;
        if ((a & hostMask) == 0 || (a & hostMask) == hostMask || (g & hostMask) == 0 || (g & hostMask) == hostMask) throw new ArgumentException();
        return new(ip.ToString(), (byte)prefix, gateway.ToString());
    }

    private static bool StrictV4(string? value, out IPAddress address)
    {
        address = IPAddress.Any;
        var parts = value?.Trim().Split('.');
        if (parts is not { Length: 4 }) return false;
        var bytes = new byte[4];
        for (var i = 0; i < 4; i++)
        {
            var part = parts[i];
            if (part.Length == 0 || part.Length > 3 || (part.Length > 1 && part[0] == '0') ||
                part.Any(c => c is < '0' or > '9') || !byte.TryParse(part, out bytes[i])) return false;
        }
        address = new IPAddress(bytes); return true;
    }

    private static uint ToUInt(byte[] bytes) => ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
    private static bool IsDhcp(OriginalConfigurationSnapshot s) => s.Interfaces.Single(x => x.Store == "ActiveStore" && x.Family == "IPv4").Dhcp.Equals("Enabled", StringComparison.OrdinalIgnoreCase);

    // DHCP can legitimately update automatically assigned DNS and dynamic routes.
    // Manual and persistent non-default routes must remain present and unchanged.
    internal static void ValidateRenewalResult(OriginalConfigurationSnapshot before, OriginalConfigurationSnapshot after)
    {
        static bool SameFamilyAfterRenewal(DnsFamily x, DnsFamily y) => x.Automatic == y.Automatic &&
            (x.Automatic || x.Servers.SequenceEqual(y.Servers, StringComparer.OrdinalIgnoreCase));
        static string[] ManualRoutes(OriginalConfigurationSnapshot s) => s.Routes
            .Where(r => (r.Family == "IPv4" && r.DestinationPrefix != "0.0.0.0/0" || r.Family == "IPv6" && r.DestinationPrefix != "::/0") &&
                (r.Store == "PersistentStore" || r.Store == "ActiveStore" && r.Protocol.Equals("NetMgmt", StringComparison.OrdinalIgnoreCase)))
            .Select(r => string.Join("|", r.Store, r.Family, r.Index, r.DestinationPrefix, r.NextHop, r.RouteMetric, r.Protocol, r.Publish).ToUpperInvariant())
            .OrderBy(x => x, StringComparer.Ordinal).ToArray();
        if (before.Adapter.InterfaceGuid == Guid.Empty || before.Adapter.InterfaceGuid != after.Adapter.InterfaceGuid ||
            before.Dns.AdapterId != before.Adapter.InterfaceGuid || after.Dns.AdapterId != after.Adapter.InterfaceGuid ||
            !before.Adapter.HardwareInterface || !after.Adapter.HardwareInterface ||
            string.IsNullOrWhiteSpace(before.Adapter.PnpDeviceId) ||
            !string.Equals(before.Adapter.PnpDeviceId, after.Adapter.PnpDeviceId, StringComparison.OrdinalIgnoreCase) ||
            before.Adapter.Ipv4Index == 0 || before.Adapter.Ipv6Index == 0 ||
            before.Adapter.Ipv4Index != after.Adapter.Ipv4Index || before.Adapter.Ipv6Index != after.Adapter.Ipv6Index ||
            !IsDhcp(before) || !IsDhcp(after) || !SameFamilyAfterRenewal(before.Dns.Ipv4, after.Dns.Ipv4) ||
            !SameFamilyAfterRenewal(before.Dns.Ipv6, after.Dns.Ipv6) || !ManualRoutes(before).SequenceEqual(ManualRoutes(after), StringComparer.Ordinal))
            throw new InvalidOperationException("DHCP 更新後的網卡、DNS 或路由無法確認。");
    }
    private static bool MatchesStatic(OriginalConfigurationSnapshot s, StaticPlan plan)
    {
        var ips = s.Addresses.Where(x => x.Store == "PersistentStore" && x.Family == "IPv4" && x.PrefixOrigin.Equals("Manual", StringComparison.OrdinalIgnoreCase)).ToArray();
        var routes = s.Routes.Where(x => x.Store == "PersistentStore" && x.Family == "IPv4" && x.DestinationPrefix == "0.0.0.0/0").ToArray();
        return ips.Length == 1 && ips[0].Address == plan.Address && ips[0].PrefixLength == plan.Prefix && routes.Length == 1 && routes[0].NextHop == plan.Gateway;
    }
    private static bool SameDns(DnsSnapshot a, DnsSnapshot b) => a.AdapterId == b.AdapterId && SameFamily(a.Ipv4, b.Ipv4) && SameFamily(a.Ipv6, b.Ipv6);
    private static bool SameFamily(DnsFamily a, DnsFamily b) => a.Automatic == b.Automatic && a.Servers.SequenceEqual(b.Servers, StringComparer.OrdinalIgnoreCase);
    private static string V4Addresses(NetworkInterface nic) => string.Join(",", nic.GetIPProperties().UnicastAddresses.Where(x => x.Address.AddressFamily == AddressFamily.InterNetwork).Select(x => x.Address.ToString()).OrderBy(x => x, StringComparer.Ordinal));
    private static NetworkInterface Wifi(Guid id) => NetworkInterface.GetAllNetworkInterfaces().Single(x => Guid.TryParse(x.Id, out var parsed) && parsed == id && x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211);

    private static void RunNetsh(IEnumerable<string> args)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe")) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new InvalidOperationException();
        var stdout = process.StandardOutput.ReadToEndAsync(); var stderr = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(15000)) { try { process.Kill(true); } catch { } throw new TimeoutException(); }
        Task.WaitAll(stdout, stderr);
        if (process.ExitCode != 0) throw new InvalidOperationException();
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct AdapterIndexMap
    {
        internal uint Index;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] internal string Name;
    }
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint GetInterfaceInfo(IntPtr info, ref uint size);
    [DllImport("iphlpapi.dll", ExactSpelling = true)] private static extern uint IpRenewAddress(ref AdapterIndexMap info);

    private static AdapterIndexMap FindInterfaceMap(Guid id, int index)
    {
        uint size = 0;
        if (GetInterfaceInfo(IntPtr.Zero, ref size) != 122 || size < 4 || size > 4 * 1024 * 1024) throw new InvalidOperationException();
        var pointer = Marshal.AllocHGlobal((int)size);
        try
        {
            if (GetInterfaceInfo(pointer, ref size) != 0) throw new InvalidOperationException();
            var count = Marshal.ReadInt32(pointer); var stride = Marshal.SizeOf<AdapterIndexMap>();
            if (count < 0 || count > 4096 || 4L + (long)count * stride > size) throw new InvalidOperationException();
            var matches = new List<AdapterIndexMap>();
            for (var i = 0; i < count; i++)
            {
                var entry = Marshal.PtrToStructure<AdapterIndexMap>(IntPtr.Add(pointer, checked(4 + i * stride)));
                if (entry.Index == (uint)index && entry.Name.Contains(id.ToString("B"), StringComparison.OrdinalIgnoreCase)) matches.Add(entry);
            }
            return matches.Count == 1 ? matches[0] : throw new InvalidOperationException();
        }
        finally { Marshal.FreeHGlobal(pointer); }
    }
}

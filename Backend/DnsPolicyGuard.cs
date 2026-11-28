using System.Runtime.InteropServices;
using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace SuperLulala.Backend;

// The basic DNS snapshot does not represent per-server DoH or profile DNS.
// Refuse changes when Windows reports these settings or cannot be queried.
internal static class DnsPolicyGuard
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Settings3
    {
        public uint Version;
        public ulong Flags;
        public IntPtr Domain;
        public IntPtr NameServer;
        public IntPtr SearchList;
        public uint RegistrationEnabled;
        public uint RegisterAdapterName;
        public uint EnableLlmnr;
        public uint QueryAdapterName;
        public IntPtr ProfileNameServer;
        public uint DisableUnconstrainedQueries;
        public IntPtr SupplementalSearchList;
        public uint ServerPropertyCount;
        public IntPtr ServerProperties;
        public uint ProfileServerPropertyCount;
        public IntPtr ProfileServerProperties;
    }

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetInterfaceDnsSettings(Guid adapter, ref Settings3 settings);
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern void FreeInterfaceDnsSettings(ref Settings3 settings);

    internal static bool CanSafelyChange(Guid id, out string reason)
    {
        reason = "無法確認此網卡的 DNS 進階設定，為避免無法還原，未修改 DNS。";
        if (!OperatingSystem.IsWindows() || id == Guid.Empty) return false;
        try { _ = DnsNative.Read(id); }
        catch (InvalidOperationException e) when (e.Message == "手動 IPv6 DNS 含鏈路本機位址或範圍識別碼，無法安全還原。")
        {
            reason = e.Message;
            return false;
        }
        catch { return false; }
        foreach (var ipv6 in new[] { false, true })
        {
            if (!CheckFamily(id, ipv6, out var special)) return false;
            if (special)
            {
                reason = "此網卡使用加密 DNS 或設定檔專屬 DNS；目前無法完整保存並還原這些設定，因此未修改 DNS。";
                return false;
            }
        }
        if (!HasRelevantRegistrySettings(id, out var registrySpecial)) return false;
        if (registrySpecial)
        {
            reason = "此網卡的目前 DNS 具有加密 DNS 相關設定；目前無法完整保存並還原這些設定，因此未修改 DNS。";
            return false;
        }
        reason = "";
        return true;
    }

    // Windows 11 testing observed this registry tree, but it is not a public
    // compatibility contract. A matching entry is only an additional reason
    // to refuse; an absent tree never proves that encrypted DNS is absent.
    internal static bool HasRelevantRegistrySettings(Guid id, out bool special)
    {
        special = false;
        try
        {
            var interfaces = NetworkInterface.GetAllNetworkInterfaces().Where(x => Guid.TryParse(x.Id, out var value) && value == id).ToArray();
            if (interfaces.Length != 1) return false;
            var configured = DnsNative.Read(id);
            var addresses = interfaces[0].GetIPProperties().DnsAddresses.Concat(configured.Ipv4.Servers.Concat(configured.Ipv6.Servers).Select(IPAddress.Parse)).ToArray();
            var root = $@"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{id:B}\DohInterfaceSettings";
            foreach (var family in new[] { "Doh", "Doh6" })
            {
                using var key = Registry.LocalMachine.OpenSubKey(root + "\\" + family, false);
                if (key is null) continue;
                foreach (var name in key.GetSubKeyNames())
                {
                    if (!IPAddress.TryParse(name, out var ip) || !addresses.Any(x => x.AddressFamily == ip.AddressFamily && x.GetAddressBytes().SequenceEqual(ip.GetAddressBytes()))) continue;
                    using var server = key.OpenSubKey(name, false);
                    if (server is null) return false;
                    if (server.ValueCount > 0 || server.SubKeyCount > 0) { special = true; return true; }
                }
            }
            return true;
        }
        catch (Exception) { return false; }
    }

    private static bool CheckFamily(Guid id, bool ipv6, out bool special)
    {
        special = false;
        // On Windows 11 the IPv6 flag is required to retrieve IPv6 DNS
        // properties; the default query returns only IPv4 properties.
        var value = new Settings3 { Version = 3, Flags = ipv6 ? 1UL : 0UL };
        var loaded = false;
        try
        {
            if (GetInterfaceDnsSettings(id, ref value) != 0) return false;
            loaded = true;
            if (((value.Flags & 1UL) != 0) != ipv6) return false;
            special = value.ServerPropertyCount > 0 || value.ProfileServerPropertyCount > 0 ||
                (value.ProfileNameServer != IntPtr.Zero && !string.IsNullOrWhiteSpace(Marshal.PtrToStringUni(value.ProfileNameServer)));
            return true;
        }
        catch (Exception) { return false; }
        finally { if (loaded) FreeInterfaceDnsSettings(ref value); }
    }
}

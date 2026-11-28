using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;

namespace SuperLulala.Backend;

// This layer does not provide a transaction or a watchdog. A caller MUST establish
// those protections before invoking Write. It never selects the active adapter itself.
internal sealed record DnsFamily(bool Automatic, string[] Servers);
internal sealed record DnsSnapshot(Guid AdapterId, DnsFamily Ipv4, DnsFamily Ipv6);

internal static class DnsNative
{
    private static string RegistryPath(Guid id, bool ipv6) =>
        $@"SYSTEM\CurrentControlSet\Services\{(ipv6 ? "Tcpip6" : "Tcpip")}\Parameters\Interfaces\{id:B}";

    private static DnsFamily ReadFamily(Guid id, bool ipv6)
    {
        using var key = Registry.LocalMachine.OpenSubKey(RegistryPath(id, ipv6), false)
            ?? throw new InvalidOperationException("無法讀取此網卡的 DNS 設定來源。");
        var raw = key.GetValue("NameServer", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        var text = raw switch { null => "", string s => s, string[] a => string.Join(',', a), _ => throw new InvalidOperationException("DNS 設定來源格式不受支援。") };
        var servers = text.Split([',', ';', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var s in servers)
        {
            if (!IPAddress.TryParse(s, out var ip) || ip.AddressFamily != (ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork))
                throw new InvalidOperationException("無法安全辨識 DNS 伺服器設定。");
            if (ipv6 && (ip.IsIPv6LinkLocal || ip.ScopeId != 0))
                throw new InvalidOperationException("手動 IPv6 DNS 含鏈路本機位址或範圍識別碼，無法安全還原。");
        }
        return new DnsFamily(servers.Length == 0, servers);
    }

    internal static DnsSnapshot Read(Guid id) => new(id, ReadFamily(id, false), ReadFamily(id, true));

    private static int ResolveIndex(Guid id, bool ipv6)
    {
        var matches = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => Guid.TryParse(n.Id, out var guid) && guid == id).ToArray();
        if (matches.Length != 1) throw new InvalidOperationException("找不到原本的網卡，已停止操作。");
        var props = matches[0].GetIPProperties();
        return (ipv6 ? props.GetIPv6Properties()?.Index : props.GetIPv4Properties()?.Index)
            ?? throw new InvalidOperationException("無法確認網卡索引，已停止操作。");
    }

    private static void Netsh(params string[] args)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("無法啟動 Windows 網路設定工具。");
        // Read asynchronously to avoid the child blocking on a full redirected pipe.
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(10000)) { try { process.Kill(true); } catch { } throw new TimeoutException("網路設定工具逾時。"); }
        Task.WaitAll(output, error);
        if (process.ExitCode != 0) throw new InvalidOperationException("Windows 未接受 DNS 設定。");
    }

    private static void WriteFamily(Guid id, bool ipv6, DnsFamily state)
    {
        var family = ipv6 ? "ipv6" : "ipv4";
        if (state.Automatic)
        {
            Netsh("interface", family, "set", "dnsservers", $"name={ResolveIndex(id, ipv6)}", "source=dhcp");
            return;
        }
        if (state.Servers.Length == 0) throw new InvalidOperationException("缺少 DNS 位址。");
        foreach (var address in state.Servers)
            if (!IPAddress.TryParse(address, out var ip) || ip.AddressFamily != (ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork))
                throw new InvalidOperationException("DNS 位址格式不正確。");
        Netsh("interface", family, "set", "dnsservers", $"name={ResolveIndex(id, ipv6)}", "source=static", $"address={state.Servers[0]}", "validate=no");
        for (var i = 1; i < state.Servers.Length; i++)
            Netsh("interface", family, "add", "dnsservers", $"name={ResolveIndex(id, ipv6)}", $"address={state.Servers[i]}", $"index={i + 1}", "validate=no");
    }

    internal static void Write(DnsSnapshot snapshot)
    {
        if (snapshot.AdapterId == Guid.Empty) throw new InvalidOperationException("無法確認 DNS 目標網卡。");
        ValidateFamily(snapshot.Ipv4, false);
        ValidateFamily(snapshot.Ipv6, true);
        var before = Read(snapshot.AdapterId);
        if (!Same(before.Ipv4, snapshot.Ipv4)) WriteFamily(snapshot.AdapterId, false, snapshot.Ipv4);
        if (!Same(before.Ipv6, snapshot.Ipv6)) WriteFamily(snapshot.AdapterId, true, snapshot.Ipv6);
        var actual = Read(snapshot.AdapterId);
        if (!Same(actual.Ipv4, snapshot.Ipv4) || !Same(actual.Ipv6, snapshot.Ipv6))
            throw new InvalidOperationException("DNS 寫入後的讀回結果不一致。");
    }

    // Validate both families before writing either one. In particular, a
    // rejected scoped IPv6 address must not leave the IPv4 half changed.
    private static void ValidateFamily(DnsFamily? family, bool ipv6)
    {
        if (family?.Servers is null || (family.Automatic ? family.Servers.Length != 0 : family.Servers.Length == 0))
            throw new InvalidOperationException("DNS 設定內容不完整。");
        foreach (var text in family.Servers)
        {
            if (!IPAddress.TryParse(text, out var ip) || ip.AddressFamily != (ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork))
                throw new InvalidOperationException("DNS 位址格式不正確。");
            if (ipv6 && (ip.IsIPv6LinkLocal || ip.ScopeId != 0))
                throw new InvalidOperationException("手動 IPv6 DNS 含鏈路本機位址或範圍識別碼，無法安全還原。");
        }
    }

    private static bool Same(DnsFamily a, DnsFamily b) => a.Automatic == b.Automatic &&
        (a.Automatic || a.Servers.Select(IPAddress.Parse).SequenceEqual(b.Servers.Select(IPAddress.Parse)));
}

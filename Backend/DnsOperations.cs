using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SuperLulala.UI;

namespace SuperLulala.Backend;

// The caller selects and revalidates the currently used Wi-Fi adapter and
// ensures a durable original snapshot exists before entering this class.
internal static class DnsOperations
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(6) };
    private static readonly string[] CheckHosts = ["www.microsoft.com", "www.cloudflare.com"];

    internal static async Task<UiResult> ApplyAsync(Guid adapterId, string mode, string? primary,
        string? secondary, DnsSnapshot? original)
    {
        if (adapterId == Guid.Empty) return new(false, "無法確認 Wi-Fi 網卡，未修改 DNS。");
        if (mode == "Custom" && (HasUnsupportedScope(primary) || HasUnsupportedScope(secondary)))
            return new(false, "不支援手動使用 IPv6 鏈路本機位址或範圍識別碼，未修改 DNS。");
        if (!DnsPolicyGuard.CanSafelyChange(adapterId, out var reason)) return new(false, reason);
        DnsSnapshot before;
        DnsSnapshot desired;
        string detail;
        try
        {
            before = DnsNative.Read(adapterId);
            (desired, detail) = MakeDesired(before, mode, primary, secondary, original, HasRoutableIpv6(adapterId));
        }
        catch (Exception)
        {
            return new(false, "無法辨識 DNS 設定、輸入不正確或原始設定不屬於目前網卡；未修改 DNS。");
        }

        try
        {
            await Task.Run(() =>
            {
                DnsNative.Write(desired);
                VerifyEffectiveStaticServers(desired);
                if (!DnsPolicyGuard.CanSafelyChange(adapterId, out _)) throw new InvalidOperationException();
            }).ConfigureAwait(false);
        }
        catch (Exception)
        {
            try
            {
                await Task.Run(() =>
                {
                    DnsNative.Write(before);
                    if (!DnsPolicyGuard.CanSafelyChange(adapterId, out _)) throw new InvalidOperationException();
                }).ConfigureAwait(false);
                return new(false, "Windows 未能完成或驗證 DNS 設定，已嘗試並讀回本次操作前的 DNS 設定。");
            }
            catch (Exception)
            {
                return new(false, "DNS 設定未完成，且本次操作前的設定無法確認已還原。請使用「恢復原始設定」。");
            }
        }

        var check = await CheckConnectivityAsync().ConfigureAwait(false);
        return new(true, "DNS 設定已寫入 Windows 並讀回確認。" + detail + "\r\n" + check);
    }

    internal static (DnsSnapshot Target, string Detail) MakeDesired(DnsSnapshot before, string mode,
        string? primary, string? secondary, DnsSnapshot? original, bool useIpv6)
    {
        static DnsFamily Manual(params string[] addresses) => new(false, addresses);
        static DnsFamily Automatic() => new(true, []);
        if (mode == "Original")
        {
            if (original is null || original.AdapterId != before.AdapterId) throw new InvalidOperationException();
            return (original, "已選擇最初記錄的 DNS。" );
        }
        if (mode == "Automatic") return (new(before.AdapterId, Automatic(), Automatic()), "已選擇自動取得 DNS。");
        var preset = mode switch
        {
            "Cloudflare" => (new[] { "1.1.1.1", "1.0.0.1" }, new[] { "2606:4700:4700::1111", "2606:4700:4700::1001" }),
            "Google" => (new[] { "8.8.8.8", "8.8.4.4" }, new[] { "2001:4860:4860::8888", "2001:4860:4860::8844" }),
            "Quad9" => (new[] { "9.9.9.9", "149.112.112.112" }, new[] { "2620:fe::fe", "2620:fe::9" }),
            _ => (Array.Empty<string>(), Array.Empty<string>())
        };
        if (preset.Item1.Length > 0)
            return (new(before.AdapterId, Manual(preset.Item1), useIpv6 ? Manual(preset.Item2) : before.Ipv6),
                useIpv6 ? "IPv4 與 IPv6 DNS 均已設定。" : "未偵測到可用的 IPv6 路由；IPv6 DNS 保持原設定，之後仍可能使用原本的 DNS。 ");
        if (mode != "Custom" || !TryServer(primary, out var first)) throw new InvalidOperationException();
        IPAddress? second = null;
        if (!string.IsNullOrWhiteSpace(secondary) && (!TryServer(secondary, out second) || second!.AddressFamily != first!.AddressFamily))
            throw new InvalidOperationException();
        var values = second is null ? new[] { first!.ToString() } : new[] { first!.ToString(), second.ToString() };
        if (values.Length == 2 && values[0] == values[1]) throw new InvalidOperationException();
        return first.AddressFamily == AddressFamily.InterNetwork
            ? (new(before.AdapterId, Manual(values), before.Ipv6), "已設定 IPv4 DNS；IPv6 DNS 保持原設定，部分查詢仍可能使用它。")
            : (new(before.AdapterId, before.Ipv4, Manual(values)), "已設定 IPv6 DNS；IPv4 DNS 保持原設定，部分查詢仍可能使用它。");
    }

    private static bool TryServer(string? text, out IPAddress? address)
    {
        if (!IPAddress.TryParse(text?.Trim(), out address)) return false;
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) || address.Equals(IPAddress.Broadcast)) return false;
        var b = address.GetAddressBytes();
        return address.AddressFamily switch
        {
            AddressFamily.InterNetwork => b[0] is < 224,
            AddressFamily.InterNetworkV6 => !address.IsIPv6Multicast && !address.IsIPv6LinkLocal && address.ScopeId == 0,
            _ => false
        };
    }

    private static bool HasUnsupportedScope(string? text) => IPAddress.TryParse(text?.Trim(), out var address) &&
        address.AddressFamily == AddressFamily.InterNetworkV6 && (address.IsIPv6LinkLocal || address.ScopeId != 0);

    private static NetworkInterface Adapter(Guid id)
    {
        var found = NetworkInterface.GetAllNetworkInterfaces().Where(x => Guid.TryParse(x.Id, out var value) && value == id).ToArray();
        return found.Length == 1 ? found[0] : throw new InvalidOperationException();
    }

    private static bool HasRoutableIpv6(Guid id)
    {
        var properties = Adapter(id).GetIPProperties();
        var hasAddress = properties.UnicastAddresses.Any(x => x.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
            !x.Address.IsIPv6LinkLocal && !x.Address.IsIPv6Multicast && !IPAddress.IsLoopback(x.Address));
        return hasAddress && properties.GatewayAddresses.Any(x => x.Address.AddressFamily == AddressFamily.InterNetworkV6 &&
            !x.Address.Equals(IPAddress.IPv6Any));
    }

    private static void VerifyEffectiveStaticServers(DnsSnapshot desired)
    {
        var effective = Adapter(desired.AdapterId).GetIPProperties().DnsAddresses;
        foreach (var family in new[] { desired.Ipv4, desired.Ipv6 })
        {
            if (family.Automatic) continue;
            var expected = family.Servers.Select(IPAddress.Parse).ToArray();
            if (expected.Length == 0) throw new InvalidOperationException();
            var actual = effective.Where(x => x.AddressFamily == expected[0].AddressFamily).ToArray();
            if (!actual.SequenceEqual(expected)) throw new InvalidOperationException();
        }
    }

    private static async Task<string> CheckConnectivityAsync()
    {
        var dnsChecks = CheckHosts.Select(async host =>
        {
            try { return (await Dns.GetHostAddressesAsync(host).WaitAsync(TimeSpan.FromSeconds(6)).ConfigureAwait(false)).Length > 0; }
            catch (Exception) { return false; }
        }).ToArray();
        var httpChecks = CheckHosts.Select(async host =>
        {
            try
            {
                using var response = await Http.GetAsync("https://" + host + "/", HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
                return true; // A TLS-valid HTTP response, including 403 or 429, proves a response.
            }
            catch (Exception) { return false; }
        }).ToArray();
        var dns = (await Task.WhenAll(dnsChecks).ConfigureAwait(false)).Count(x => x);
        var https = (await Task.WhenAll(httpChecks).ConfigureAwait(false)).Count(x => x);
        var dnsText = dns > 0 ? "Windows DNS 解析有回應" : "未能確認 DNS 解析";
        var httpsText = https > 0 ? "HTTPS 網站有回應" : "未能確認 HTTPS 網站連線";
        return $"{dnsText}；{httpsText}。測試可能受快取、代理或其他網卡影響；單一網站拒絕存取不代表斷網。";
    }
}

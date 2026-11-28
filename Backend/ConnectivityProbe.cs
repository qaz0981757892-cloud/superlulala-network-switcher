using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace SuperLulala.Backend;

public enum ProbeState { Passed, Failed, Unknown }

// These observations are intentionally scoped. They do not certify IPv6,
// Windows resolver policy, a proxy, or overall Internet availability.
public sealed record ConnectivityReport(
    ProbeState Wifi, ProbeState Gateway, ProbeState DnsIPv4,
    ProbeState HttpsIPv4, int DnsTargetsAnswered, int HttpsTargetsAnswered,
    bool Complete, string Explanation);

public static class ConnectivityProbe
{
    private static readonly string[] Targets = ["www.microsoft.com", "www.cloudflare.com"];
    private const int IpUnicastIf = 31;
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestInterface(uint destination, out uint index);

    // interfaceId must be the Windows interface GUID already selected by the
    // caller. No configuration is changed and DNS is sent only to addresses
    // Windows reports for that interface. Never interpret Complete=false as a
    // successful safety check.
    public static async Task<ConnectivityReport> CheckAsync(string interfaceId, TimeSpan? timeout = null)
    {
        var unavailable = new ConnectivityReport(ProbeState.Unknown, ProbeState.Unknown,
            ProbeState.Unknown, ProbeState.Unknown, 0, 0, false,
            "無法確認指定 Wi-Fi 的路由或探測結果；不代表整體網路一定中斷。");
        try
        {
            if (!OperatingSystem.IsWindows() || !Guid.TryParse(interfaceId, out var requested)) return unavailable;
            var matches = NetworkInterface.GetAllNetworkInterfaces().Where(x => Guid.TryParse(x.Id, out var id) && id == requested).ToArray();
            if (matches.Length != 1 || matches[0].NetworkInterfaceType != NetworkInterfaceType.Wireless80211) return unavailable;
            var nic = matches[0];
            if (nic.OperationalStatus != OperationalStatus.Up)
                return unavailable with { Wifi = ProbeState.Failed, Explanation = "指定的 Wi-Fi 網卡目前未連線；其他網路連線狀態未知。" };
            var props = nic.GetIPProperties();
            var index = props.GetIPv4Properties()?.Index;
            var local = props.UnicastAddresses.Select(x => x.Address).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(x) && !x.ToString().StartsWith("169.254.", StringComparison.Ordinal));
            var servers = props.DnsAddresses.Where(x => x.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(x) && !x.Equals(IPAddress.Any)).Distinct().Take(2).ToArray();
            var gateway = props.GatewayAddresses.Select(x => x.Address).FirstOrDefault(x => x.AddressFamily == AddressFamily.InterNetwork && !x.Equals(IPAddress.Any));
            if (index is null || local is null || servers.Length == 0 || gateway is null || !UsesInterface(gateway, index.Value))
                return unavailable with { Wifi = ProbeState.Passed, Explanation = "Wi-Fi 網卡已啟用，但無法確認 IPv4 閘道、DNS 或路由，探測結果未知。" };
            var bounded = timeout ?? TimeSpan.FromSeconds(12);
            if (bounded <= TimeSpan.Zero) return unavailable with { Wifi = ProbeState.Passed };
            if (bounded > TimeSpan.FromSeconds(20)) bounded = TimeSpan.FromSeconds(20);
            using var deadline = new CancellationTokenSource(bounded);
            var dnsTasks = Targets.Select(t => ResolveAsync(t, servers, local, index.Value, deadline.Token)).ToArray();
            var answers = await Task.WhenAll(dnsTasks).ConfigureAwait(false);
            var dnsCount = answers.Count(x => x.Length > 0);
            var httpsTasks = Targets.Select((t, i) => CheckHttpsAsync(t, answers[i], local, index.Value, deadline.Token)).ToArray();
            var httpsCount = (await Task.WhenAll(httpsTasks).ConfigureAwait(false)).Count(x => x);
            // Do not carry observations across a connection or route change.
            var after = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(x => Guid.TryParse(x.Id, out var id) && id == requested);
            if (after is null || after.OperationalStatus != OperationalStatus.Up || after.NetworkInterfaceType != NetworkInterfaceType.Wireless80211 ||
                !after.GetIPProperties().UnicastAddresses.Any(x => x.Address.Equals(local)) || !UsesInterface(gateway, index.Value)) return unavailable;
            // No bound gateway reachability check is available here; a failed
            // ping is not evidence of gateway failure.
            var gatewayState = ProbeState.Unknown;
            // All probes are IPv4 and bypass the Windows resolver/proxy, so
            // they cannot establish overall health or authorize a commit.
            return new ConnectivityReport(ProbeState.Passed, gatewayState,
                dnsCount == Targets.Length ? ProbeState.Passed : ProbeState.Unknown,
                httpsCount == Targets.Length ? ProbeState.Passed : ProbeState.Unknown,
                dnsCount, httpsCount, false,
                "僅完成指定 Wi-Fi 的 IPv4 直接 DNS 與 HTTPS 探測；IPv6、Windows DNS 原則及代理設定未驗證，整體狀態未知。HTTP 403 或 429 代表網站已回應。單一失敗不能判定斷網。");
        }
        catch (Exception)
        {
            return unavailable;
        }
    }

    private static bool UsesInterface(IPAddress destination, int index)
    {
        if (destination.AddressFamily != AddressFamily.InterNetwork) return false;
        var bytes = destination.GetAddressBytes();
        return GetBestInterface(BitConverter.ToUInt32(bytes, 0), out var best) == 0 && best == (uint)index;
    }

    private static Socket CreateSocket(SocketType type, ProtocolType protocol, IPAddress local, int index)
    {
        var socket = new Socket(AddressFamily.InterNetwork, type, protocol);
        try
        {
            socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)IpUnicastIf, IPAddress.HostToNetworkOrder(index));
            socket.Bind(new IPEndPoint(local, 0));
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    private static async Task<IPAddress[]> ResolveAsync(string host, IPAddress[] servers, IPAddress local, int index, CancellationToken token)
    {
        foreach (var server in servers)
        {
            if (token.IsCancellationRequested || !UsesInterface(server, index)) continue;
            try
            {
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                attempt.CancelAfter(TimeSpan.FromSeconds(3));
                var id = (ushort)RandomNumberGenerator.GetInt32(65536);
                var packet = BuildQuery(host, id);
                using var socket = CreateSocket(SocketType.Dgram, ProtocolType.Udp, local, index);
                await socket.ConnectAsync(new IPEndPoint(server, 53), attempt.Token).ConfigureAwait(false);
                await socket.SendAsync(packet, SocketFlags.None, attempt.Token).ConfigureAwait(false);
                var response = new byte[4096];
                var size = await socket.ReceiveAsync(response, SocketFlags.None, attempt.Token).ConfigureAwait(false);
                var addresses = ParseAnswer(response.AsSpan(0, size), id, packet);
                if (addresses.Length > 0) return addresses;
            }
            catch (Exception) { }
        }
        return [];
    }

    private static byte[] BuildQuery(string host, ushort id)
    {
        using var stream = new MemoryStream();
        stream.Write([(byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        foreach (var label in host.Split('.')) { var part = Encoding.ASCII.GetBytes(label); stream.WriteByte((byte)part.Length); stream.Write(part); }
        stream.Write([0, 0, 1, 0, 1]);
        return stream.ToArray();
    }

    private static IPAddress[] ParseAnswer(ReadOnlySpan<byte> data, ushort id, byte[] query)
    {
        if (data.Length < 12 || data[0] != id >> 8 || data[1] != (byte)id || (data[2] & 0x80) == 0 || (data[2] & 2) != 0 || (data[3] & 15) != 0) return [];
        int questions = data[4] * 256 + data[5], answers = data[6] * 256 + data[7], p = 12;
        if (questions != 1 || answers > 128) return [];
        if (data.Length < query.Length || !data.Slice(12, query.Length - 12).SequenceEqual(query.AsSpan(12))) return [];
        if (!SkipName(data, ref p) || p + 4 > data.Length || data[p] != 0 || data[p + 1] != 1 || data[p + 2] != 0 || data[p + 3] != 1) return [];
        p += 4;
        var result = new List<IPAddress>();
        for (var i = 0; i < answers; i++)
        {
            if (!SkipName(data, ref p) || p + 10 > data.Length) return [];
            var type = data[p] * 256 + data[p + 1]; var cls = data[p + 2] * 256 + data[p + 3]; var len = data[p + 8] * 256 + data[p + 9]; p += 10;
            if (p + len > data.Length) return [];
            if (type == 1 && cls == 1 && len == 4) result.Add(new IPAddress(data.Slice(p, 4)));
            p += len;
        }
        return result.Distinct().Take(4).ToArray();
    }

    private static bool SkipName(ReadOnlySpan<byte> data, ref int p)
    {
        for (int i = 0; i < 128 && p < data.Length; i++)
        {
            var length = data[p++];
            if (length == 0) return true;
            if ((length & 0xc0) == 0xc0) { if (p >= data.Length) return false; p++; return true; }
            if ((length & 0xc0) != 0 || p + length > data.Length) return false;
            p += length;
        }
        return false;
    }

    private static async Task<bool> CheckHttpsAsync(string host, IPAddress[] addresses, IPAddress local, int index, CancellationToken token)
    {
        foreach (var address in addresses)
        {
            if (token.IsCancellationRequested || !UsesInterface(address, index)) continue;
            try
            {
                using var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(4), ConnectCallback = async (context, ct) =>
                {
                    if (!string.Equals(context.DnsEndPoint.Host, host, StringComparison.OrdinalIgnoreCase) || context.DnsEndPoint.Port != 443 || !UsesInterface(address, index)) throw new InvalidOperationException();
                    var socket = CreateSocket(SocketType.Stream, ProtocolType.Tcp, local, index);
                    try { await socket.ConnectAsync(new IPEndPoint(address, 443), ct).ConfigureAwait(false); return new NetworkStream(socket, ownsSocket: true); }
                    catch { socket.Dispose(); throw; }
                } };
                using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
                using var attempt = CancellationTokenSource.CreateLinkedTokenSource(token);
                attempt.CancelAfter(TimeSpan.FromSeconds(4));
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://" + host + "/"));
                using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, attempt.Token).ConfigureAwait(false);
                return true; // TLS-valid HTTP response of any status, including 403/429.
            }
            catch (Exception) { }
        }
        return false;
    }
}

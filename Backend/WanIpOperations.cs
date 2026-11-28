using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace SuperLulala.Backend;

internal sealed record WanChangeResult(bool Success, string Message, string? Before, string? After);
internal enum WanActionResult { NotSent, Succeeded, Rejected, Failed }

// A positive discovery result only describes what the local device advertises;
// it does not establish identity or administrative authorisation. The UI must
// obtain the user's explicit authority and disconnect confirmation first.
internal static class WanIpOperations
{
    private const string IpHost = "api.ipify.org";
    private const string HealthHost = "www.cloudflare.com";

    internal static Task<WanChangeResult> ChangeAsync(WanControlTarget target) => ChangeCoreAsync(
        () => RouterDiscovery.IsCurrentTarget(target), () => QueryPublicIpAsync(target),
        action => SendRouterActionAsync(target, action), () => CheckOtherHttpsAsync(target),
        milliseconds => Task.Delay(milliseconds));

    // Dependency injection is internal so tests can exercise failure paths
    // without sending UPnP operations to a real gateway.
    internal static async Task<WanChangeResult> ChangeCoreAsync(Func<bool> targetValid,
        Func<Task<string?>> queryIp, Func<string, Task<WanActionResult>> routerAction,
        Func<Task<bool>> checkOtherHttps, Func<int, Task> delay)
    {
        if (!targetValid())
            return new(false, "Wi-Fi 或閘道已變更，未執行公網 IP 更新。", null, null);
        var before = await queryIp().ConfigureAwait(false);
        if (before is null || !targetValid())
            return new(false, "無法透過指定 Wi-Fi 查到原本的公網 IPv4，未執行更新。", before, null);

        var forceResult = WanActionResult.NotSent;
        var reconnectResult = WanActionResult.NotSent;
        var rejected = false;
        try
        {
            if (targetValid())
                forceResult = await routerAction("ForceTermination").ConfigureAwait(false);
            rejected = forceResult == WanActionResult.Rejected;
        }
        catch (Exception) { }
        finally
        {
            // A request that began transmission may have reached the device
            // even if its response was lost. Do not send another management
            // action when the first was not sent or explicitly unauthorised.
            for (var attempt = 0; attempt < 2 && (forceResult is WanActionResult.Succeeded or WanActionResult.Failed) &&
                reconnectResult != WanActionResult.Succeeded; attempt++)
            {
                if (!targetValid()) break;
                try { reconnectResult = await routerAction("RequestConnection").ConfigureAwait(false); }
                catch (Exception) { }
                if (reconnectResult == WanActionResult.Rejected) { rejected = true; break; }
                if (reconnectResult != WanActionResult.Succeeded && attempt == 0) await delay(1000).ConfigureAwait(false);
            }
        }

        var authorityMessage = rejected ? "路由器拒絕操作，無法確認或取得管理權限。" : "";
        var notSentMessage = forceResult == WanActionResult.NotSent ? "未送出路由器重新連線要求。" : "";
        if (!targetValid())
            return new(false, authorityMessage + notSentMessage + "Wi-Fi 或閘道已變更，無法確認原路由器的連線狀態；公網 IP 變更結果未知。", before, null);
        string? after = null;
        for (var attempt = 0; attempt < 3 && after is null; attempt++)
        {
            if (attempt > 0) await delay(2000).ConfigureAwait(false);
            if (!targetValid()) break;
            after = await queryIp().ConfigureAwait(false);
        }
        if (after is null)
            return new(false, authorityMessage + notSentMessage + "無法確認重新連線後的公網 IP；如網路未恢復，請稍後檢查路由器。", before, null);
        if (string.Equals(before, after, StringComparison.Ordinal))
            return new(false, "公網 IP 未變更。" + authorityMessage + notSentMessage + "路由器或電信商可能沿用原本位址。" +
                (forceResult != WanActionResult.Succeeded || reconnectResult != WanActionResult.Succeeded ? "無法確認路由器已完成重新連線，請檢查網路狀態。" : ""), before, after);
        var healthy = await checkOtherHttps().ConfigureAwait(false);
        if (!targetValid() || forceResult != WanActionResult.Succeeded || reconnectResult != WanActionResult.Succeeded || !healthy)
            return new(false, authorityMessage + notSentMessage + "觀察到公網 IP 不同，但無法確認路由器操作和網路連線均正常，因此未判定成功。", before, after);
        return new(true, "公網 IP 已變更，並已確認 HTTPS 網站有回應。", before, after);
    }

    private static async Task<WanActionResult> SendRouterActionAsync(WanControlTarget target, string action)
    {
        if (!RouterDiscovery.IsCurrentTarget(target)) return WanActionResult.NotSent;
        var progress = new ConnectionProgress();
        using var handler = BoundHandler(target, target.Gateway.ToString(), true, progress);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(5) };
        return await SendSoapAsync(client, target.ControlUri, target.ServiceType, action, () => progress.Connected).ConfigureAwait(false);
    }

    internal static async Task<WanActionResult> SendSoapAsync(HttpClient client, Uri control, string service, string action,
        Func<bool>? connectionEstablished = null)
    {
        if (action is not ("ForceTermination" or "RequestConnection") ||
            !System.Text.RegularExpressions.Regex.IsMatch(service, @"\Aurn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:[1-9][0-9]*\z", System.Text.RegularExpressions.RegexOptions.CultureInvariant)) return WanActionResult.NotSent;
        XNamespace soap = "http://schemas.xmlsoap.org/soap/envelope/";
        XNamespace serviceNs = service;
        var xml = new XDocument(new XElement(soap + "Envelope", new XAttribute(XNamespace.Xmlns + "s", soap),
            new XAttribute(soap + "encodingStyle", "http://schemas.xmlsoap.org/soap/encoding/"),
            new XElement(soap + "Body", new XElement(serviceNs + action, new XAttribute(XNamespace.Xmlns + "u", serviceNs)))));
        using var request = new HttpRequestMessage(HttpMethod.Post, control);
        request.Headers.TryAddWithoutValidation("SOAPACTION", $"\"{service}#{action}\"");
        var content = new TrackedXmlContent(xml.ToString(SaveOptions.DisableFormatting));
        request.Content = content;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            using var response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (response.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) return WanActionResult.Rejected;
            var body = await ReadBoundedAsync(response.Content, 32768, deadline.Token).ConfigureAwait(false);
            using var input = new StringReader(body);
            using var reader = XmlReader.Create(input, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 32768 });
            var document = XDocument.Load(reader);
            var soapBody = document.Root?.Element(soap + "Body");
            var fault = soapBody?.Element(soap + "Fault");
            if (fault is not null && fault.Descendants().Any(x => x.Name.LocalName == "errorCode" && x.Value.Trim() == "606"))
                return WanActionResult.Rejected;
            return response.IsSuccessStatusCode && soapBody is not null && fault is null &&
                soapBody.Element(serviceNs + (action + "Response")) is not null ? WanActionResult.Succeeded : WanActionResult.Failed;
        }
        catch (Exception) { return content.Started || connectionEstablished?.Invoke() == true ? WanActionResult.Failed : WanActionResult.NotSent; }
    }

    private sealed class TrackedXmlContent : HttpContent
    {
        private readonly byte[] bytes;
        internal bool Started { get; private set; }
        internal TrackedXmlContent(string xml)
        {
            bytes = Encoding.UTF8.GetBytes(xml);
            Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("text/xml") { CharSet = "utf-8" };
        }
        protected override bool TryComputeLength(out long length) { length = bytes.Length; return true; }
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        { Started = true; await stream.WriteAsync(bytes).ConfigureAwait(false); }
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken token)
        { Started = true; await stream.WriteAsync(bytes, token).ConfigureAwait(false); }
    }

    private static async Task<string?> QueryPublicIpAsync(WanControlTarget target)
    {
        try
        {
            using var handler = BoundHandler(target, IpHost, false);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            using var response = await client.GetAsync("https://" + IpHost + "/", HttpCompletionOption.ResponseHeadersRead, deadline.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode) return null;
            var text = (await ReadBoundedAsync(response.Content, 128, deadline.Token).ConfigureAwait(false)).Trim();
            return IPAddress.TryParse(text, out var address) && IsPublicIpv4(address) ? address.ToString() : null;
        }
        catch (Exception) { return null; }
    }

    private static async Task<bool> CheckOtherHttpsAsync(WanControlTarget target)
    {
        try
        {
            using var handler = BoundHandler(target, HealthHost, false);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(6) };
            using var response = await client.GetAsync("https://" + HealthHost + "/", HttpCompletionOption.ResponseHeadersRead).ConfigureAwait(false);
            // 403/429 and other HTTP statuses still demonstrate a TLS-valid response.
            return true;
        }
        catch (Exception) { return false; }
    }

    private sealed class ConnectionProgress { internal bool Connected { get; set; } }

    private static SocketsHttpHandler BoundHandler(WanControlTarget target, string allowedHost, bool router,
        ConnectionProgress? progress = null)
    {
        return new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(4),
            ConnectCallback = async (context, token) =>
            {
                if (!string.Equals(context.DnsEndPoint.Host, allowedHost, StringComparison.OrdinalIgnoreCase) ||
                    (!router && context.DnsEndPoint.Port != 443) || !RouterDiscovery.IsCurrentTarget(target))
                    throw new InvalidOperationException();
                var addresses = router ? new[] { target.Gateway } : await Dns.GetHostAddressesAsync(allowedHost, token).ConfigureAwait(false);
                foreach (var address in addresses.Where(x => x.AddressFamily == AddressFamily.InterNetwork &&
                    (router ? x.Equals(target.Gateway) : IsPublicIpv4(x)) && RouterDiscovery.UsesInterface(x, target.InterfaceIndex)))
                {
                    var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                    try
                    {
                        socket.SetSocketOption(SocketOptionLevel.IP, (SocketOptionName)31, IPAddress.HostToNetworkOrder(target.InterfaceIndex));
                        socket.Bind(new IPEndPoint(target.LocalAddress, 0));
                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), token).ConfigureAwait(false);
                        if (progress is not null) progress.Connected = true;
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (Exception) { socket.Dispose(); }
                }
                throw new HttpRequestException();
            } };
    }

    private static async Task<string> ReadBoundedAsync(HttpContent content, int limit, CancellationToken token)
    {
        if (content.Headers.ContentLength > limit) throw new InvalidOperationException();
        using var stream = await content.ReadAsStreamAsync(token).ConfigureAwait(false);
        using var data = new MemoryStream();
        var buffer = new byte[1024];
        while (true)
        {
            var count = await stream.ReadAsync(buffer, token).ConfigureAwait(false);
            if (count == 0) break;
            if (data.Length + count > limit) throw new InvalidOperationException();
            data.Write(buffer, 0, count);
        }
        return Encoding.UTF8.GetString(data.ToArray());
    }

    private static bool IsPublicIpv4(IPAddress ip)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        if (b[0] is 0 or 10 or 127 or >= 224 || b[0] == 169 && b[1] == 254 ||
            b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168 ||
            b[0] == 100 && b[1] is >= 64 and <= 127 || b[0] == 198 && b[1] is 18 or 19 ||
            b[0] == 192 && b[1] == 0 && b[2] is 0 or 2 || b[0] == 198 && b[1] == 51 && b[2] == 100 ||
            b[0] == 203 && b[1] == 0 && b[2] == 113) return false;
        return true;
    }
}

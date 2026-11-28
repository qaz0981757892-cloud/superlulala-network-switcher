using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace SuperLulala.Backend;

internal sealed record WanControlTarget(Guid AdapterId, IPAddress LocalAddress, IPAddress Gateway,
    int InterfaceIndex, Uri ControlUri, string ServiceType, Uri DescriptionUri);
internal sealed record WanDiscoveryResult(WanControlTarget? Target, string Explanation);
internal sealed record WanServiceDescription(string ServiceType, Uri ScpdUri, Uri ControlUri);
internal sealed record WanDiscoveryEvidence(int Locations, int Descriptions, int DescriptionFailures,
    int Services, int ServiceDescriptions, int ServiceFailures, int Candidates);

public static partial class RouterDiscovery
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern uint GetBestInterface(uint destination, out uint index);

    internal static bool UsesInterface(IPAddress destination, int index) =>
        destination.AddressFamily == AddressFamily.InterNetwork &&
        GetBestInterface(BitConverter.ToUInt32(destination.GetAddressBytes(), 0), out var selected) == 0 && selected == (uint)index;

    private static bool SameSubnet(IPAddress local, IPAddress gateway, int prefix)
    {
        if (prefix < 1 || prefix > 30) return false;
        var a = local.GetAddressBytes(); var b = gateway.GetAddressBytes();
        for (var bit = 0; bit < prefix; bit++)
            if ((a[bit / 8] & (0x80 >> (bit % 8))) != (b[bit / 8] & (0x80 >> (bit % 8)))) return false;
        return !local.Equals(gateway);
    }

    internal static bool TryWifiContext(Guid adapterId, out IPAddress local, out IPAddress gateway, out int index)
    {
        local = IPAddress.Any; gateway = IPAddress.Any; index = 0;
        try
        {
            var list = NetworkInterface.GetAllNetworkInterfaces().Where(n => Guid.TryParse(n.Id, out var id) && id == adapterId &&
                n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && n.OperationalStatus == OperationalStatus.Up).ToArray();
            if (list.Length != 1 || WlanAssociation.GetState(adapterId) != WlanAssociationState.Connected) return false;
            var props = list[0].GetIPProperties();
            var addresses = props.UnicastAddresses.Where(x => IsUsableIpv4(x.Address)).ToArray();
            var gateways = props.GatewayAddresses.Select(x => x.Address).Where(IsUsableIpv4).Distinct().ToArray();
            index = props.GetIPv4Properties()?.Index ?? 0;
            if (index <= 0 || addresses.Length != 1 || gateways.Length != 1) return false;
            local = addresses[0].Address; gateway = gateways[0];
            return SameSubnet(local, gateway, addresses[0].PrefixLength) && UsesInterface(gateway, index);
        }
        catch (Exception) { return false; }
    }

    internal static bool IsCurrentTarget(WanControlTarget target) =>
        TryWifiContext(target.AdapterId, out var local, out var gateway, out var index) &&
        index == target.InterfaceIndex && local.Equals(target.LocalAddress) && gateway.Equals(target.Gateway) &&
        IsTrustedGatewayUri(target.ControlUri, target.DescriptionUri, gateway);

    internal static async Task<WanDiscoveryResult> DiscoverControlAsync(Guid adapterId, CancellationToken token = default)
    {
        const string failed = "無法完成路由器設備偵測；未變更路由器。";
        try
        {
            if (!TryWifiContext(adapterId, out var local, out var gateway, out var index))
                return new(null, "無法唯一確認已連線 Wi-Fi 與直接閘道；未變更路由器。");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            var ssdp = new SsdpEvidence();
            var locations = await FindDescriptionsAsync(local, gateway, index, deadline.Token, ssdp).ConfigureAwait(false);
            if (locations.Count == 0) return new(null, ssdp.ExplainNoAcceptedLocations());
            var candidates = new Dictionary<(string Service, Uri Control), Uri>();
            var descriptions = 0; var descriptionFailures = 0; var services = 0; var serviceDescriptions = 0; var serviceFailures = 0;
            foreach (var location in locations)
            {
                XDocument xml;
                try
                {
                    xml = await ReadXmlAsync(location, location, local, gateway, index, deadline.Token).ConfigureAwait(false);
                    descriptions++;
                }
                catch (Exception e) when (e is not OperationCanceledException) { descriptionFailures++; continue; }
                foreach (var service in ParseWanServices(xml, location, gateway))
                {
                    services++;
                    try
                    {
                        var actions = await ReadXmlAsync(service.ScpdUri, location, local, gateway, index, deadline.Token).ConfigureAwait(false);
                        serviceDescriptions++;
                        var names = actions.Descendants().Where(x => x.Name.LocalName == "action")
                            .Select(x => x.Elements().FirstOrDefault(y => y.Name.LocalName == "name")?.Value.Trim()).ToHashSet(StringComparer.Ordinal);
                        if (names.Contains("ForceTermination") && names.Contains("RequestConnection")) candidates.TryAdd((service.ServiceType, service.ControlUri), location);
                    }
                    catch (Exception e) when (e is not OperationCanceledException) { serviceFailures++; }
                }
            }
            var evidence = new WanDiscoveryEvidence(locations.Count, descriptions, descriptionFailures, services, serviceDescriptions, serviceFailures, candidates.Count);
            var reason = ExplainWanDiscovery(evidence);
            if (reason != null) return new(null, reason);
            var candidate = candidates.Single();
            var target = new WanControlTarget(adapterId, local, gateway, index, candidate.Key.Control, candidate.Key.Service, candidate.Value);
            return IsCurrentTarget(target) ? new(target, "設備列有重新連線動作；管理權限需由使用者確認。") : new(null, "Wi-Fi 或直接閘道在偵測時發生變化，未變更路由器。");
        }
        catch (OperationCanceledException) { return new(null, token.IsCancellationRequested ? "設備偵測已取消；未變更路由器。" : "設備偵測逾時，無法確認路由器功能；未變更路由器。"); }
        catch (Exception) { return new(null, failed); }
    }

    // Null means that exactly one candidate was completely inspected. A failed
    // description may conceal another WAN service, so it cannot be ignored when
    // deciding whether the candidate is unique.
    internal static string? ExplainWanDiscovery(WanDiscoveryEvidence e)
    {
        const string unchanged = "未變更路由器。";
        if (e.Locations == 0) return "未取得符合直接閘道限制的 UPnP 回應，無法判定設備是否支援。" + unchanged;
        if (e.Descriptions == 0) return "已收到閘道回應，但無法讀取或解析設備描述。" + unchanged;
        if (e.Candidates > 1) return "設備列出多個具有重新連線動作的 WAN 服務，無法安全確認目前使用的服務。" + unchanged;
        if (e.DescriptionFailures > 0 || e.ServiceFailures > 0)
            return "部分設備或 WAN 服務描述無法讀取，無法確認唯一可用的重新連線方式。" + unchanged;
        if (e.Services == 0) return "已讀取設備描述，但無法確認 WAN 連線服務或控制網址。" + unchanged;
        if (e.ServiceDescriptions == 0) return "已找到 WAN 服務，但無法讀取其服務描述。" + unchanged;
        if (e.Candidates == 0) return "設備的 WAN 服務描述未同時列出必要的終止與重新連線動作，無法安全執行。" + unchanged;
        return e.Candidates == 1 ? null : "無法確認唯一的 WAN 管理服務。" + unchanged;
    }

    internal static IReadOnlyList<WanServiceDescription> ParseWanServices(XDocument xml, Uri location, IPAddress gateway)
    {
        if (!IsGatewayLocation(location, gateway)) return [];
        var rootDevices = xml.Root?.Elements().Where(x => x.Name.LocalName == "device").ToArray() ?? [];
        if (rootDevices.Length != 1) return [];
        var deviceTypes = rootDevices[0].Elements().Where(x => x.Name.LocalName == "deviceType").Select(x => x.Value.Trim()).ToArray();
        if (deviceTypes.Length != 1 || !Regex.IsMatch(deviceTypes[0], @"\Aurn:schemas-upnp-org:device:InternetGatewayDevice:[1-9][0-9]*\z", RegexOptions.CultureInvariant)) return [];
        var bases = xml.Root?.Elements().Where(x => x.Name.LocalName == "URLBase").Select(x => x.Value.Trim()).ToArray() ?? [];
        if (bases.Length > 1) return [];
        var baseUri = bases.Length == 0 ? location : Uri.TryCreate(bases[0], UriKind.Absolute, out var parsedBase) ? parsedBase : null;
        if (baseUri is null || !IsTrustedGatewayUri(baseUri, location, gateway)) return [];
        var result = new List<WanServiceDescription>();
        foreach (var service in rootDevices[0].Descendants().Where(x => x.Name.LocalName == "service"))
        {
            var types = service.Elements().Where(x => x.Name.LocalName == "serviceType").Select(x => x.Value.Trim()).ToArray();
            var scpds = service.Elements().Where(x => x.Name.LocalName == "SCPDURL").Select(x => x.Value.Trim()).ToArray();
            var controls = service.Elements().Where(x => x.Name.LocalName == "controlURL").Select(x => x.Value.Trim()).ToArray();
            if (types.Length != 1 || scpds.Length != 1 || controls.Length != 1 ||
                !Regex.IsMatch(types[0], @"\Aurn:schemas-upnp-org:service:WAN(?:IP|PPP)Connection:[1-9][0-9]*\z", RegexOptions.CultureInvariant) ||
                string.IsNullOrWhiteSpace(scpds[0]) || string.IsNullOrWhiteSpace(controls[0]) ||
                !Uri.TryCreate(baseUri, scpds[0], out var scpd) || !Uri.TryCreate(baseUri, controls[0], out var control) ||
                !IsTrustedGatewayUri(scpd, location, gateway) || !IsTrustedGatewayUri(control, location, gateway)) continue;
            result.Add(new(types[0], scpd, control));
        }
        return result;
    }
}

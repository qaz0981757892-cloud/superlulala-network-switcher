using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace SuperLulala.Backend;

internal sealed record WanControlTarget(Guid AdapterId, IPAddress LocalAddress, IPAddress Gateway,
    int InterfaceIndex, Uri ControlUri, string ServiceType);
internal sealed record WanDiscoveryResult(WanControlTarget? Target, string Explanation);
internal sealed record WanServiceDescription(string ServiceType, Uri ScpdUri, Uri ControlUri);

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
        IsGatewayUri(target.ControlUri, gateway);

    internal static async Task<WanDiscoveryResult> DiscoverControlAsync(Guid adapterId, CancellationToken token = default)
    {
        var notFound = new WanDiscoveryResult(null, "無法確認直接閘道提供可用的 UPnP WAN 重新連線服務；未變更路由器。");
        try
        {
            if (!TryWifiContext(adapterId, out var local, out var gateway, out var index))
                return new(null, "無法唯一確認已連線 Wi-Fi 與直接閘道；未變更路由器。");
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            var locations = await FindDescriptionsAsync(local, gateway, deadline.Token).ConfigureAwait(false);
            var candidates = new HashSet<(string Service, Uri Control)>();
            foreach (var location in locations)
            {
                try
                {
                    var xml = await ReadXmlAsync(location, local, gateway, index, deadline.Token).ConfigureAwait(false);
                    foreach (var service in ParseWanServices(xml, location, gateway))
                    {
                        var actions = await ReadXmlAsync(service.ScpdUri, local, gateway, index, deadline.Token).ConfigureAwait(false);
                        var names = actions.Descendants().Where(x => x.Name.LocalName == "action")
                            .Select(x => x.Elements().FirstOrDefault(y => y.Name.LocalName == "name")?.Value.Trim()).ToHashSet(StringComparer.Ordinal);
                        if (names.Contains("ForceTermination") && names.Contains("RequestConnection")) candidates.Add((service.ServiceType, service.ControlUri));
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException) { }
            }
            if (candidates.Count != 1) return notFound;
            var candidate = candidates.Single();
            var target = new WanControlTarget(adapterId, local, gateway, index, candidate.Control, candidate.Service);
            return IsCurrentTarget(target) ? new(target, "設備列有重新連線動作；管理權限需由使用者確認。") : notFound;
        }
        catch (Exception) { return notFound; }
    }

    internal static IReadOnlyList<WanServiceDescription> ParseWanServices(XDocument xml, Uri location, IPAddress gateway)
    {
        if (!IsGatewayUri(location, gateway)) return [];
        var rootDevices = xml.Root?.Elements().Where(x => x.Name.LocalName == "device").ToArray() ?? [];
        if (rootDevices.Length != 1) return [];
        var deviceTypes = rootDevices[0].Elements().Where(x => x.Name.LocalName == "deviceType").Select(x => x.Value.Trim()).ToArray();
        if (deviceTypes.Length != 1 || !Regex.IsMatch(deviceTypes[0], @"\Aurn:schemas-upnp-org:device:InternetGatewayDevice:[1-9][0-9]*\z", RegexOptions.CultureInvariant)) return [];
        var bases = xml.Root?.Elements().Where(x => x.Name.LocalName == "URLBase").Select(x => x.Value.Trim()).ToArray() ?? [];
        if (bases.Length > 1) return [];
        var baseUri = bases.Length == 0 ? location : Uri.TryCreate(bases[0], UriKind.Absolute, out var parsedBase) ? parsedBase : null;
        if (baseUri is null || !IsGatewayUri(baseUri, gateway)) return [];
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
                !IsGatewayUri(scpd, gateway) || !IsGatewayUri(control, gateway)) continue;
            result.Add(new(types[0], scpd, control));
        }
        return result;
    }
}

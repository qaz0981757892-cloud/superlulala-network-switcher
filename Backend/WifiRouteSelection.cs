using System.Net.NetworkInformation;

namespace SuperLulala.Backend;

// Only contains route metadata, never addresses or names. The candidate list is
// read from Windows immediately before each decision, not saved between runs.
internal sealed record WifiRouteCandidate(string Family, int Index, long Cost, bool Connected, bool Physical);
internal enum WifiRouteSelectionKind { Selected, NoRoute, Ambiguous, Invalid }
internal sealed record WifiRouteSelection(WifiRouteSelectionKind Kind, string Family, int Index, bool Physical);
internal sealed record WifiPhysicalAdapter(int Index, Guid Id);
internal sealed record WifiRouteObservation(WifiRouteSelection Route, WifiPhysicalAdapter[] PhysicalAdapters);
internal sealed record OfflineWifiCandidate(Guid Id, bool Physical, bool Wireless, bool Up, WlanAssociationState State);
internal enum OfflineWifiSelectionKind { Selected, None, Ambiguous, Unknown }
internal sealed record OfflineWifiSelection(OfflineWifiSelectionKind Kind, Guid Id);

internal static class WifiRouteSelector
{
    internal static WifiRouteObservation ObserveJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > 1_000_000) throw new FormatException();
        using var document = System.Text.Json.JsonDocument.Parse(json, new System.Text.Json.JsonDocumentOptions { MaxDepth = 5 });
        var root = document.RootElement;
        if (root.ValueKind != System.Text.Json.JsonValueKind.Object) throw new FormatException();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in root.EnumerateObject())
            if (!names.Add(property.Name) || property.Name is not ("Candidates" or "PhysicalAdapters")) throw new FormatException();
        if (names.Count != 2 || !root.TryGetProperty("Candidates", out var routes) ||
            !root.TryGetProperty("PhysicalAdapters", out var indexes) || indexes.ValueKind != System.Text.Json.JsonValueKind.Array || indexes.GetArrayLength() > 4096)
            throw new FormatException();
        var physical = new List<WifiPhysicalAdapter>();
        var seenIndexes = new HashSet<int>();
        var seenGuids = new HashSet<Guid>();
        foreach (var item in indexes.EnumerateArray())
        {
            if (item.ValueKind != System.Text.Json.JsonValueKind.Object) throw new FormatException();
            var fields = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in item.EnumerateObject())
                if (!fields.Add(property.Name) || property.Name is not ("Index" or "Id")) throw new FormatException();
            if (fields.Count != 2 || !item.TryGetProperty("Index", out var indexField) || !indexField.TryGetInt32(out var index) || index <= 0 ||
                !item.TryGetProperty("Id", out var idField) || idField.ValueKind != System.Text.Json.JsonValueKind.String || !Guid.TryParse(idField.GetString(), out var id) || id == Guid.Empty ||
                !seenIndexes.Add(index) || !seenGuids.Add(id)) throw new FormatException();
            physical.Add(new(index, id));
        }
        var candidates = ParseCandidates(routes);
        if (candidates.Any(x => x.Physical != seenIndexes.Contains(x.Index))) throw new FormatException();
        return new(Select(candidates), physical.ToArray());
    }

    // Match stable identity before examining adapter-specific properties.
    // Unrelated adapters can lack an IP family or fail state queries; those
    // failures must not prevent identifying the target adapter.
    internal static T? FindUniqueAdapter<T>(IEnumerable<T> adapters, Guid target, Func<T, Guid?> getId, Func<T, bool> isEligible) where T : class
    {
        if (target == Guid.Empty) return null;
        var matches = adapters.Where(x => getId(x) == target).Take(2).ToArray();
        return matches.Length == 1 && isEligible(matches[0]) ? matches[0] : null;
    }

    internal static NetworkInterface? FindRouteAdapter(IEnumerable<NetworkInterface> adapters, Guid target) =>
        FindUniqueAdapter(adapters, target, x => Guid.TryParse(x.Id, out var id) ? id : null,
            x => x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && x.OperationalStatus == OperationalStatus.Up);

    internal static NetworkInterface[] FindPhysicalWifiAdapters(IEnumerable<NetworkInterface> adapters, IReadOnlySet<Guid> physicalIds) =>
        adapters.Where(x => Guid.TryParse(x.Id, out var id) && physicalIds.Contains(id))
            .Where(x => x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && x.OperationalStatus == OperationalStatus.Up)
            .ToArray();

    internal static WifiRouteSelection SelectJson(string json)
    {
        if (string.IsNullOrWhiteSpace(json) || json.Length > 1_000_000) throw new FormatException();
        using var document = System.Text.Json.JsonDocument.Parse(json, new System.Text.Json.JsonDocumentOptions { MaxDepth = 4 });
        return Select(ParseCandidates(document.RootElement));
    }

    private static List<WifiRouteCandidate> ParseCandidates(System.Text.Json.JsonElement array)
    {
        if (array.ValueKind != System.Text.Json.JsonValueKind.Array || array.GetArrayLength() > 4096) throw new FormatException();
        var candidates = new List<WifiRouteCandidate>();
        foreach (var item in array.EnumerateArray())
        {
            if (item.ValueKind != System.Text.Json.JsonValueKind.Object) throw new FormatException();
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in item.EnumerateObject())
                if (!names.Add(property.Name) || property.Name is not ("Family" or "Index" or "Cost" or "Connected" or "Physical")) throw new FormatException();
            if (names.Count != 5 || !item.TryGetProperty("Family", out var f) || f.ValueKind != System.Text.Json.JsonValueKind.String ||
                !item.TryGetProperty("Index", out var i) || i.ValueKind != System.Text.Json.JsonValueKind.Number || !i.TryGetInt32(out var index) ||
                !item.TryGetProperty("Cost", out var c) || c.ValueKind != System.Text.Json.JsonValueKind.Number || !c.TryGetInt64(out var cost) ||
                !item.TryGetProperty("Connected", out var connected) || connected.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False) ||
                !item.TryGetProperty("Physical", out var physical) || physical.ValueKind is not (System.Text.Json.JsonValueKind.True or System.Text.Json.JsonValueKind.False))
                throw new FormatException();
            candidates.Add(new(f.GetString() ?? "", index, cost, connected.GetBoolean(), physical.GetBoolean()));
        }
        return candidates;
    }

    internal static OfflineWifiSelection SelectOffline(WifiRouteSelection routes, IReadOnlyList<OfflineWifiCandidate> candidates)
    {
        if (routes.Kind != WifiRouteSelectionKind.NoRoute || candidates.Any(x => x is null || x.Id == Guid.Empty) || candidates.Select(x => x.Id).Distinct().Count() != candidates.Count)
            return new(OfflineWifiSelectionKind.Unknown, Guid.Empty);
        var eligible = candidates.Where(x => x.Physical && x.Wireless && x.Up).ToArray();
        if (eligible.Any(x => x.State == WlanAssociationState.Unknown)) return new(OfflineWifiSelectionKind.Unknown, Guid.Empty);
        var connected = eligible.Where(x => x.State == WlanAssociationState.Connected).ToArray();
        return connected.Length switch
        {
            0 => new(OfflineWifiSelectionKind.None, Guid.Empty),
            1 => new(OfflineWifiSelectionKind.Selected, connected[0].Id),
            _ => new(OfflineWifiSelectionKind.Ambiguous, Guid.Empty)
        };
    }

    internal static WifiRouteSelection Select(IReadOnlyList<WifiRouteCandidate> candidates)
    {
        if (candidates.Any(x => x is null || x.Family is not ("IPv4" or "IPv6") || x.Index <= 0 || x.Cost < 0))
            return new(WifiRouteSelectionKind.Invalid, "", 0, false);
        foreach (var family in new[] { "IPv4", "IPv6" })
        {
            var perInterface = candidates.Where(x => x.Connected && x.Family == family)
                .GroupBy(x => x.Index)
                .Select(g => new { Index = g.Key, Cost = g.Min(x => x.Cost), Physical = g.All(x => x.Physical) })
                .OrderBy(x => x.Cost).ToArray();
            if (perInterface.Length == 0) continue;
            if (perInterface.Length > 1 && perInterface[0].Cost == perInterface[1].Cost)
                return new(WifiRouteSelectionKind.Ambiguous, family, 0, false);
            return new(WifiRouteSelectionKind.Selected, family, perInterface[0].Index, perInterface[0].Physical);
        }
        return new(WifiRouteSelectionKind.NoRoute, "", 0, false);
    }
}

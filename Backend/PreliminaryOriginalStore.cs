using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SuperLulala.Backend;

// This stores only an explicitly incomplete observation. It is not connected
// to the app, and must never be used to authorize a network modification.
internal sealed record PreliminaryEnvelope(int SchemaVersion, string Purpose,
    DateTimeOffset SavedAt, OriginalConfigurationSnapshot Observation);

internal sealed class PreliminaryOriginalStore
{
    private const string Purpose = "初步觀察資料，非可還原原始設定";
    private const string Name = "preliminary-observation-v1.json";
    private const int MaxBytes = 2_000_000;
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly JsonSerializerOptions Json = new() { MaxDepth = 32,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private readonly string root;
    private readonly bool testMode;

    private PreliminaryOriginalStore(string root, bool testMode)
    {
        this.root = Path.GetFullPath(root);
        this.testMode = testMode;
    }

    internal static PreliminaryOriginalStore Create() => new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "SuperLulalaNetworkSwitcher-Preliminary"), false);

#if DEBUG
    // Test-only path override: work/ can have an untrusted parent ACL. It must
    // not be compiled into a production build or treated as production security.
    internal static PreliminaryOriginalStore CreateForTesting(string root) => new(root, true);
#endif

    internal void SaveFirst(OriginalConfigurationSnapshot snapshot)
    {
        ValidateSnapshot(snapshot);
        EnsureRoot();
        var destination = Path.Combine(root, Name);
        var tmp = Path.Combine(root, "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var security = FileSecurity();
            using (var file = new FileInfo(tmp).Create(FileMode.CreateNew,
                FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, security))
            {
                JsonSerializer.Serialize(file, new PreliminaryEnvelope(1, Purpose, DateTimeOffset.UtcNow, snapshot), Json);
                file.Flush(true);
                if (file.Length > MaxBytes) throw new InvalidOperationException("觀察資料超過大小上限。");
            }
            VerifyFile(tmp);
            // Move within one volume without overwrite: two simultaneous first
            // writers may race, but only one wins and existing data is unchanged.
            File.Move(tmp, destination, false);
            VerifyFile(destination);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    internal PreliminaryEnvelope Load()
    {
        EnsureRoot();
        var path = Path.Combine(root, Name);
        VerifyFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            4096, FileOptions.SequentialScan);
        if (file.Length <= 0 || file.Length > MaxBytes) throw new InvalidOperationException("觀察資料大小不正確。");
        var envelope = JsonSerializer.Deserialize<PreliminaryEnvelope>(file, Json)
            ?? throw new InvalidOperationException("無法讀取觀察資料。");
        if (envelope.SchemaVersion != 1 || envelope.Purpose != Purpose || envelope.SavedAt == default)
            throw new InvalidOperationException("觀察資料格式不受支援。");
        ValidateSnapshot(envelope.Observation);
        return envelope;
    }

    private static void ValidateSnapshot(OriginalConfigurationSnapshot? s)
    {
        if (s is null || s.SchemaVersion != 1 || s.CapturedAt == default || s.Adapter is null ||
            s.Adapter.InterfaceGuid == Guid.Empty || !s.Adapter.HardwareInterface || s.Adapter.Ipv4Index == 0 || s.Adapter.Ipv6Index == 0 ||
            string.IsNullOrWhiteSpace(s.Adapter.PnpDeviceId) || s.Interfaces is null || s.Addresses is null ||
            s.Routes is null || s.Dns is null || s.Dns.AdapterId != s.Adapter.InterfaceGuid ||
            s.Dns.Ipv4 is null || s.Dns.Ipv6 is null || s.Dns.Ipv4.Servers is null || s.Dns.Ipv6.Servers is null ||
            s.UnverifiedAreas is null || s.UnverifiedAreas.Length == 0 ||
            s.Interfaces.Length > 128 || s.Addresses.Length > 4096 || s.Routes.Length > 8192 ||
            s.Interfaces.Any(x => x is null) || s.Addresses.Any(x => x is null) || s.Routes.Any(x => x is null) ||
            s.UnverifiedAreas.Any(string.IsNullOrWhiteSpace))
            throw new InvalidOperationException("觀察資料格式或內容不完整。");
        if (s.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.Index == s.Adapter.Ipv4Index) != 1 ||
            s.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.Index == s.Adapter.Ipv6Index) != 1 ||
            !ValidDns(s.Dns.Ipv4, System.Net.Sockets.AddressFamily.InterNetwork) ||
            !ValidDns(s.Dns.Ipv6, System.Net.Sockets.AddressFamily.InterNetworkV6))
            throw new InvalidOperationException("觀察資料的 DNS 或網卡家族不完整。");
        if (s.Interfaces.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                                  !ValidIndex(x.Family, x.Index, s.Adapter)) ||
            s.Addresses.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                                 !ValidIndex(x.Family, x.Index, s.Adapter) || !ValidAddress(x.Family, x.Address) ||
                                 x.PrefixLength > (x.Family == "IPv4" ? 32 : 128)) ||
            s.Routes.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                              !ValidIndex(x.Family, x.Index, s.Adapter) ||
                              !ValidPrefix(x.Family, x.DestinationPrefix) || !ValidAddress(x.Family, x.NextHop)))
            throw new InvalidOperationException("觀察資料包含無法辨識的設定。");
    }

    private static bool ValidIndex(string family, uint index, OriginalAdapterIdentity adapter) =>
        family == "IPv4" && index == adapter.Ipv4Index || family == "IPv6" && index == adapter.Ipv6Index;

    private static bool ValidAddress(string family, string? address) => System.Net.IPAddress.TryParse(address, out var ip) &&
        ip.AddressFamily == (family == "IPv4" ? System.Net.Sockets.AddressFamily.InterNetwork : System.Net.Sockets.AddressFamily.InterNetworkV6);

    private static bool ValidPrefix(string family, string? prefix)
    {
        var parts = prefix?.Split('/');
        return parts is { Length: 2 } && ValidAddress(family, parts[0]) && byte.TryParse(parts[1], out var length) &&
               length <= (family == "IPv4" ? 32 : 128);
    }

    private static bool ValidDns(DnsFamily value, System.Net.Sockets.AddressFamily family) =>
        value.Servers.Length <= 64 && (value.Automatic ? value.Servers.Length == 0 : value.Servers.Length > 0) &&
        value.Servers.All(x => System.Net.IPAddress.TryParse(x, out var ip) && ip.AddressFamily == family);

    private void EnsureRoot()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("僅支援 Windows。");
        var parent = Directory.GetParent(root) ?? throw new InvalidOperationException("無法確認資料夾位置。");
        for (DirectoryInfo? item = parent; item is not null; item = item.Parent)
        {
            item.Refresh();
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("資料夾路徑的安全性無法確認。");
            if (!testMode) CheckAncestor(item);
        }
        var dir = new DirectoryInfo(root);
        if (!dir.Exists) dir.Create(DirectorySecurity());
        dir.Refresh();
        if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("資料夾的安全性無法確認。");
        VerifyAcl(dir.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access));
    }

    private static void CheckAncestor(DirectoryInfo ancestor)
    {
        var acl = ancestor.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner != Admins && owner != SystemSid && owner != TrustedInstaller)
            throw new InvalidOperationException("上層資料夾的擁有者不安全。");
        const FileSystemRights dangerous = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                                           FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow || (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (sid != Admins && sid != SystemSid && (rule.FileSystemRights & dangerous) != 0)
                throw new InvalidOperationException("上層資料夾的存取權限不安全。");
        }
    }

    private static void VerifyFile(string path)
    {
        var file = new FileInfo(path);
        file.Refresh();
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidOperationException("觀察資料檔案的安全性無法確認。");
        VerifyAcl(file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access));
    }

    private static void VerifyAcl(FileSystemSecurity acl)
    {
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner != Admins && owner != SystemSid || !acl.AreAccessRulesProtected)
            throw new InvalidOperationException("觀察資料的擁有者或權限不安全。");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType == AccessControlType.Allow && sid != Admins && sid != SystemSid)
                throw new InvalidOperationException("觀察資料的存取權限不安全。");
        }
    }

    private static DirectorySecurity DirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false); security.SetOwner(Admins);
        var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    private static FileSecurity FileSecurity()
    {
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false); security.SetOwner(Admins);
        security.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, AccessControlType.Allow));
        return security;
    }
}

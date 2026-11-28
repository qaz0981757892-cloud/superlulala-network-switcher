using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SuperLulala.Backend;

// The first successfully recorded configuration is never overwritten.
internal sealed record BaselineEnvelope(int SchemaVersion, string Purpose,
    DateTimeOffset SavedAt, OriginalConfigurationSnapshot Snapshot, bool? IpRestoreVerified = null);

internal sealed class BaselineStore
{
    private const string Purpose = "超級嚕啦啦換網路版首次原始設定";
    private const string Name = "original-configuration-v1.json";
    private const int MaxBytes = 2_000_000;
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly JsonSerializerOptions Json = new() { MaxDepth = 32,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow };
    private readonly string root;
    private readonly bool testMode;

    private BaselineStore(string root, bool testMode)
    {
        this.root = Path.GetFullPath(root);
        this.testMode = testMode;
    }

    internal static BaselineStore Create() => new(Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "SuperLulalaNetworkSwitcher-Original"), false);

    internal bool Exists() => File.Exists(Path.Combine(root, Name));

#if DEBUG
    // Test-only path override: work/ can have an untrusted parent ACL. It must
    // not be compiled into a production build or treated as production security.
    internal static BaselineStore CreateForTesting(string root) => new(root, true);
#endif

    internal void SaveFirst(OriginalConfigurationSnapshot snapshot, bool ipRestoreVerified)
    {
        ValidateSnapshot(snapshot);
        if (ipRestoreVerified) IpConfiguration.EnsureRestorable(snapshot);
        EnsureRoot();
        var destination = Path.Combine(root, Name);
        var tmp = Path.Combine(root, "." + Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            var security = FileSecurity();
            using (var file = new FileInfo(tmp).Create(FileMode.CreateNew,
                FileSystemRights.Write, FileShare.None, 4096, FileOptions.WriteThrough, security))
            {
                JsonSerializer.Serialize(file, new BaselineEnvelope(2, Purpose, DateTimeOffset.UtcNow, snapshot, ipRestoreVerified), Json);
                file.Flush(true);
                if (file.Length > MaxBytes) throw new InvalidOperationException("原始設定超過大小上限。");
            }
            VerifyFile(tmp);
            // Move within one volume without overwrite: two simultaneous first
            // writers may race, but only one wins and existing data is unchanged.
            File.Move(tmp, destination, false);
            VerifyFile(destination);
        }
        finally { try { File.Delete(tmp); } catch { } }
    }

    internal BaselineEnvelope Load()
    {
        EnsureRoot();
        var path = Path.Combine(root, Name);
        VerifyFile(path);
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            4096, FileOptions.SequentialScan);
        if (file.Length <= 0 || file.Length > MaxBytes) throw new InvalidOperationException("原始設定大小不正確。");
        return Parse(file);
    }

    internal static BaselineEnvelope Parse(Stream file)
    {
        var envelope = JsonSerializer.Deserialize<BaselineEnvelope>(file, Json)
            ?? throw new InvalidOperationException("無法讀取原始設定。");
        if (envelope.Purpose != Purpose || envelope.SavedAt == default ||
            (envelope.SchemaVersion == 1 && envelope.IpRestoreVerified is not null) ||
            (envelope.SchemaVersion == 2 && envelope.IpRestoreVerified is null) ||
            envelope.SchemaVersion is not (1 or 2))
            throw new InvalidOperationException("原始設定格式不受支援。");
        ValidateSnapshot(envelope.Snapshot);
        // Version 1 saved any snapshot that passed EnsureRestorable only after
        // comparing both captures. A DNS-only v1 snapshot could also exist,
        // but it still fails EnsureRestorable at the point of IP use.
        return envelope.SchemaVersion == 1 ? envelope with { IpRestoreVerified = true } : envelope;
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
            throw new InvalidOperationException("原始設定格式或內容不完整。");
        if (s.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv4" && x.Index == s.Adapter.Ipv4Index) != 1 ||
            s.Interfaces.Count(x => x.Store == "ActiveStore" && x.Family == "IPv6" && x.Index == s.Adapter.Ipv6Index) != 1 ||
            !ValidDns(s.Dns.Ipv4, System.Net.Sockets.AddressFamily.InterNetwork) ||
            !ValidDns(s.Dns.Ipv6, System.Net.Sockets.AddressFamily.InterNetworkV6))
            throw new InvalidOperationException("原始設定的 DNS 或網卡家族不完整。");
        if (s.Interfaces.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                                  !ValidIndex(x.Family, x.Index, s.Adapter)) ||
            s.Addresses.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                                 !ValidIndex(x.Family, x.Index, s.Adapter) || !ValidAddress(x.Family, x.Address) ||
                                 x.PrefixLength > (x.Family == "IPv4" ? 32 : 128)) ||
            s.Routes.Any(x => x.Store is not ("ActiveStore" or "PersistentStore") ||
                              !ValidIndex(x.Family, x.Index, s.Adapter) ||
                              !ValidPrefix(x.Family, x.DestinationPrefix) || !ValidAddress(x.Family, x.NextHop)))
            throw new InvalidOperationException("原始設定包含無法辨識的設定。");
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
            throw new InvalidOperationException("原始設定檔案的安全性無法確認。");
        VerifyAcl(file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access));
    }

    private static void VerifyAcl(FileSystemSecurity acl)
    {
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner != Admins && owner != SystemSid || !acl.AreAccessRulesProtected)
            throw new InvalidOperationException("原始設定的擁有者或權限不安全。");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType == AccessControlType.Allow && sid != Admins && sid != SystemSid)
                throw new InvalidOperationException("原始設定的存取權限不安全。");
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

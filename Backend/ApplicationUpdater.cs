using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SuperLulala.Backend;

public sealed record UpdateInfo(string Version, string DownloadUrl, long Size, string Sha256, string ReleaseNotes);
public sealed record UpdateCheck(bool Available, string CurrentVersion, UpdateInfo? Update, string Message);
public sealed record UpdateInstallResult(bool Started, string Message);

/// <summary>Manual updates only; no password, network configuration or log is uploaded.</summary>
public static class ApplicationUpdater
{
    private const string Repository = "qaz0981757892-cloud/superlulala-network-switcher";
    private const string AssetPrefix = "SuperLulala-Network-Switcher-";
    private const long MaximumBytes = 300L * 1024 * 1024;
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemAccount = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    private static readonly Regex TagPattern = new(@"^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", RegexOptions.CultureInvariant);
    private static readonly Regex DigestPattern = new(@"^[0-9a-f]{64}$", RegexOptions.CultureInvariant);
    private static readonly HttpClient Http = CreateHttp();
    private static readonly SemaphoreSlim CheckGate = new(1, 1);
    private static DateTimeOffset retryAfter = DateTimeOffset.MinValue;
    private static UpdateCheck? cachedUpdate;

    private static HttpClient CreateHttp()
    {
        var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromMinutes(10) };
        client.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SuperLulala-Network-Switcher", "1.0"));
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        return client;
    }

    private static Version CurrentVersion() => Assembly.GetEntryAssembly()?.GetName().Version is { } v
        ? new Version(v.Major, v.Minor, Math.Max(0, v.Build)) : new Version(0, 0, 0);

    private static string SafeReleaseNotes(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return "此版本沒有提供更新說明。";
        var output = new StringBuilder();
        foreach (var ch in input)
        {
            if (output.Length >= 6000) { output.Append("\n（更新說明過長，已截短。）"); break; }
            if (ch is '\n' or '\r' or '\t' || (!char.IsControl(ch) && char.GetUnicodeCategory(ch) != System.Globalization.UnicodeCategory.Format))
                output.Append(ch);
        }
        return output.Length == 0 ? "此版本沒有提供更新說明。" : output.ToString();
    }

    internal static UpdateCheck ParseRelease(string json, Version current)
    {
        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 32 });
        var root = doc.RootElement;
        if (root.GetProperty("draft").GetBoolean() || root.GetProperty("prerelease").GetBoolean())
            throw new InvalidOperationException();
        var tag = root.GetProperty("tag_name").GetString() ?? "";
        if (!TagPattern.IsMatch(tag) || !Version.TryParse(tag[1..], out var latest)) throw new InvalidOperationException();
        var currentText = "v" + current.ToString(3);
        if (latest <= current) return new(false, currentText, null, "目前已是最新版。" );
        var expectedName = AssetPrefix + tag + ".exe";
        var matches = root.GetProperty("assets").EnumerateArray().Where(x => x.GetProperty("name").GetString() == expectedName).ToArray();
        if (matches.Length != 1) throw new InvalidOperationException();
        var asset = matches[0];
        var size = asset.GetProperty("size").GetInt64();
        var digest = asset.GetProperty("digest").GetString() ?? "";
        var url = asset.GetProperty("browser_download_url").GetString() ?? "";
        if (!digest.StartsWith("sha256:", StringComparison.Ordinal) || !DigestPattern.IsMatch(digest[7..]) ||
            size <= 0 || size > MaximumBytes || url != $"https://github.com/{Repository}/releases/download/{tag}/{expectedName}")
            throw new InvalidOperationException();
        var notes = root.TryGetProperty("body", out var body) && body.ValueKind == JsonValueKind.String ? body.GetString() : null;
        return new(true, currentText, new UpdateInfo(tag, url, size, digest[7..], SafeReleaseNotes(notes)), $"發現新版 {tag}。下載驗證完成後程式會重新啟動。");
    }

    public static async Task<UpdateCheck> CheckAsync(CancellationToken cancellationToken = default)
    {
        var current = CurrentVersion();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        var entered = false;
        try
        {
            await CheckGate.WaitAsync(ct);
            entered = true;
            if (DateTimeOffset.UtcNow < retryAfter)
                return new(false, "v" + current.ToString(3), null, "更新檢查暫時受限，程式稍後會再試。現有程式未變更。");
            using var request = new HttpRequestMessage(HttpMethod.Head, $"https://github.com/{Repository}/releases/latest");
            using var latestResponse = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            if ((int)latestResponse.StatusCode is 403 or 429) { RememberRetry(latestResponse); throw new InvalidOperationException(); }
            if ((int)latestResponse.StatusCode is not (301 or 302 or 303 or 307 or 308)) throw new InvalidOperationException();
            var location = latestResponse.Headers.Location ?? throw new InvalidOperationException();
            var release = location.IsAbsoluteUri ? location : new Uri(new Uri("https://github.com"), location);
            var prefix = $"/{Repository}/releases/tag/";
            if (release.Scheme != Uri.UriSchemeHttps || !release.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
                !release.IsDefaultPort || !string.IsNullOrEmpty(release.UserInfo) || !release.AbsolutePath.StartsWith(prefix, StringComparison.Ordinal)) throw new InvalidOperationException();
            var tag = release.AbsolutePath[prefix.Length..];
            if (!TagPattern.IsMatch(tag) || !Version.TryParse(tag[1..], out var version)) throw new InvalidOperationException();
            if (version <= current) return new(false, "v" + current.ToString(3), null, "目前已是最新版。");
            if (cachedUpdate?.Update?.Version == tag) return cachedUpdate;
            using var response = await Http.GetAsync($"https://api.github.com/repos/{Repository}/releases/latest", HttpCompletionOption.ResponseHeadersRead, ct);
            if ((int)response.StatusCode is 403 or 429) { RememberRetry(response); throw new InvalidOperationException(); }
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is > 1_000_000) throw new InvalidOperationException();
            await using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var data = new MemoryStream();
            var buf = new byte[8192]; int count;
            while ((count = await stream.ReadAsync(buf, ct)) != 0)
            {
                if (data.Length + count > 1_000_000) throw new InvalidOperationException();
                data.Write(buf, 0, count);
            }
            var result = ParseRelease(Encoding.UTF8.GetString(data.ToArray()), current);
            if (result.Update?.Version != tag) throw new InvalidOperationException();
            cachedUpdate = result;
            return result;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch { return new(false, "v" + current.ToString(3), null, "無法檢查更新，請確認網路連線後再試。現有程式未變更。"); }
        finally { if (entered) CheckGate.Release(); }
    }

    private static void RememberRetry(HttpResponseMessage response)
    {
        var now = DateTimeOffset.UtcNow;
        var reset = response.Headers.TryGetValues("X-RateLimit-Reset", out var values) ? values.FirstOrDefault() : null;
        retryAfter = ComputeRetryAfter(now, response.Headers.RetryAfter, reset);
    }

    internal static DateTimeOffset ComputeRetryAfter(DateTimeOffset now, RetryConditionHeaderValue? header, string? reset)
    {
        var requested = header?.Date ?? (header?.Delta is TimeSpan d ? now + d : now.AddMinutes(5));
        if (long.TryParse(reset, out var seconds))
        {
            try { var rateLimit = DateTimeOffset.FromUnixTimeSeconds(seconds); if (rateLimit > requested) requested = rateLimit; }
            catch (ArgumentOutOfRangeException) { }
        }
        return requested < now.AddSeconds(30) ? now.AddSeconds(30) : requested;
    }

    private static bool AllowedDownloadHost(Uri u) => u.Scheme == Uri.UriSchemeHttps && u.IsDefaultPort && string.IsNullOrEmpty(u.UserInfo) &&
        (u.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
         u.Host.Equals("release-assets.githubusercontent.com", StringComparison.OrdinalIgnoreCase) ||
         u.Host.Equals("objects.githubusercontent.com", StringComparison.OrdinalIgnoreCase));

    private static async Task DownloadAsync(UpdateInfo info, string destination, CancellationToken cancellationToken)
    {
        if (!TagPattern.IsMatch(info.Version) || !DigestPattern.IsMatch(info.Sha256) || info.Size <= 0 || info.Size > MaximumBytes ||
            info.DownloadUrl != $"https://github.com/{Repository}/releases/download/{info.Version}/{AssetPrefix}{info.Version}.exe")
            throw new InvalidOperationException();
        Uri url = new(info.DownloadUrl);
        for (var redirects = 0; redirects <= 5; redirects++)
        {
            if (!AllowedDownloadHost(url)) throw new InvalidOperationException();
            using var response = await Http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if ((int)response.StatusCode is 301 or 302 or 303 or 307 or 308)
            {
                var location = response.Headers.Location ?? throw new InvalidOperationException();
                url = location.IsAbsoluteUri ? location : new Uri(url, location);
                continue;
            }
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength is long declared && declared != info.Size) throw new InvalidOperationException();
            await using var input = await response.Content.ReadAsStreamAsync(cancellationToken);
            await using var output = new FileStream(destination, FileMode.CreateNew, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous | FileOptions.WriteThrough);
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[65536]; long total = 0; int count;
            while ((count = await input.ReadAsync(buffer, cancellationToken)) != 0)
            {
                total += count;
                if (total > info.Size) throw new InvalidOperationException();
                hash.AppendData(buffer, 0, count);
                await output.WriteAsync(buffer.AsMemory(0, count), cancellationToken);
            }
            await output.FlushAsync(cancellationToken);
            if (total != info.Size || !Convert.ToHexString(hash.GetHashAndReset()).Equals(info.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException();
            return;
        }
        throw new InvalidOperationException();
    }

    private static DirectoryInfo PrivateDirectory(string path, bool create)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(Admins);
        foreach (var sid in new[] { SystemAccount, Admins })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        var directory = new DirectoryInfo(path);
        if (!directory.Exists && create) directory.Create(security);
        directory.Refresh();
        if (!directory.Exists || (directory.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
        var actual = directory.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        if (!actual.AreAccessRulesProtected || actual.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || owner != Admins ||
            actual.GetAccessRules(true, true, typeof(SecurityIdentifier)).OfType<FileSystemAccessRule>().Any(r =>
                r.AccessControlType == AccessControlType.Allow && r.IdentityReference as SecurityIdentifier != Admins && r.IdentityReference as SecurityIdentifier != SystemAccount)) throw new IOException();
        return directory;
    }

    private static DirectoryInfo ProtectedRoot(bool create)
    {
        var basePath = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        CheckDirectoryAncestors(new DirectoryInfo(basePath), false);
        return PrivateDirectory(Path.Combine(basePath, "SuperLulalaNetworkSwitcher-Application"), create);
    }

    private static bool TrustedOwner(SecurityIdentifier? sid) => sid == Admins || sid == SystemAccount || sid == TrustedInstaller;
    private static void CheckAcl(FileSystemSecurity acl, FileSystemRights dangerous)
    {
        if (!TrustedOwner(acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier)) throw new UnauthorizedAccessException();
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 &&
                !TrustedOwner(rule.IdentityReference as SecurityIdentifier) && (rule.FileSystemRights & dangerous) != 0)
                throw new UnauthorizedAccessException();
        }
    }

    private static void CheckDirectoryAncestors(DirectoryInfo parent, bool requireProtectedTarget)
    {
        var first = true;
        for (DirectoryInfo? item = parent; item != null; item = item.Parent, first = false)
        {
            item.Refresh();
            if (!item.Exists || (item.Attributes & FileAttributes.ReparsePoint) != 0) throw new UnauthorizedAccessException();
            var rights = FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
                         FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
            if (first && requireProtectedTarget) rights |= FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories |
                FileSystemRights.WriteExtendedAttributes | FileSystemRights.WriteAttributes;
            CheckAcl(item.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access), rights);
        }
    }

    private static void VerifyPrivateFile(string path)
    {
        var file = new FileInfo(path);
        file.Refresh();
        if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException();
        CheckAcl(file.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access),
            FileSystemRights.Write | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership);
    }

    private sealed record InstalledVersion(string Version, string Sha256);

    private static string? ResolveInstalled(Version current)
    {
        var root = ProtectedRoot(false);
        var pointer = Path.Combine(root.FullName, "current.json");
        VerifyPrivateFile(pointer);
        if (new FileInfo(pointer).Length > 4096) throw new IOException();
        var installed = JsonSerializer.Deserialize<InstalledVersion>(File.ReadAllText(pointer)) ?? throw new IOException();
        if (!TagPattern.IsMatch(installed.Version) || !DigestPattern.IsMatch(installed.Sha256) ||
            !Version.TryParse(installed.Version[1..], out var version)) return null;
        var executable = Path.Combine(root.FullName, installed.Version + ".exe");
        if (!ShouldRedirect(current, version, Environment.ProcessPath ?? "", executable)) return null;
        VerifyPrivateFile(executable);
        VerifyExecutableVersion(executable, installed.Version);
        using var file = File.OpenRead(executable);
        if (!Convert.ToHexString(SHA256.HashData(file)).Equals(installed.Sha256, StringComparison.OrdinalIgnoreCase)) throw new IOException();
        return executable;
    }

    internal static bool ShouldRedirect(Version current, Version installed, string currentPath, string targetPath) =>
        installed > current && !string.Equals(Path.GetFullPath(currentPath), Path.GetFullPath(targetPath), StringComparison.OrdinalIgnoreCase);

    // In the supported single-file build Location is intentionally empty; the
    // guard rejects developer builds before they can perform self-updates.
#pragma warning disable IL3000
    public static bool TryStartNewerVersion()
    {
        try
        {
            if (!OperatingSystem.IsWindows() || !string.IsNullOrEmpty(Assembly.GetEntryAssembly()?.Location)) return false;
            var executable = ResolveInstalled(CurrentVersion());
            if (executable is null) return false;
            using var started = Process.Start(new ProcessStartInfo(executable) { UseShellExecute = false });
            return started != null;
        }
        catch { return false; }
    }

    private static void VerifyExecutableVersion(string path, string tag)
    {
        if (!TagPattern.IsMatch(tag) || !Version.TryParse(tag[1..], out var expected)) throw new InvalidOperationException();
        var fileVersion = FileVersionInfo.GetVersionInfo(path);
        if (fileVersion.FileMajorPart != expected.Major || fileVersion.FileMinorPart != expected.Minor || fileVersion.FileBuildPart != expected.Build)
            throw new InvalidOperationException();
    }

    private static string LiteralBase64(string value) => Convert.ToBase64String(Encoding.Unicode.GetBytes(value));

    private static void StartReplacement(string target, string staging, string pointer, UpdateInfo info)
    {
        // All interpolated strings are base64, hexadecimal, or decimal, never PowerShell code.
        var script = """
            $ErrorActionPreference='Stop'
            $decode={param($s) [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($s))}
            $target=& $decode '__TARGET__'
            $folder=& $decode '__FOLDER__'
            $pointer=& $decode '__POINTER__'
            $backup=Join-Path $folder 'previous.json'
            $next=Join-Path $folder 'next.json'
            $expected='__HASH__'
            $pidToWait=__PID__
            try {
                try { $process=[Diagnostics.Process]::GetProcessById($pidToWait) } catch { $process=$null }
                if ($null -ne $process -and -not $process.WaitForExit(45000)) { throw 'wait' }
                $sha=[Security.Cryptography.SHA256]::Create()
                try { $fs=[IO.File]::OpenRead($target); try { $actual=[BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-','').ToLowerInvariant() } finally { $fs.Dispose() } } finally { $sha.Dispose() }
                if ($actual -ne $expected) { throw 'hash' }
                $new=Start-Process -FilePath $target -PassThru
                $ready=$false
                try { $ready=$new.WaitForInputIdle(15000) -and -not $new.HasExited } catch { }
                if (-not $ready) { throw 'launch' }
                if ([IO.File]::Exists($pointer)) { [IO.File]::Replace($next,$pointer,(Join-Path $folder 'replaced.json'),$true) }
                else { [IO.File]::Move($next,$pointer) }
            } catch {
                try {
                    if (-not [IO.File]::Exists($pointer) -and [IO.File]::Exists($backup)) { [IO.File]::Copy($backup,$pointer,$false) }
                } catch { }
                Add-Type -AssemblyName System.Windows.Forms
                [Windows.Forms.MessageBox]::Show('新版無法確認已啟動。原程式未被覆寫，請重新開啟原程式後再試。','更新未完成') | Out-Null
            } finally {
                Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue
            }
            """.Replace("__TARGET__", LiteralBase64(target), StringComparison.Ordinal)
                .Replace("__FOLDER__", LiteralBase64(staging), StringComparison.Ordinal)
                .Replace("__POINTER__", LiteralBase64(pointer), StringComparison.Ordinal)
                .Replace("__HASH__", info.Sha256, StringComparison.Ordinal)
                .Replace("__PID__", Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
        var ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(ps) { UseShellExecute = false, CreateNoWindow = true };
        foreach (var arg in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", Convert.ToBase64String(Encoding.Unicode.GetBytes(script)) }) start.ArgumentList.Add(arg);
        using var started = Process.Start(start) ?? throw new InvalidOperationException();
    }

    public static async Task<UpdateInstallResult> DownloadAndStartAsync(UpdateInfo info, CancellationToken cancellationToken = default)
    {
        string? staging = null;
        try
        {
            if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 || !string.IsNullOrEmpty(Assembly.GetEntryAssembly()?.Location) ||
                Environment.ProcessPath is not { } executable || !executable.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                return new(false, "此執行環境不支援自動更新，現有程式未變更。");
            // Recheck immediately: never accept a stale or caller-modified release description.
            var latest = await CheckAsync(cancellationToken);
            if (!latest.Available || latest.Update != info) return new(false, "新版資訊已變更或無法驗證，請重新檢查更新。");
            var root = ProtectedRoot(true);
            staging = PrivateDirectory(Path.Combine(root.FullName, "pending-" + Guid.NewGuid().ToString("N")), true).FullName;
            var payload = Path.Combine(staging, "candidate.exe");
            await DownloadAsync(info, payload, cancellationToken);
            VerifyExecutableVersion(payload, info.Version);
            var target = Path.Combine(root.FullName, info.Version + ".exe");
            if (File.Exists(target))
            {
                VerifyPrivateFile(target);
                using var existing = File.OpenRead(target);
                if (!Convert.ToHexString(SHA256.HashData(existing)).Equals(info.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new IOException();
            }
            else File.Move(payload, target);
            VerifyPrivateFile(target);
            var pointer = Path.Combine(root.FullName, "current.json");
            if (File.Exists(pointer)) { VerifyPrivateFile(pointer); File.Copy(pointer, Path.Combine(staging, "previous.json")); }
            var next = Path.Combine(staging, "next.json");
            File.WriteAllText(next, JsonSerializer.Serialize(new InstalledVersion(info.Version, info.Sha256)));
            StartReplacement(target, staging, pointer, info);
            staging = null; // owned by the short-lived replacement process
            return new(true, "更新檔已下載並通過 SHA-256 核對。程式將關閉、更新並重新啟動。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch { return new(false, "更新下載或驗證失敗，現有程式未變更，請稍後再試。"); }
        finally { if (staging != null) { try { Directory.Delete(staging, true); } catch { } } }
    }
#pragma warning restore IL3000
}

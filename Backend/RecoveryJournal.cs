using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace SuperLulala.Backend;

internal sealed record PendingChange(string Id, DnsSnapshot Before, string State, int Attempts,
    int OwnerPid, long OwnerStartUtcTicks, string OwnerExecutable);

// The executable and journal used by SYSTEM must be protected from ordinary users.
// This implementation is unfinished until the whole scheduled recovery path is
// verified in an isolated environment; callers must keep modification disabled.
internal static class RecoveryJournal
{
    internal static readonly string Root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SuperLulalaNetworkSwitcher");
    private static readonly SecurityIdentifier Admins = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemSid = new(WellKnownSidType.LocalSystemSid, null);
    private static string JournalPath(string id) => Path.Combine(Root, $"pending-{id}.json");
    private static string TaskName(string id) => $"SuperLulala-Recovery-{id}";
    private static string DecisionPath => Path.Combine(Root, "decision.lock");
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    // Serializes the commit-versus-terminate decision across processes. A timeout
    // here remains an unresolved recovery limitation: do not enable mutations.
    private static FileStream LockDecision()
    {
        VerifyFile(DecisionPath);
        var deadline = DateTime.UtcNow.AddSeconds(3);
        while (true)
        {
            try { return new FileStream(DecisionPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None); }
            catch (IOException) when (DateTime.UtcNow < deadline) { Thread.Sleep(10); }
        }
    }

    internal static Mutex Acquire()
    {
        var mutex = new Mutex(false, @"Global\SuperLulalaNetworkSwitcherRecoveryV1");
        try { if (!mutex.WaitOne(TimeSpan.FromSeconds(3))) throw new InvalidOperationException("已有其他網路操作正在進行。"); }
        catch (AbandonedMutexException) { }
        return mutex;
    }

    internal static void Release(Mutex mutex) { mutex.ReleaseMutex(); mutex.Dispose(); }

    private static void EnsureProtectedRoot()
    {
        var info = new DirectoryInfo(Root);
        if (!info.Exists)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(Admins);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            security.AddAccessRule(new FileSystemAccessRule(Admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            // Create with its ACL in the same filesystem operation, rather than
            // making a writable directory and trying to secure it afterward.
            info.Create(security);
        }
        info.Refresh();
        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("保護資料夾的安全性無法確認。");
        var owner = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier
            ?? throw new InvalidOperationException("保護資料夾的擁有者不安全。");
        if (owner != Admins && owner != SystemSid) throw new InvalidOperationException("保護資料夾的擁有者不安全。");
        // Do not trust a pre-existing folder merely because its owner appears safe.
        var acl = info.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        if (!acl.AreAccessRulesProtected) throw new InvalidOperationException("保護資料夾的存取權限不安全。");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType == AccessControlType.Allow && sid != Admins && sid != SystemSid)
                throw new InvalidOperationException("保護資料夾的存取權限不安全。");
        }
    }

    private static void VerifyFile(string path)
    {
        var f = new FileInfo(path);
        if (!f.Exists) throw new InvalidOperationException("保護檔案不存在。");
        if ((f.Attributes & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException("保護檔案的安全性無法確認。");
        var acl = f.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        var owner = acl.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        if (owner != Admins && owner != SystemSid) throw new InvalidOperationException("保護檔案的擁有者不安全。");
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            var sid = (SecurityIdentifier)rule.IdentityReference;
            if (rule.AccessControlType == AccessControlType.Allow && sid != Admins && sid != SystemSid)
                throw new InvalidOperationException("保護檔案的存取權限不安全。");
        }
    }

    private static void Save(PendingChange data)
    {
        var destination = JournalPath(data.Id);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        if (File.Exists(destination)) VerifyFile(destination);
        using (var f = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        { JsonSerializer.Serialize(f, data, Json); f.Flush(true); }
        VerifyFile(temporary);
        File.Move(temporary, destination, true);
        VerifyFile(destination);
    }

    private static void Powershell(string script)
    {
        var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
        var start = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true };
        start.ArgumentList.Add("-NoLogo"); start.ArgumentList.Add("-NoProfile"); start.ArgumentList.Add("-NonInteractive");
        start.ArgumentList.Add("-EncodedCommand"); start.ArgumentList.Add(Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
        using var p = Process.Start(start) ?? throw new InvalidOperationException("無法啟動保護機制。");
        var stdout = p.StandardOutput.ReadToEndAsync(); var stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(15000)) { try { p.Kill(true); } catch { } throw new TimeoutException("建立保護機制逾時。"); }
        Task.WaitAll(stdout, stderr);
        if (p.ExitCode != 0) throw new InvalidOperationException("無法建立或驗證本機保護排程。");
    }

    internal static PendingChange Prepare(DnsSnapshot before)
    {
        EnsureProtectedRoot();
        if (Directory.EnumerateFiles(Root, "pending-*.json").Any()) throw new InvalidOperationException("存在尚未處理的保護紀錄。");
        if (!File.Exists(DecisionPath))
            using (new FileStream(DecisionPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None)) { }
        VerifyFile(DecisionPath);
        var executable = Environment.ProcessPath ?? throw new InvalidOperationException("無法確認程式路徑。");
        if (Path.GetFileName(executable).Equals("dotnet.exe", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("測試環境不支援背景保護。");
        var guard = Path.Combine(Root, "guard.exe");
        if (File.Exists(guard)) VerifyFile(guard);
        File.Copy(executable, guard, true);
        VerifyFile(guard);
        var testStart = new ProcessStartInfo(guard) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Root };
        testStart.ArgumentList.Add("--guard-selftest");
        using (var test = Process.Start(testStart) ?? throw new InvalidOperationException("無法檢查獨立還原程序。"))
        {
            if (!test.WaitForExit(10000)) { try { test.Kill(true); } catch { } throw new TimeoutException("獨立還原程序檢查逾時。"); }
            if (test.ExitCode != 73) throw new InvalidOperationException("還原程序無法獨立啟動。");
        }
        var id = Guid.NewGuid().ToString("N");
        using var owner = Process.GetCurrentProcess();
        var data = new PendingChange(id, before, "pending", 0, owner.Id, owner.StartTime.ToUniversalTime().Ticks, executable);
        Save(data);
        var escapedGuard = guard.Replace("'", "''");
        var task = TaskName(id);
        // One deadline and one boot trigger. A trigger missed during power-off must
        // still run on the next boot. SYSTEM runs only the ACL-protected copy.
        var ps = $$"""
            $ErrorActionPreference='Stop'
            $action=New-ScheduledTaskAction -Execute '{{escapedGuard}}' -Argument '--guard {{id}}'
            $once=New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(27)
            $boot=New-ScheduledTaskTrigger -AtStartup
            $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
            $principal=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
            Register-ScheduledTask -TaskName '{{task}}' -Action $action -Trigger @($once,$boot) -Settings $settings -Principal $principal -Force | Out-Null
            $t=Get-ScheduledTask -TaskName '{{task}}'
            if ($t.Actions.Count -ne 1 -or $t.Actions[0].Execute -ne '{{escapedGuard}}' -or $t.Actions[0].Arguments -ne '--guard {{id}}' -or $t.Triggers.Count -ne 2 -or $t.Principal.UserId -notin @('SYSTEM','S-1-5-18')) { throw 'validation failed' }
            """;
        try { Powershell(ps); }
        catch
        {
            // Registration may have succeeded before verification or a timeout.
            try { Powershell($"Unregister-ScheduledTask -TaskName '{task}' -Confirm:$false -ErrorAction SilentlyContinue"); } catch { }
            try { File.Delete(JournalPath(id)); } catch { }
            throw;
        }
        return data;
    }

    internal static void Commit(PendingChange change)
    {
        using (LockDecision())
        {
            var current = Load(change.Id);
            if (current.State != "pending") throw new InvalidOperationException("保護程序已處理此操作。");
            Save(current with { State = "committed" });
        }
        Cleanup(change.Id);
    }

    private static PendingChange Load(string id)
    {
        if (!Guid.TryParseExact(id, "N", out _)) throw new InvalidOperationException("保護紀錄格式錯誤。");
        VerifyFile(JournalPath(id));
        var value = JsonSerializer.Deserialize<PendingChange>(File.ReadAllText(JournalPath(id))) ?? throw new InvalidOperationException("無法讀取保護紀錄。");
        if (value.Id != id || value.Before.AdapterId == Guid.Empty || value.Attempts < 0) throw new InvalidOperationException("保護紀錄內容錯誤。");
        return value;
    }

    private static void Cleanup(string id)
    {
        try { Powershell($"Unregister-ScheduledTask -TaskName '{TaskName(id)}' -Confirm:$false -ErrorAction Stop"); }
        catch { return; }
        try { File.Delete(JournalPath(id)); } catch { }
    }

    internal static int Guard(string id)
    {
        if (!Guid.TryParseExact(id, "N", out _)) return 1;
        Mutex? mutex = null;
        try
        {
            EnsureProtectedRoot();
            // The journal is protected independently of the transaction mutex.
            // If its owner is still holding the mutex when the scheduled deadline
            // expires, terminate only that exact PID/start-time/path instance.
            try { mutex = Acquire(); }
            catch (InvalidOperationException)
            {
                var pending = Load(id);
                if (pending.State != "pending") return 0;
                // Commit holds this same decision lock while checking pending and
                // writing committed. Re-read while holding it: the earlier read
                // may be stale. Release it before retrying the main mutex, to avoid
                // reversing the owner's main-mutex -> decision-lock order.
                using (LockDecision())
                {
                    if (!File.Exists(JournalPath(id))) return 0;
                    pending = Load(id);
                    if (pending.State != "pending") return 0;
                    try
                    {
                        using var owner = Process.GetProcessById(pending.OwnerPid);
                        var path = owner.MainModule?.FileName;
                        if (owner.Id != Environment.ProcessId && owner.StartTime.ToUniversalTime().Ticks == pending.OwnerStartUtcTicks &&
                            path != null && string.Equals(Path.GetFullPath(path), Path.GetFullPath(pending.OwnerExecutable), StringComparison.OrdinalIgnoreCase))
                        { owner.Kill(true); owner.WaitForExit(5000); }
                    }
                    catch (ArgumentException) { }
                }
                mutex = Acquire();
            }
            var change = Load(id);
            if (change.State != "pending") { Cleanup(id); return 0; }
            if (change.Attempts >= 3) return 1;
            Save(change = change with { Attempts = change.Attempts + 1 });
            DnsNative.Write(change.Before);
            Save(change with { State = "rolledback" });
            Cleanup(id);
            return 0;
        }
        catch { return 1; }
        finally { if (mutex != null) Release(mutex); }
    }
}

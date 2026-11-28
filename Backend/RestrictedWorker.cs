using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace SuperLulala.Backend;

public enum WorkerOutcome { Exited, TimedOut, StartFailed, Failed }
public sealed record WorkerResult(WorkerOutcome Outcome, int? ExitCode, bool CleanupVerified, int? NativeError);

/// <summary>
/// Experimental process/job lifetime helper. This is not a sandbox, recovery
/// mechanism, network mutation API, or proof that out-of-process work stopped.
/// Call only trusted local programs. The caller must not infer a safe rollback
/// or commit from CleanupVerified. Do not integrate into settings modification
/// without a separate crash/reboot and operating-system side-effect design.
/// </summary>
public static class RestrictedWorker
{
    private const uint CreateSuspended = 0x4, CreateNoWindow = 0x08000000, ExtendedStartupInfoPresent = 0x00080000;
    private const uint KillOnClose = 0x2000, WaitObject0 = 0, WaitTimeout = 0x102, WaitFailed = 0xffffffff;
    private const int ErrorAlreadyExists = 183;

    // Runtime timeout begins once the worker has been resumed. Synchronous OS
    // calls during startup and the bounded cleanup period are additional time.
    // The initial process exiting also terminates any remaining job children.
    public static WorkerResult Run(string executable, IReadOnlyList<string> arguments, string workingDirectory, TimeSpan timeout)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        ArgumentNullException.ThrowIfNull(executable); ArgumentNullException.ThrowIfNull(arguments); ArgumentNullException.ThrowIfNull(workingDirectory);
        if (!Path.IsPathFullyQualified(executable) || !Path.IsPathFullyQualified(workingDirectory) || executable.Contains('\0') || workingDirectory.Contains('\0') || arguments.Any(x => x is null || x.Contains('\0')))
            throw new ArgumentException("An absolute executable and working directory and valid arguments are required.");
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromMinutes(10)) throw new ArgumentOutOfRangeException(nameof(timeout));
        IntPtr descriptor = IntPtr.Zero, job = IntPtr.Zero, list = IntPtr.Zero, jobSlot = IntPtr.Zero;
        ProcessInfo process = default;
        var initialized = false;
        var outcome = WorkerOutcome.StartFailed;
        int? exitCode = null, nativeError = null;
        var cleanupVerified = false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var sid = identity.User?.Value ?? throw new InvalidOperationException("Current user SID is unavailable.");
            // Only the creator SID and LocalSystem receive full job access.
            // Random naming is not a security boundary. Administrators and the
            // owner may possess additional control under Windows security rules.
            var sddl = $"D:P(A;;GA;;;{sid})(A;;GA;;;SY)";
            Require(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out descriptor, IntPtr.Zero));
            var sa = new SecurityAttributes { length = (uint)Marshal.SizeOf<SecurityAttributes>(), securityDescriptor = descriptor, inheritHandle = false };
            job = CreateJobObjectW(ref sa, "Local\\SuperLulalaWorker-" + Guid.NewGuid().ToString("N"));
            var createError = Marshal.GetLastWin32Error();
            if (job == IntPtr.Zero) throw new Win32Exception(createError);
            if (createError == ErrorAlreadyExists)
            {
                // An existing named job is not ours; never terminate it.
                CloseHandle(job); job = IntPtr.Zero;
                throw new Win32Exception(createError);
            }
            var limits = new ExtendedLimits(); limits.basicLimitInformation.limitFlags = KillOnClose;
            Require(SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf<ExtendedLimits>()));
            UIntPtr listSize = UIntPtr.Zero;
            if (InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize) || listSize == UIntPtr.Zero) throw new InvalidOperationException("Attribute size query failed.");
            list = Marshal.AllocHGlobal(checked((int)listSize.ToUInt64()));
            Require(InitializeProcThreadAttributeList(list, 1, 0, ref listSize)); initialized = true;
            jobSlot = Marshal.AllocHGlobal(IntPtr.Size); Marshal.WriteIntPtr(jobSlot, job);
            Require(UpdateProcThreadAttribute(list, 0, (UIntPtr)0x0002000D, jobSlot, (UIntPtr)(uint)IntPtr.Size, IntPtr.Zero, IntPtr.Zero));
            var startup = new StartupInfoEx { startupInfo = new StartupInfo { cb = (uint)Marshal.SizeOf<StartupInfoEx>() }, attributeList = list };
            var command = new StringBuilder(QuoteArgument(executable));
            foreach (var arg in arguments) command.Append(' ').Append(QuoteArgument(arg));
            Require(CreateProcessW(executable, command, IntPtr.Zero, IntPtr.Zero, false, CreateSuspended | CreateNoWindow | ExtendedStartupInfoPresent, IntPtr.Zero, workingDirectory, ref startup, out process));
            outcome = WorkerOutcome.Failed;
            Require(IsProcessInJob(process.process, job, out var inJob));
            if (!inJob) throw new InvalidOperationException("Worker not in job.");
            if (ResumeThread(process.thread) == uint.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error());
            var wait = WaitForSingleObject(process.process, checked((uint)Math.Ceiling(timeout.TotalMilliseconds)));
            if (wait == WaitObject0)
            {
                Require(GetExitCodeProcess(process.process, out var code));
                exitCode = unchecked((int)code); outcome = WorkerOutcome.Exited;
            }
            else if (wait == WaitTimeout) outcome = WorkerOutcome.TimedOut;
            else if (wait == WaitFailed) throw new Win32Exception(Marshal.GetLastWin32Error());
            else throw new InvalidOperationException("Unexpected process wait result.");
        }
        catch (Win32Exception e) { nativeError = e.NativeErrorCode; }
        catch (Exception) { }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(list);
            if (list != IntPtr.Zero) Marshal.FreeHGlobal(list);
            if (jobSlot != IntPtr.Zero) Marshal.FreeHGlobal(jobSlot);
            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            if (job != IntPtr.Zero)
            {
                var terminated = TerminateJobObject(job, 1);
                var processEnded = process.process == IntPtr.Zero || WaitForSingleObject(process.process, 5000) == WaitObject0;
                // Fail closed if job termination or accounting cannot be verified.
                var elapsed = Stopwatch.StartNew();
                var empty = false;
                while (terminated && elapsed.Elapsed < TimeSpan.FromSeconds(5))
                {
                    if (!QueryInformationJobObject(job, 1, out var accounting, (uint)Marshal.SizeOf<Accounting>(), IntPtr.Zero)) break;
                    if (accounting.activeProcesses == 0) { empty = true; break; }
                    Thread.Sleep(20);
                }
                cleanupVerified = terminated && processEnded && empty;
            }
            else cleanupVerified = process.process == IntPtr.Zero;
            // Explicitly terminate a known suspended process as a fallback; a
            // failed cleanup is never upgraded to verified by this fallback.
            if (process.process != IntPtr.Zero && !cleanupVerified) TerminateProcess(process.process, 1);
            if (process.thread != IntPtr.Zero && !CloseHandle(process.thread)) cleanupVerified = false;
            if (process.process != IntPtr.Zero && !CloseHandle(process.process)) cleanupVerified = false;
            if (job != IntPtr.Zero && !CloseHandle(job)) cleanupVerified = false;
        }
        return new WorkerResult(outcome, exitCode, cleanupVerified, nativeError);
    }

    // CommandLineToArgvW-compatible quoting, including embedded quotes and
    // trailing backslashes. No command shell or string-built shell command.
    private static string QuoteArgument(string arg)
    {
        var output = new StringBuilder("\""); int slashes = 0;
        foreach (var ch in arg)
        {
            if (ch == '\\') { slashes++; continue; }
            if (ch == '"') { output.Append('\\', slashes * 2 + 1).Append('"'); slashes = 0; continue; }
            output.Append('\\', slashes).Append(ch); slashes = 0;
        }
        output.Append('\\', slashes * 2).Append('"'); return output.ToString();
    }
    private static void Require(bool result) { if (!result) throw new Win32Exception(Marshal.GetLastWin32Error()); }

    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public uint length; public IntPtr securityDescriptor; [MarshalAs(UnmanagedType.Bool)] public bool inheritHandle; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] private struct StartupInfo { public uint cb; public string? reserved, desktop, title; public uint x, y, xSize, ySize, xCountChars, yCountChars, fillAttribute, flags; public ushort showWindow, reserved2; public IntPtr reservedPtr, stdInput, stdOutput, stdError; }
    [StructLayout(LayoutKind.Sequential)] private struct StartupInfoEx { public StartupInfo startupInfo; public IntPtr attributeList; }
    [StructLayout(LayoutKind.Sequential)] private struct ProcessInfo { public IntPtr process, thread; public uint processId, threadId; }
    [StructLayout(LayoutKind.Sequential)] private struct BasicLimits { public long perProcessUserTimeLimit, perJobUserTimeLimit; public uint limitFlags; public UIntPtr minimumWorkingSetSize, maximumWorkingSetSize; public uint activeProcessLimit; public UIntPtr affinity; public uint priorityClass, schedulingClass; }
    [StructLayout(LayoutKind.Sequential)] private struct IoCounters { public ulong readOperationCount, writeOperationCount, otherOperationCount, readTransferCount, writeTransferCount, otherTransferCount; }
    [StructLayout(LayoutKind.Sequential)] private struct ExtendedLimits { public BasicLimits basicLimitInformation; public IoCounters ioInfo; public UIntPtr processMemoryLimit, jobMemoryLimit, peakProcessMemoryUsed, peakJobMemoryUsed; }
    [StructLayout(LayoutKind.Sequential)] private struct Accounting { public long totalUserTime, totalKernelTime, thisPeriodTotalUserTime, thisPeriodTotalKernelTime; public uint totalPageFaultCount, totalProcesses, activeProcesses, totalTerminatedProcesses; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr CreateJobObjectW(ref SecurityAttributes attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool SetInformationJobObject(IntPtr job, int informationClass, ref ExtendedLimits info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool QueryInformationJobObject(IntPtr job, int informationClass, out Accounting info, uint size, IntPtr returnLength);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CreateProcessW(string application, StringBuilder command, IntPtr processAttributes, IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment, string currentDirectory, ref StartupInfoEx startup, out ProcessInfo processInfo);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref UIntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, UIntPtr attribute, IntPtr value, UIntPtr size, IntPtr previous, IntPtr returnSize);
    [DllImport("kernel32.dll")] private static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool IsProcessInJob(IntPtr process, IntPtr job, [MarshalAs(UnmanagedType.Bool)] out bool result);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateJobObject(IntPtr job, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool TerminateProcess(IntPtr process, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)] [return: MarshalAs(UnmanagedType.Bool)] private static extern bool CloseHandle(IntPtr handle);
}

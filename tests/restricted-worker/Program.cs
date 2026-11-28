using System.Diagnostics;
using System.Text.Json;
using SuperLulala.Backend;

if (args.Length > 0 && args[0] == "--quick") { Environment.Exit(42); return; }
if (args.Length > 1 && args[0] == "--echo") { File.WriteAllText(args[1], JsonSerializer.Serialize(args.Skip(2).ToArray())); return; }
if (args.Length > 1 && args[0] == "--child")
{
    File.WriteAllText(Path.Combine(args[1], "child.txt"), Environment.ProcessId.ToString());
    Thread.Sleep(Timeout.Infinite); return;
}
if (args.Length > 1 && args[0] == "--parent")
{
    var child = new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute = false, CreateNoWindow = true };
    child.ArgumentList.Add("--child"); child.ArgumentList.Add(args[1]);
    using var process = Process.Start(child) ?? throw new Exception("無法啟動測試子程序。");
    File.WriteAllText(Path.Combine(args[1], "parent.txt"), Environment.ProcessId.ToString());
    Thread.Sleep(Timeout.Infinite); return;
}

var exe = Environment.ProcessPath!; var dir = AppContext.BaseDirectory;
var quick = RestrictedWorker.Run(exe, ["--quick"], dir, TimeSpan.FromSeconds(8));
if (quick.Outcome != WorkerOutcome.Exited || quick.ExitCode != 42 || !quick.CleanupVerified) throw new Exception("工作程序結束測試失敗：" + quick);
Console.WriteLine("通過：工作程序結束代碼與清理檢查。");
var missing = RestrictedWorker.Run(Path.Combine(dir, "missing-test-worker.exe"), [], dir, TimeSpan.FromSeconds(1));
if (missing.Outcome != WorkerOutcome.StartFailed || !missing.CleanupVerified) throw new Exception("啟動失敗後的清理測試未通過：" + missing);
Console.WriteLine("通過：執行檔不存在時拒絕啟動並完成清理。");
var quoteFile = Path.Combine(dir, "quote-" + Guid.NewGuid().ToString("N") + ".json");
try
{
    string[] expected = ["", "a b", "trailing\\", "embedded\"quote", "\\\"", "繁體中文"];
    var quoted = RestrictedWorker.Run(exe, ["--echo", quoteFile, .. expected], dir, TimeSpan.FromSeconds(8));
    var actual = JsonSerializer.Deserialize<string[]>(File.ReadAllText(quoteFile));
    if (quoted.Outcome != WorkerOutcome.Exited || quoted.ExitCode != 0 || !quoted.CleanupVerified || actual is null || !expected.SequenceEqual(actual)) throw new Exception("參數引號測試失敗。");
    Console.WriteLine("通過：空值、Unicode、引號與反斜線參數保留正確。");
}
finally { File.Delete(quoteFile); }
var markers = Path.Combine(dir, "test-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(markers);
try
{
    var work = Task.Run(() => RestrictedWorker.Run(exe, ["--parent", markers], dir, TimeSpan.FromSeconds(4)));
    var clock = Stopwatch.StartNew();
    int parentId = 0, childId = 0;
    while (clock.Elapsed < TimeSpan.FromSeconds(3) && (parentId == 0 || childId == 0))
    {
        try { if (File.Exists(Path.Combine(markers, "parent.txt"))) int.TryParse(File.ReadAllText(Path.Combine(markers, "parent.txt")), out parentId); } catch (IOException) { }
        try { if (File.Exists(Path.Combine(markers, "child.txt"))) int.TryParse(File.ReadAllText(Path.Combine(markers, "child.txt")), out childId); } catch (IOException) { }
        await Task.Delay(25);
    }
    if (parentId == 0 || childId == 0) throw new Exception("測試父子程序未能啟動。");
    using var parent = Process.GetProcessById(parentId); using var child = Process.GetProcessById(childId);
    var result = await work;
    if (result.Outcome != WorkerOutcome.TimedOut || !result.CleanupVerified || !parent.HasExited || !child.HasExited) throw new Exception("逾時後的父子程序清理測試失敗：" + result);
    Console.WriteLine("通過：逾時後測試父子程序均已結束並完成清理。");
}
finally
{
    try { File.Delete(Path.Combine(markers, "parent.txt")); File.Delete(Path.Combine(markers, "child.txt")); Directory.Delete(markers); } catch { }
}

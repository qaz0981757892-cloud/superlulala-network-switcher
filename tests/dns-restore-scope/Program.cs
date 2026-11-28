using System.Reflection;
using SuperLulala.Backend;

static void Check(bool condition, string reason) { if (!condition) throw new Exception(reason); }
var type = typeof(NetworkSafetyService);
var restore = type.GetMethod("RestoreSelectedAsync", BindingFlags.Static | BindingFlags.NonPublic)!;
var explain = type.GetMethod("Explain", BindingFlags.Static | BindingFlags.NonPublic)!;
var step = type.GetMethod("BaselineStep", BindingFlags.Static | BindingFlags.NonPublic)!.MakeGenericMethod(typeof(int));

async Task<(bool, bool, bool)> Run(bool allowIp, Func<Task<bool>> ip, Func<Task<bool>> dns) =>
    await (Task<(bool, bool, bool)>)restore.Invoke(null, [allowIp, ip, dns])!;

var ipCalls = 0; var dnsCalls = 0;
var dnsOnly = await Run(false,
    () => { ipCalls++; return Task.FromResult(false); },
    () => { dnsCalls++; return Task.FromResult(true); });
Check(ipCalls == 0 && dnsCalls == 1 && dnsOnly == (false, true, false), "僅允許 DNS 時不得呼叫 IP 還原，也不得回報 IP 成功。");
var failedIp = await Run(true,
    () => throw new InvalidOperationException(),
    () => { dnsCalls++; return Task.FromResult(true); });
Check(failedIp == (false, true, false) && dnsCalls == 2, "IP 還原失敗後仍應嘗試 DNS 還原。");
var complete = await Run(true, () => Task.FromResult(true), () => Task.FromResult(true));
Check(complete == (true, true, true), "完整還原結果不正確。");
var failedDns = await Run(false, () => throw new Exception(), () => throw new Exception());
Check(failedDns == (false, false, false), "DNS 還原失敗不得顯示成功。");

const string secretMarker = "private-value-should-not-appear";
const string safeFallback = "讀取原始設定失敗。";
var ordinary = (string)explain.Invoke(null, [new Exception(secretMarker), safeFallback])!;
Check(ordinary == safeFallback, "未列入白名單的錯誤不得顯示系統例外內容。");
try
{
    step.Invoke(null, [(Func<int>)(() => throw new Exception(secretMarker)), safeFallback]);
    throw new Exception("階段錯誤未正確處理。");
}
catch (TargetInvocationException error)
{
    var text = (string)explain.Invoke(null, [error.InnerException!, "其他錯誤。"])!;
    Check(text == safeFallback && !text.Contains(secretMarker), "階段錯誤不得暴露系統例外內容。");
}
Console.WriteLine("通過：DNS 專屬還原不呼叫 IP、部分失敗處理及錯誤內容白名單。以上為合成測試，沒有修改網路。");

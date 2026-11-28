using System.Text.Json;
using System.Reflection;
using SuperLulala.Backend;

if (args.Length == 5 && args[0] == "--test-restart-helper")
{
    var method = typeof(ApplicationUpdater).GetMethod("StartReplacement", BindingFlags.Static | BindingFlags.NonPublic)!;
    method.Invoke(null, [args[1], args[2], args[3], new UpdateInfo("v1.0.2", "", 1, args[4], "")]);
    return;
}

if (args.Length == 2 && args[0] == "--test-private-directory")
{
    var create = typeof(ApplicationUpdater).GetMethod("PrivateDirectory", BindingFlags.Static | BindingFlags.NonPublic)!;
    var verify = typeof(ApplicationUpdater).GetMethod("VerifyPrivateFile", BindingFlags.Static | BindingFlags.NonPublic)!;
    var directory = (DirectoryInfo)create.Invoke(null, [args[1], true])!;
    var path = Path.Combine(directory.FullName, "test.txt");
    File.WriteAllText(path, "測試資料");
    verify.Invoke(null, [path]);
    Console.WriteLine("通過：受限目錄與檔案的建立及 ACL 檢查。");
    return;
}

static void Verify(bool value, string message) { if (!value) throw new Exception(message); }
static string Release(string tag, string name, string url, string digest, string notes = "更新說明") => JsonSerializer.Serialize(new {
    draft = false, prerelease = false, tag_name = tag, body = notes,
    assets = new[] { new { name, browser_download_url = url, digest, size = 20 } }
});

const string tag = "v1.0.2";
const string asset = "SuperLulala-Network-Switcher-v1.0.2.exe";
const string url = "https://github.com/qaz0981757892-cloud/superlulala-network-switcher/releases/download/v1.0.2/" + asset;
var digest = "sha256:" + new string('a', 64);
var source = Release(tag, asset, url, digest, "修正問題\u202E偽裝\u0001");
var newer = ApplicationUpdater.ParseRelease(source, new Version(1, 0, 1));
Verify(newer.Available && newer.Update is not null && newer.Update.Version == tag, "未偵測到正式新版。");
Verify(!newer.Update!.ReleaseNotes.Contains('\u202E') && !newer.Update.ReleaseNotes.Contains('\u0001'), "更新說明含有不安全控制字元。");
Verify(!ApplicationUpdater.ParseRelease(source, new Version(1, 0, 2)).Available, "相同版本不可重複更新。");
Verify(!ApplicationUpdater.ParseRelease(source, new Version(1, 0, 3)).Available, "不可自動降版。");
Verify(ApplicationUpdater.ShouldRedirect(new Version(1, 0, 1), new Version(1, 0, 2), @"C:\測試\old.exe", @"C:\測試\new.exe"), "新版應可引導。");
Verify(!ApplicationUpdater.ShouldRedirect(new Version(1, 0, 1), new Version(1, 0, 2), @"C:\測試\new.exe", @"c:\測試\NEW.exe"), "不可反覆引導至自身。");
Verify(!ApplicationUpdater.ShouldRedirect(new Version(1, 0, 2), new Version(1, 0, 1), @"C:\測試\new.exe", @"C:\測試\old.exe"), "不可引導至舊版。");
var now = DateTimeOffset.UtcNow;
Verify(ApplicationUpdater.ComputeRetryAfter(now, new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromHours(3)), null) >= now.AddHours(3), "不得早於伺服器指定的時間重試。");
Verify(ApplicationUpdater.ComputeRetryAfter(now, null, now.AddHours(4).ToUnixTimeSeconds().ToString()) >= now.AddHours(3.99), "應尊重速率限制重設時間。");
foreach (var invalid in new[] {
    Release(tag, "default.7z", url, digest),
    Release(tag, asset, "https://example.org/installer.exe", digest),
    Release(tag, asset, url, "sha256:bad"),
    Release("v1.0.2-preview", asset, url, digest)
})
{
    try { ApplicationUpdater.ParseRelease(invalid, new Version(1, 0, 1)); throw new Exception("錯誤發布資訊不得接受。"); }
    catch (InvalidOperationException) { }
}
Console.WriteLine("通過：版本比較、正式附件、來源、SHA-256 格式及更新說明處理。");

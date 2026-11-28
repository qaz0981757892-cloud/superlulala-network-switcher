using System.Text;

namespace SuperLulala.Backend;

// Activity records stay on this computer, outside the program folder.
internal static class ActivityLog
{
    private static readonly object Sync = new();
    private static string PathName => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SuperLulalaNetworkSwitcher", "history.log");

    internal static void Write(string message)
    {
        try
        {
            lock (Sync)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(PathName)!);
                var text = message.Replace('\r', ' ').Replace('\n', ' ');
                File.AppendAllText(PathName, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss}　{text}{Environment.NewLine}", Encoding.UTF8);
            }
        }
        catch { /* A logging failure must not prevent recovery. */ }
    }

    internal static string Read()
    {
        try
        {
            lock (Sync)
            {
                if (!File.Exists(PathName)) return "目前沒有操作紀錄。";
                using var stream = new FileStream(PathName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                if (stream.Length > 131072) stream.Seek(-131072, SeekOrigin.End);
                using var reader = new StreamReader(stream, Encoding.UTF8, true);
                return reader.ReadToEnd();
            }
        }
        catch { return "無法讀取操作紀錄。"; }
    }
}

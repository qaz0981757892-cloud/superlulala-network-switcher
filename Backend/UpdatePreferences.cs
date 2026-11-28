namespace SuperLulala.Backend;

internal static class UpdatePreferences
{
    private static string FilePath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SuperLulalaNetworkSwitcher", "update-preference.txt");

    internal static bool AutomaticCheckEnabled()
    {
        try
        {
            if (!File.Exists(FilePath)) return true;
            return File.ReadAllText(FilePath).Trim() != "off";
        }
        catch { return true; }
    }

    internal static bool SaveAutomaticCheck(bool enabled)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, enabled ? "on" : "off");
            return true;
        }
        catch { return false; }
    }
}

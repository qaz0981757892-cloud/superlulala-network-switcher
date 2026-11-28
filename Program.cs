using SuperLulala.Backend;
using SuperLulala.UI;

namespace SuperLulala;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            if (args.Length == 1 && args[0] == "--guard-selftest") return 73;
            if (args.Length == 2 && args[0] == "--guard" && Guid.TryParse(args[1], out var transactionId))
                return NetworkSafetyService.RunGuard(transactionId.ToString("N"));
            return 1;
        }
        if (ApplicationUpdater.TryStartNewerVersion()) return 0;
        using var instance = new Mutex(true, @"Local\SuperLulalaNetworkSwitcher", out var firstInstance);
        if (!firstInstance)
        {
            MessageBox.Show("程式已開啟，請使用原本的視窗操作。", "超級嚕啦啦換網路版", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 0;
        }
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(new NetworkSafetyService()));
        return 0;
    }
}

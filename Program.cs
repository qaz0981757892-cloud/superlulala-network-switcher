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
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm(new NetworkSafetyService()));
        return 0;
    }
}

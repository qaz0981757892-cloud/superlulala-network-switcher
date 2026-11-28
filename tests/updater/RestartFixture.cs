using System;
using System.IO;
using System.Windows.Forms;

internal static class RestartFixture
{
    [STAThread]
    private static void Main()
    {
        var form = new Form { ShowInTaskbar = false, Opacity = 0 };
        var timer = new Timer { Interval = 5000 };
        form.Shown += (_, __) => {
            File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "fixture-started.txt"), "started");
            timer.Start();
        };
        timer.Tick += (_, __) => { timer.Stop(); form.Close(); };
        Application.Run(form);
    }
}

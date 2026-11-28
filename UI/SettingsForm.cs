using System.Drawing;
using System.Text.Json;
using System.Windows.Forms;
using SuperLulala.Backend;

namespace SuperLulala.UI;

internal sealed class SettingsForm : Form
{
    private readonly IUiBackend backend;
    private readonly Func<bool> confirm;
    private readonly TextBox details = OutputBox(), log = OutputBox(), output = OutputBox();
    private readonly TextBox target = new() { Text = "https://www.microsoft.com/", Dock = DockStyle.Fill };
    private readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    private bool busy;

    public SettingsForm(IUiBackend backend, UiStatus status, Func<bool> confirm)
    {
        this.backend = backend; this.confirm = confirm;
        Text = "設定與網路診斷"; Font = new Font("Microsoft JhengHei UI", 10); ClientSize = new Size(720, 570); MinimumSize = new Size(620, 480); StartPosition = FormStartPosition.CenterParent;
        var info = new TabPage("網路資訊") { Padding = new Padding(12) };
        details.Text = status.Details + "\r\n\r\n公網 IPv4：" + status.PublicIPv4 + "\r\n公網 IPv6：" + status.PublicIPv6;
        var refresh = new Button { Text = "重新偵測網路", AutoSize = true, Dock = DockStyle.Top, Height = 40 };
        refresh.Click += async (_, _) => await InProgressAsync(async () => { var s = await backend.GetStatusAsync(); details.Text = "偵測結果：" + s.Connection + "\r\n\r\n" + s.Details + "\r\n\r\n公網 IPv4：" + s.PublicIPv4 + "\r\n公網 IPv6：" + s.PublicIPv6; });
        info.Controls.Add(details); info.Controls.Add(refresh);
        var advanced = new TabPage("進階設定") { Padding = new Padding(12) };
        var actions = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Height = 260 };
        AddAction(actions, "更新 DHCP 區域網路 IP", "dhcp-renew");
        AddAction(actions, "恢復自動取得 IP", "automatic-ip");
        AddAction(actions, "自訂區域網路 IP", "custom-ip");
        AddAction(actions, "Wi-Fi 重新連線", "wifi-reconnect");
        advanced.Controls.Add(actions);
        advanced.Controls.Add(new Label { Dock = DockStyle.Bottom, Height = 90, Text = "這些操作可能中斷連線及遊戲。程式只會在能辨識正在使用的 Wi-Fi，且可以安全還原設定時執行。", ForeColor = Color.DimGray });
        var diagnostic = new TabPage("網路診斷") { Padding = new Padding(12) };
        var controls = new TableLayoutPanel { Dock = DockStyle.Top, Height = 95, ColumnCount = 3, RowCount = 2 };
        controls.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33)); controls.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33)); controls.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 34));
        controls.RowStyles.Add(new RowStyle(SizeType.Absolute, 35)); controls.RowStyles.Add(new RowStyle(SizeType.Absolute, 46));
        controls.Controls.Add(target, 0, 0); controls.SetColumnSpan(target, 3);
        var dns = new Button { Text = "DNS 解析測試", Dock = DockStyle.Fill };
        var ping = new Button { Text = "延遲測試", Dock = DockStyle.Fill };
        var website = new Button { Text = "網站連線測試", Dock = DockStyle.Fill };
        controls.Controls.Add(dns, 0, 1); controls.Controls.Add(ping, 1, 1); controls.Controls.Add(website, 2, 1);
        dns.Click += async (_, _) => await InProgressAsync(async () => output.Text = await Diagnostics.TestDnsAsync(GetHost()));
        ping.Click += async (_, _) => await InProgressAsync(async () => output.Text = await Diagnostics.TestLatencyAsync(GetHost()));
        website.Click += async (_, _) => await InProgressAsync(async () => output.Text = await Diagnostics.TestWebsiteAsync(target.Text));
        diagnostic.Controls.Add(output); diagnostic.Controls.Add(controls);
        var records = new TabPage("操作紀錄") { Padding = new Padding(12) };
        var refreshLog = new Button { Text = "重新讀取紀錄", Dock = DockStyle.Top, Height = 40 };
        refreshLog.Click += async (_, _) => await InProgressAsync(async () => log.Text = await backend.GetLogAsync());
        records.Controls.Add(log); records.Controls.Add(refreshLog);
        var appSettings = new TabPage("程式設定") { Padding = new Padding(12) };
        var autoUpdate = new CheckBox { Text = "每 30 秒自動檢查更新", AutoSize = true, Checked = UpdatePreferences.AutomaticCheckEnabled(), Location = new Point(20, 20) };
        var updatingPreference = false;
        autoUpdate.CheckedChanged += (_, _) =>
        {
            if (updatingPreference) return;
            if (UpdatePreferences.SaveAutomaticCheck(autoUpdate.Checked)) return;
            updatingPreference = true;
            autoUpdate.Checked = !autoUpdate.Checked;
            updatingPreference = false;
            MessageBox.Show(this, "無法儲存更新設定，請稍後再試。", "設定未儲存", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        };
        appSettings.Controls.Add(autoUpdate);
        appSettings.Controls.Add(new Label { Text = "程式開啟時檢查；發現新版會先顯示內容，確認後才更新。", AutoSize = true, Location = new Point(20, 60) });
        tabs.TabPages.AddRange([info, advanced, diagnostic, records, appSettings]); Controls.Add(tabs);
        FormClosing += (_, e) => { if (busy && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; MessageBox.Show(this, "操作仍在進行，請稍候再關閉。", "請稍候", MessageBoxButtons.OK, MessageBoxIcon.Information); } };
        Shown += async (_, _) => await InProgressAsync(async () => log.Text = await backend.GetLogAsync());
    }

    private static TextBox OutputBox() => new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both, WordWrap = false, Dock = DockStyle.Fill, BackColor = Color.White };
    private string GetHost() => Uri.TryCreate(target.Text.Trim(), UriKind.Absolute, out var uri) ? uri.Host : target.Text.Trim();
    private async Task InProgressAsync(Func<Task> work)
    {
        busy = true; tabs.Enabled = false; UseWaitCursor = true;
        try { await work(); }
        catch (Exception) { MessageBox.Show(this, "作業發生錯誤，請稍後再試並查看操作紀錄。", "操作未完成", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        finally { tabs.Enabled = true; UseWaitCursor = false; busy = false; }
    }
    private void AddAction(FlowLayoutPanel panel, string label, string operation)
    {
        var button = new Button { Text = label, Width = 280, Height = 45 };
        button.Click += async (_, _) =>
        {
            string? value = null;
            if (operation == "custom-ip")
            {
                using var dialog = new CustomIpDialog();
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                value = dialog.Value;
            }
            if (!confirm()) return;
            await InProgressAsync(async () => { var result = await backend.ApplyAdvancedAsync(operation, value); MessageBox.Show(this, result.Message, result.Success ? "操作完成" : "操作未完成", MessageBoxButtons.OK, result.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning); });
        };
        panel.Controls.Add(button);
    }
}

internal sealed class CustomIpDialog : Form
{
    private readonly TextBox ip = new() { Dock = DockStyle.Fill }, mask = new() { Dock = DockStyle.Fill }, gateway = new() { Dock = DockStyle.Fill };
    public string Value => JsonSerializer.Serialize(new { address = ip.Text.Trim(), mask = mask.Text.Trim(), gateway = gateway.Text.Trim() });
    public CustomIpDialog()
    {
        Text = "自訂區域網路 IP"; Font = new Font("Microsoft JhengHei UI", 10); ClientSize = new Size(430, 230); StartPosition = FormStartPosition.CenterParent; FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = MinimizeBox = false;
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(20), ColumnCount = 2, RowCount = 4 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120)); layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (var i = 0; i < 3; i++) layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42)); layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.Controls.Add(new Label { Text = "IPv4 位址", AutoSize = true }, 0, 0); layout.Controls.Add(ip, 1, 0);
        layout.Controls.Add(new Label { Text = "子網路遮罩", AutoSize = true }, 0, 1); layout.Controls.Add(mask, 1, 1);
        layout.Controls.Add(new Label { Text = "預設閘道", AutoSize = true }, 0, 2); layout.Controls.Add(gateway, 1, 2);
        var ok = new Button { Text = "繼續", Dock = DockStyle.Right, Width = 100 };
        ok.Click += (_, _) =>
        {
            if (!System.Net.IPAddress.TryParse(ip.Text.Trim(), out var a) || a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                !System.Net.IPAddress.TryParse(mask.Text.Trim(), out var m) || m.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork ||
                !System.Net.IPAddress.TryParse(gateway.Text.Trim(), out var g) || g.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            { MessageBox.Show(this, "請輸入有效的 IPv4 位址、子網路遮罩與閘道。", "輸入錯誤", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            DialogResult = DialogResult.OK; Close();
        };
        layout.Controls.Add(ok, 1, 3); Controls.Add(layout);
    }
}

using System.Drawing;
using System.Windows.Forms;
using SuperLulala.Backend;

namespace SuperLulala.UI;

public sealed class MainForm : Form
{
    private readonly IUiBackend backend;
    private readonly Label connection = ValueLabel(), publicIp = ValueLabel(), dns = ValueLabel(), safety = ValueLabel();
    private readonly Button ipButton = ActionButton("更換 IP"), dnsButton = ActionButton("更換 DNS"), restoreButton = ActionButton("恢復原始設定"), updateButton = ActionButton("檢查並更新"), settingsButton = ActionButton("⚙");
    private UiStatus? current;
    private bool busy;
    private bool checkingUpdates;
    private string? dismissedUpdate;
    private readonly System.Windows.Forms.Timer updateTimer = new() { Interval = 30_000 };

    public MainForm(IUiBackend backend)
    {
        this.backend = backend;
        Text = "超級嚕啦啦換網路版";
        Font = new Font("Microsoft JhengHei UI", 10f);
        BackColor = Color.FromArgb(247, 249, 252);
        ForeColor = Color.FromArgb(30, 41, 59);
        ClientSize = new Size(540, 610);
        MinimumSize = new Size(520, 610);
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(32, 25, 32, 20), ColumnCount = 2, RowCount = 10 };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 74));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 76));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 76));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
        var title = new Label { Text = "超級嚕啦啦換網路版", Font = new Font(Font.FontFamily, 16, FontStyle.Bold), AutoSize = true, Anchor = AnchorStyles.Left };
        layout.Controls.Add(title, 0, 0);
        settingsButton.Dock = DockStyle.Fill; settingsButton.Margin = new Padding(2); settingsButton.AccessibleName = "設定";
        layout.Controls.Add(settingsButton, 1, 0);
        AddStatus(layout, 1, "目前網路連線狀態", connection);
        AddStatus(layout, 2, "目前公網 IP", publicIp);
        AddStatus(layout, 3, "目前 DNS", dns);
        AddWide(layout, ipButton, 4); AddWide(layout, dnsButton, 5); AddWide(layout, restoreButton, 6); AddWide(layout, updateButton, 7);
        safety.Text = "支援離線還原：檢查中"; safety.Font = new Font(Font.FontFamily, 9); safety.Dock = DockStyle.Fill; safety.TextAlign = ContentAlignment.MiddleLeft;
        layout.Controls.Add(safety, 0, 8); layout.SetColumnSpan(safety, 2);
        var assemblyVersion = typeof(MainForm).Assembly.GetName().Version;
        var versionText = assemblyVersion is null ? "版本：未知" : "v" + assemblyVersion.ToString(assemblyVersion.Build >= 0 ? 3 : 2);
        var version = new Label { Text = versionText, Font = new Font(Font.FontFamily, 8), ForeColor = Color.DimGray, Dock = DockStyle.Fill, TextAlign = ContentAlignment.BottomRight, AutoEllipsis = true, AccessibleName = "目前版本 " + versionText };
        layout.Controls.Add(version, 0, 9); layout.SetColumnSpan(version, 2);
        Controls.Add(layout);
        FormClosing += (_, e) => { if (busy && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; MessageBox.Show(this, "操作仍在進行，請稍候再關閉。", "請稍候", MessageBoxButtons.OK, MessageBoxIcon.Information); } };
        Shown += async (_, _) => await StartupAsync();
        dnsButton.Click += async (_, _) => await ChooseDnsAsync();
        restoreButton.Click += async (_, _) => await RestoreAsync();
        ipButton.Click += async (_, _) => await ChangePublicIpAsync();
        settingsButton.Click += async (_, _) => await ShowSettingsAsync();
        updateButton.Click += async (_, _) => await UpdateAsync();
        updateTimer.Tick += async (_, _) => await CheckAutomaticallyAsync();
        FormClosed += (_, _) => updateTimer.Dispose();
    }

    private static Label ValueLabel() => new() { AutoEllipsis = true, Dock = DockStyle.Fill, Text = "偵測中…", Font = new Font("Microsoft JhengHei UI", 11, FontStyle.Bold), TextAlign = ContentAlignment.MiddleLeft };
    private static Button ActionButton(string text) => new() { Text = text, FlatStyle = FlatStyle.Flat, BackColor = Color.White, Cursor = Cursors.Hand, Margin = new Padding(0, 4, 0, 4) };
    private static void AddWide(TableLayoutPanel layout, Control control, int row) { control.Dock = DockStyle.Fill; layout.Controls.Add(control, 0, row); layout.SetColumnSpan(control, 2); }
    private static void AddStatus(TableLayoutPanel layout, int row, string title, Label value)
    {
        var group = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2, ColumnCount = 1, Padding = new Padding(0, 5, 0, 4) };
        group.RowStyles.Add(new RowStyle(SizeType.Absolute, 25)); group.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        group.Controls.Add(new Label { Text = title, Dock = DockStyle.Fill, ForeColor = Color.DimGray }, 0, 0); group.Controls.Add(value, 0, 1);
        layout.Controls.Add(group, 0, row); layout.SetColumnSpan(group, 2);
    }
    private void SetBusy(bool value)
    {
        busy = value;
        ipButton.Enabled = dnsButton.Enabled = restoreButton.Enabled = updateButton.Enabled = settingsButton.Enabled = !value;
        UseWaitCursor = value;
    }
    private async Task StartupAsync()
    {
        SetBusy(true);
        try { await RefreshStatusAsync(); }
        catch (Exception e) { connection.Text = publicIp.Text = dns.Text = "未知"; safety.Text = "支援離線還原：無法確認"; ShowError("初始化未完成", e); }
        finally { SetBusy(false); }
        if (!IsDisposed) { updateTimer.Start(); if (UpdatePreferences.AutomaticCheckEnabled()) _ = CheckAutomaticallyAsync(); }
    }
    private async Task RefreshStatusAsync()
    {
        current = await backend.GetStatusAsync();
        connection.Text = current.Connection;
        publicIp.Text = current.PublicIPv4 + (string.IsNullOrWhiteSpace(current.PublicIPv6) || current.PublicIPv6 == "未知" ? "" : "\r\nIPv6：" + current.PublicIPv6);
        dns.Text = current.Dns;
        safety.Text = "支援離線還原：" + current.Safety;
    }
    private async Task RunOperationAsync(Func<Task<UiResult>> operation)
    {
        if (busy) return;
        SetBusy(true);
        try
        {
            var result = await operation();
            MessageBox.Show(this, result.Message, result.Success ? "操作完成" : "操作未完成", MessageBoxButtons.OK, result.Success ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            await RefreshStatusAsync();
        }
        catch (Exception e) { ShowError("操作未完成", e); try { await RefreshStatusAsync(); } catch { } }
        finally { SetBusy(false); }
    }
    private void ShowError(string title, Exception e) => MessageBox.Show(this, "作業發生錯誤，請稍後再試並查看操作紀錄。", title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
    private async Task UpdateAsync()
    {
        if (busy) return;
        SetBusy(true);
        updateButton.Text = "正在檢查更新…";
        try
        {
            var check = await ApplicationUpdater.CheckAsync();
            if (!check.Available || check.Update is null)
            {
                MessageBox.Show(this, check.Message, "程式更新", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            await ConfirmAndStartUpdateAsync(check.Update);
        }
        catch { MessageBox.Show(this, "無法檢查或下載更新，請稍後再試。", "更新未完成", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
        finally { if (!IsDisposed) { updateButton.Text = "檢查並更新"; SetBusy(false); } }
    }
    private async Task CheckAutomaticallyAsync()
    {
        if (checkingUpdates || busy || !UpdatePreferences.AutomaticCheckEnabled()) return;
        checkingUpdates = true;
        try
        {
            var check = await ApplicationUpdater.CheckAsync();
            if (IsDisposed || !Visible || busy || !UpdatePreferences.AutomaticCheckEnabled() || !check.Available || check.Update is null || check.Update.Version == dismissedUpdate) return;
            dismissedUpdate = check.Update.Version;
            SetBusy(true);
            try { await ConfirmAndStartUpdateAsync(check.Update); }
            finally { if (!IsDisposed) { updateButton.Text = "檢查並更新"; SetBusy(false); } }
        }
        catch { /* Automatic checking must not prevent normal or offline use. */ }
        finally { checkingUpdates = false; }
    }
    private async Task ConfirmAndStartUpdateAsync(UpdateInfo update)
    {
        using var dialog = new UpdateConfirmationDialog(update);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        updateButton.Text = "正在下載更新…";
        var result = await ApplicationUpdater.DownloadAndStartAsync(update);
        if (!result.Started)
        {
            MessageBox.Show(this, result.Message, "更新未完成", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        Application.Exit();
    }
    private bool ConfirmChange() => MessageBox.Show(this, "變更網路設定可能短暫中斷連線，正在進行的遊戲可能掉線。是否繼續？", "確認網路變更", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes;
    private async Task ChooseDnsAsync()
    {
        using var dialog = new DnsDialog();
        if (dialog.ShowDialog(this) != DialogResult.OK || !ConfirmChange()) return;
        await RunOperationAsync(() => backend.ApplyDnsAsync(dialog.Mode, dialog.Primary, dialog.Secondary));
    }
    private async Task RestoreAsync()
    {
        if (MessageBox.Show(this, "將還原本程式首次記錄的網路設定，可能短暫中斷連線，正在進行的遊戲可能掉線。原本的公網 IP 不一定會回來。是否繼續？", "恢復原始設定", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        await RunOperationAsync(backend.RestoreOriginalAsync);
    }
    private async Task ChangePublicIpAsync()
    {
        if (MessageBox.Show(this, "程式將檢查路由器是否提供 UPnP 連線管理；若提供，會嘗試重新連線。這可能中斷家中所有設備及正在進行的遊戲，且公網 IP 不一定改變。\r\n\r\n請確認您有權管理這臺路由器，並同意執行此操作。", "確認更換公網 IP", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
        await RunOperationAsync(() => backend.ApplyAdvancedAsync("public-ip", null));
    }
    private async Task ShowSettingsAsync()
    {
        if (busy) return;
        SetBusy(true);
        try
        {
            using var dialog = new SettingsForm(backend, current ?? new UiStatus("未知", "未知", "未知", "未知", "偵測未完成，請使用重新偵測網路。", "無法確認"), ConfirmChange);
            dialog.ShowDialog(this);
            try { await RefreshStatusAsync(); } catch { }
        }
        catch (Exception e) { ShowError("無法開啟設定", e); }
        finally { SetBusy(false); }
    }
}

internal sealed class DnsDialog : Form
{
    private readonly ComboBox choice = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    private readonly TextBox primary = new() { Dock = DockStyle.Fill }, secondary = new() { Dock = DockStyle.Fill };
    private readonly string[] modes = ["Original", "Automatic", "Cloudflare", "Google", "Quad9", "Custom"];
    public string Mode => modes[choice.SelectedIndex];
    public string? Primary => string.IsNullOrWhiteSpace(primary.Text) ? null : primary.Text.Trim();
    public string? Secondary => string.IsNullOrWhiteSpace(secondary.Text) ? null : secondary.Text.Trim();

    public DnsDialog()
    {
        Text = "更換 DNS"; Font = new Font("Microsoft JhengHei UI", 10); FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = MinimizeBox = false; StartPosition = FormStartPosition.CenterParent; ClientSize = new Size(430, 275);
        var panel = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(22), ColumnCount = 2, RowCount = 5 };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110)); panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (var i = 0; i < 4; i++) panel.RowStyles.Add(new RowStyle(SizeType.Absolute, 42)); panel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        choice.Items.AddRange(["原始 DNS", "自動取得 DNS", "Cloudflare DNS", "Google DNS", "Quad9 DNS", "自訂 DNS"]); choice.SelectedIndex = 0;
        panel.Controls.Add(new Label { Text = "選擇設定", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0); panel.Controls.Add(choice, 1, 0);
        panel.Controls.Add(new Label { Text = "主要 DNS", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 1); panel.Controls.Add(primary, 1, 1);
        panel.Controls.Add(new Label { Text = "備用 DNS", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2); panel.Controls.Add(secondary, 1, 2);
        var hint = new Label { Text = "自訂 DNS 請輸入 IP 位址。", AutoSize = true, ForeColor = Color.DimGray }; panel.Controls.Add(hint, 1, 3);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var ok = new Button { Text = "套用", AutoSize = true };
        var cancel = new Button { Text = "取消", DialogResult = DialogResult.Cancel, AutoSize = true };
        buttons.Controls.Add(ok); buttons.Controls.Add(cancel); panel.Controls.Add(buttons, 0, 4); panel.SetColumnSpan(buttons, 2);
        Controls.Add(panel); CancelButton = cancel;
        choice.SelectedIndexChanged += (_, _) => primary.Enabled = secondary.Enabled = choice.SelectedIndex == 5;
        primary.Enabled = secondary.Enabled = false;
        ok.Click += (_, _) =>
        {
            if (Mode == "Custom" && (!System.Net.IPAddress.TryParse(Primary, out var p) || (Secondary != null && (!System.Net.IPAddress.TryParse(Secondary, out var s) || p.AddressFamily != s.AddressFamily))))
            { MessageBox.Show(this, "請輸入有效的主要 DNS；備用 DNS 若有填寫，必須與主要 DNS 使用相同的 IP 版本。", "輸入錯誤", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            DialogResult = DialogResult.OK; Close();
        };
    }
}

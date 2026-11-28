using System.Drawing;
using System.Windows.Forms;
using SuperLulala.Backend;

namespace SuperLulala.UI;

internal sealed class UpdateConfirmationDialog : Form
{
    internal UpdateConfirmationDialog(UpdateInfo update)
    {
        Text = "更新內容";
        Font = new Font("Microsoft JhengHei UI", 10);
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(570, 420);
        MinimumSize = new Size(480, 320);
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(16), ColumnCount = 1, RowCount = 3 };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 35));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 52));
        layout.Controls.Add(new Label { Text = "發現新版 " + update.Version + "，請先閱讀更新內容。", Dock = DockStyle.Fill }, 0, 0);
        layout.Controls.Add(new TextBox { Text = update.ReleaseNotes, ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill }, 0, 1);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var confirm = new Button { Text = "確認更新", DialogResult = DialogResult.OK, AutoSize = true };
        var cancel = new Button { Text = "稍後再說", DialogResult = DialogResult.Cancel, AutoSize = true };
        buttons.Controls.Add(confirm); buttons.Controls.Add(cancel); layout.Controls.Add(buttons, 0, 2);
        Controls.Add(layout); AcceptButton = confirm; CancelButton = cancel;
    }
}

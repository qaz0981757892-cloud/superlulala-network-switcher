using SuperLulala.Backend;
using SuperLulala.UI;

static Task Delay(int _) => Task.CompletedTask;
const string confidentialProfile = "synthetic-private-profile";
static CurrentWifiProfile Good(string name) => new(ProfileReadStatus.Success, name);
static void Check(bool value, string message) { if (!value) throw new Exception(message); }

var good = new FakeSession([ReconnectState.Connected, ReconnectState.Connected, ReconnectState.Disconnected, ReconnectState.Disconnected, ReconnectState.Connected], [Good(confidentialProfile), Good(confidentialProfile), Good(confidentialProfile)]);
var result = await WifiReconnect.RunCoreAsync(good, Delay);
Check(result.Success && good.DisconnectCalls == 1 && good.ConnectCalls == 1 && good.ConnectedProfile == confidentialProfile, "原設定檔的成功流程錯誤。");
Check(!result.Message.Contains(confidentialProfile), "結果洩露設定檔名稱。");

var denied = new FakeSession([ReconnectState.Connected], [new(ProfileReadStatus.AccessDenied)]);
result = await WifiReconnect.RunCoreAsync(denied, Delay);
Check(!result.Success && denied.DisconnectCalls == 0 && denied.ConnectCalls == 0, "缺少權限時不應斷線。");

var noRights = new FakeSession([ReconnectState.Connected], [Good(confidentialProfile)]) { Allowed = false };
result = await WifiReconnect.RunCoreAsync(noRights, Delay);
Check(!result.Success && noRights.DisconnectCalls == 0 && noRights.ConnectCalls == 0, "無重連權限時不應斷線。");

var changed = new FakeSession([ReconnectState.Connected, ReconnectState.Connected], [Good(confidentialProfile), Good("other-synthetic-profile")]);
result = await WifiReconnect.RunCoreAsync(changed, Delay);
Check(!result.Success && changed.DisconnectCalls == 0, "設定檔在操作前變更時不應斷線。");

var notDisconnected = new FakeSession([], []) { DefaultState = ReconnectState.Connected, DefaultProfile = confidentialProfile };
result = await WifiReconnect.RunCoreAsync(notDisconnected, Delay);
Check(!result.Success && notDisconnected.DisconnectCalls == 1 && notDisconnected.ConnectCalls == 1, "沒有觀察到斷線時不得報告重新連線成功。");

var replaced = new FakeSession([ReconnectState.Connected, ReconnectState.Connected, ReconnectState.Connected], [Good(confidentialProfile), Good(confidentialProfile), Good("other-synthetic-profile")]);
result = await WifiReconnect.RunCoreAsync(replaced, Delay);
Check(!result.Success && replaced.DisconnectCalls == 1 && replaced.ConnectCalls == 0, "其他設定檔已連線時不得覆蓋。");

var rejected = new FakeSession([ReconnectState.Connected, ReconnectState.Connected, ReconnectState.Disconnected, ReconnectState.Disconnected], [Good(confidentialProfile), Good(confidentialProfile)]) { ConnectAccepted = false };
result = await WifiReconnect.RunCoreAsync(rejected, Delay);
Check(!result.Success && rejected.DisconnectCalls == 1 && rejected.ConnectCalls == 1, "Windows 拒絕重新連線時不得報告成功。");

var empty = await WifiReconnect.RunAsync(Guid.Empty);
Check(!empty.Success, "空網卡識別不得報告成功。");
Console.WriteLine("通過：Wi-Fi 原設定檔重連流程、權限拒絕、設定檔變更、未觀察到斷線、連線失敗及資料不外露的合成測試。");

internal sealed class FakeSession : IWifiReconnectSession
{
    private readonly Queue<ReconnectState> states;
    private readonly Queue<CurrentWifiProfile> profiles;
    internal FakeSession(IEnumerable<ReconnectState> states, IEnumerable<CurrentWifiProfile> profiles) { this.states = new(states); this.profiles = new(profiles); }
    internal ReconnectState DefaultState { get; init; } = ReconnectState.Unknown;
    internal string? DefaultProfile { get; init; }
    internal bool Allowed { get; init; } = true;
    internal bool ConnectAccepted { get; init; } = true;
    internal int DisconnectCalls { get; private set; }
    internal int ConnectCalls { get; private set; }
    internal string? ConnectedProfile { get; private set; }
    public ReconnectState GetState() => states.TryDequeue(out var value) ? value : DefaultState;
    public CurrentWifiProfile GetCurrentProfile() => profiles.TryDequeue(out var value) ? value : DefaultProfile == null ? new(ProfileReadStatus.Unavailable) : new(ProfileReadStatus.Success, DefaultProfile);
    public bool CanUseProfile(string _) => Allowed;
    public bool Disconnect() { DisconnectCalls++; return true; }
    public bool Connect(string profile) { ConnectCalls++; ConnectedProfile = profile; return ConnectAccepted; }
    public void Dispose() { }
}

using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using SuperLulala.UI;

namespace SuperLulala.Backend;

internal enum ReconnectState { Unknown, Connected, Disconnected, Transition }
internal enum ProfileReadStatus { Success, Unavailable, AccessDenied }

// The profile name is an in-memory connection parameter only. Never serialize,
// log, display, or include it in an exception or result.
internal sealed class CurrentWifiProfile
{
    internal CurrentWifiProfile(ProfileReadStatus status, string? profile = null) { Status = status; Profile = profile; }
    internal ProfileReadStatus Status { get; }
    internal string? Profile { get; }
}

internal interface IWifiReconnectSession : IDisposable
{
    ReconnectState GetState();
    CurrentWifiProfile GetCurrentProfile();
    bool CanUseProfile(string profile);
    bool Disconnect();
    bool Connect(string profile);
}

internal static class WifiReconnect
{
    internal static async Task<UiResult> RunAsync(Guid id)
    {
        if (!OperatingSystem.IsWindows() || id == Guid.Empty) return new(false, "無法確認原始 Wi-Fi 網卡，未執行重新連線。");
        try
        {
            var matches = NetworkInterface.GetAllNetworkInterfaces().Where(x => Guid.TryParse(x.Id, out var g) && g == id && x.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 && x.OperationalStatus == OperationalStatus.Up).ToArray();
            if (matches.Length != 1) return new(false, "無法確認原始 Wi-Fi 網卡，未執行重新連線。");
            using var session = NativeWifiReconnectSession.Open(id);
            return await RunCoreAsync(session, milliseconds => Task.Delay(milliseconds)).ConfigureAwait(false);
        }
        catch (Exception) { return new(false, "無法確認 Wi-Fi 重新連線狀態，請檢查目前的網路連線。"); }
    }

    internal static async Task<UiResult> RunCoreAsync(IWifiReconnectSession session, Func<int, Task> delay)
    {
        var disconnectAccepted = false;
        var disconnectAttempted = false;
        var connectAttempted = false;
        string? originalProfile = null;
        try
        {
            if (session.GetState() != ReconnectState.Connected) return new(false, "目前 Wi-Fi 未確認已連線，未執行重新連線。");
            var first = session.GetCurrentProfile();
            if (first.Status == ProfileReadStatus.AccessDenied)
                return new(false, "Windows 未允許讀取目前 Wi-Fi 連線資訊，未中斷連線；請檢查位置存取權限。");
            if (first.Status != ProfileReadStatus.Success || string.IsNullOrEmpty(first.Profile) || !session.CanUseProfile(first.Profile))
                return new(false, "無法確認目前的 Wi-Fi 設定檔或其連線權限，未中斷連線。");
            var profile = first.Profile;
            originalProfile = profile;
            var again = session.GetCurrentProfile();
            if (session.GetState() != ReconnectState.Connected || again.Status != ProfileReadStatus.Success || !string.Equals(profile, again.Profile, StringComparison.Ordinal))
                return new(false, "Wi-Fi 連線狀態已變更，未執行重新連線。");
            disconnectAttempted = true;
            if (!session.Disconnect()) return new(false, "Windows 未接受斷線要求，未執行重新連線。");
            disconnectAccepted = true;
            var disconnectedObserved = false;

            // The native call is asynchronous. Wait only for this interface;
            // never override a different profile selected by the user or OS.
            for (var i = 0; i < 20; i++)
            {
                var state = session.GetState();
                if (state == ReconnectState.Disconnected) { disconnectedObserved = true; break; }
                if (state == ReconnectState.Connected)
                {
                    var active = session.GetCurrentProfile();
                    if (active.Status != ProfileReadStatus.Success || !string.Equals(profile, active.Profile, StringComparison.Ordinal))
                        return new(false, "Wi-Fi 連線已變更或無法確認，未切換到其他設定檔。");
                }
                if (state == ReconnectState.Unknown) return new(false, "Wi-Fi 斷線狀態無法確認；請檢查目前的網路連線。");
                await delay(500).ConfigureAwait(false);
            }
            var finalState = session.GetState();
            if (finalState == ReconnectState.Disconnected) disconnectedObserved = true;
            if (finalState != ReconnectState.Disconnected)
            {
                // Only the original profile may be retried. Confirm no other
                // connected profile has appeared immediately before doing so.
                if (finalState != ReconnectState.Connected)
                    return new(false, "Wi-Fi 斷線狀態尚未確定，無法確認重新連線；請檢查網路狀態。");
                var active = session.GetCurrentProfile();
                if (active.Status != ProfileReadStatus.Success || !string.Equals(profile, active.Profile, StringComparison.Ordinal))
                    return new(false, "Wi-Fi 連線已變更或無法確認，未切換到其他設定檔。");
            }
            connectAttempted = true;
            if (!session.Connect(profile)) return new(false, "Windows 未接受重新連線要求；原有 Wi-Fi 設定檔未刪除，請檢查連線狀態。");
            for (var i = 0; i < 40; i++)
            {
                var state = session.GetState();
                if (state == ReconnectState.Disconnected) disconnectedObserved = true;
                if (state == ReconnectState.Connected)
                {
                    var connected = session.GetCurrentProfile();
                    if (disconnectedObserved && connected.Status == ProfileReadStatus.Success && string.Equals(profile, connected.Profile, StringComparison.Ordinal))
                        return new(true, "已確認原本的 Wi-Fi 設定檔重新連線。這不代表公網 IP 已變更。");
                    if (connected.Status == ProfileReadStatus.Success && !string.Equals(profile, connected.Profile, StringComparison.Ordinal))
                        return new(false, "Wi-Fi 已連至其他設定檔，未確認原本的連線恢復。");
                }
                await delay(500).ConfigureAwait(false);
            }
            return new(false, "已要求重新連線，但未能確認原本的 Wi-Fi 已恢復；請檢查網路狀態。");
        }
        catch (Exception)
        {
            // If the API was interrupted after an accepted disconnect, make
            // one best-effort attempt only when this interface is disconnected.
            if (disconnectAccepted && !connectAttempted && originalProfile != null)
                try { if (session.GetState() == ReconnectState.Disconnected) _ = session.Connect(originalProfile); } catch { }
            return new(false, disconnectAttempted ? "Wi-Fi 重新連線狀態無法確認，請檢查目前的網路連線。" : "無法確認目前的 Wi-Fi 設定檔，未執行重新連線。");
        }
    }
}

internal sealed class NativeWifiReconnectSession : IWifiReconnectSession
{
    private const uint CurrentConnection = 7, InterfaceState = 6, ProfileUser = 2;
    private const uint ExecuteAccess = 0x00020021; // READ_CONTROL | FILE_READ_DATA | FILE_EXECUTE
    private readonly Guid id;
    private IntPtr handle;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ConnectionParameters
    {
        public uint Mode;
        [MarshalAs(UnmanagedType.LPWStr)] public string Profile;
        public IntPtr Ssid;
        public IntPtr BssidList;
        public uint BssType;
        public uint Flags;
    }

    [DllImport("wlanapi.dll", ExactSpelling = true)] private static extern uint WlanOpenHandle(uint version, IntPtr reserved, out uint negotiated, out IntPtr handle);
    [DllImport("wlanapi.dll", ExactSpelling = true)] private static extern uint WlanCloseHandle(IntPtr handle, IntPtr reserved);
    [DllImport("wlanapi.dll", ExactSpelling = true)] private static extern uint WlanQueryInterface(IntPtr handle, in Guid id, uint opcode, IntPtr reserved, out uint size, out IntPtr data, IntPtr valueType);
    [DllImport("wlanapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)] private static extern uint WlanGetProfile(IntPtr handle, in Guid id, string profile, IntPtr reserved, out IntPtr xml, ref uint flags, out uint grantedAccess);
    [DllImport("wlanapi.dll", ExactSpelling = true)] private static extern uint WlanDisconnect(IntPtr handle, in Guid id, IntPtr reserved);
    [DllImport("wlanapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode)] private static extern uint WlanConnect(IntPtr handle, in Guid id, in ConnectionParameters parameters, IntPtr reserved);
    [DllImport("wlanapi.dll", ExactSpelling = true)] private static extern void WlanFreeMemory(IntPtr p);

    private NativeWifiReconnectSession(Guid id, IntPtr handle) { this.id = id; this.handle = handle; }

    internal static NativeWifiReconnectSession Open(Guid id)
    {
        if (WlanOpenHandle(2, IntPtr.Zero, out _, out var handle) != 0 || handle == IntPtr.Zero) throw new InvalidOperationException();
        return new(id, handle);
    }

    public ReconnectState GetState()
    {
        IntPtr data = IntPtr.Zero;
        try
        {
            if (WlanQueryInterface(handle, in id, InterfaceState, IntPtr.Zero, out var size, out data, IntPtr.Zero) != 0 || data == IntPtr.Zero || size != sizeof(int)) return ReconnectState.Unknown;
            return Marshal.ReadInt32(data) switch { 1 => ReconnectState.Connected, 4 => ReconnectState.Disconnected, 3 or 5 or 6 or 7 => ReconnectState.Transition, _ => ReconnectState.Unknown };
        }
        finally { if (data != IntPtr.Zero) WlanFreeMemory(data); }
    }

    public CurrentWifiProfile GetCurrentProfile()
    {
        IntPtr data = IntPtr.Zero;
        try
        {
            var error = WlanQueryInterface(handle, in id, CurrentConnection, IntPtr.Zero, out var size, out data, IntPtr.Zero);
            if (error == 5) return new(ProfileReadStatus.AccessDenied);
            // WLAN_CONNECTION_ATTRIBUTES: state + mode + WCHAR profile[256],
            // then DOT11_SSID followed by the BSS type. Do not read SSID/BSSID.
            if (error != 0 || data == IntPtr.Zero || size < 560 || Marshal.ReadInt32(data) != 1 || Marshal.ReadInt32(data, 556) != 1) return new(ProfileReadStatus.Unavailable);
            var mode = Marshal.ReadInt32(data, 4);
            if (mode is not (0 or 4)) return new(ProfileReadStatus.Unavailable);
            var raw = Marshal.PtrToStringUni(IntPtr.Add(data, 8), 256);
            if (raw == null) return new(ProfileReadStatus.Unavailable);
            var end = raw.IndexOf('\0');
            if (end <= 0 || end > 255) return new(ProfileReadStatus.Unavailable);
            return new(ProfileReadStatus.Success, raw[..end]);
        }
        finally { if (data != IntPtr.Zero) WlanFreeMemory(data); }
    }

    public bool CanUseProfile(string profile)
    {
        // Windows allocates profile XML even when only the access mask is
        // needed. Input flags are zero (never request a plaintext key); the XML
        // is never dereferenced, copied, stored or logged, and is freed here.
        IntPtr xml = IntPtr.Zero;
        uint flags = 0;
        try
        {
            if (WlanGetProfile(handle, in id, profile, IntPtr.Zero, out xml, ref flags, out var access) != 0 || xml == IntPtr.Zero) return false;
            return (flags & ProfileUser) != 0 || (access & ExecuteAccess) == ExecuteAccess;
        }
        finally { if (xml != IntPtr.Zero) WlanFreeMemory(xml); }
    }

    public bool Disconnect() => WlanDisconnect(handle, in id, IntPtr.Zero) == 0;
    public bool Connect(string profile)
    {
        var parameters = new ConnectionParameters { Mode = 0, Profile = profile, Ssid = IntPtr.Zero, BssidList = IntPtr.Zero, BssType = 1, Flags = 0 };
        return WlanConnect(handle, in id, in parameters, IntPtr.Zero) == 0;
    }
    public void Dispose() { var h = handle; handle = IntPtr.Zero; if (h != IntPtr.Zero) _ = WlanCloseHandle(h, IntPtr.Zero); }
}

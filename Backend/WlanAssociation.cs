using System.Runtime.InteropServices;

namespace SuperLulala.Backend;

public enum WlanAssociationState
{
    Unknown,
    Connected,
    Disconnected
}

/// <summary>
/// Read-only WLAN interface-state query. It does not request connection
/// attributes, profiles, SSIDs, access-point identifiers, or credentials.
/// A connected state does not establish Internet access, an infrastructure
/// connection, the selected route, or the absence of other active adapters.
/// </summary>
public static class WlanAssociation
{
    private const uint ClientVersion = 2;
    private const uint InterfaceStateOpcode = 6;

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanQueryInterface(IntPtr clientHandle, in Guid interfaceGuid, uint opcode, IntPtr reserved,
        out uint dataSize, out IntPtr data, IntPtr opcodeValueType);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern void WlanFreeMemory(IntPtr memory);

    [DllImport("wlanapi.dll", ExactSpelling = true)]
    private static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);

    public static WlanAssociationState GetState(string? interfaceId)
    {
        return Guid.TryParse(interfaceId, out var id) ? GetState(id) : WlanAssociationState.Unknown;
    }

    public static WlanAssociationState GetState(Guid interfaceId)
    {
        if (!OperatingSystem.IsWindows() || interfaceId == Guid.Empty) return WlanAssociationState.Unknown;
        var handle = IntPtr.Zero;
        var data = IntPtr.Zero;
        var state = WlanAssociationState.Unknown;
        try
        {
            if (WlanOpenHandle(ClientVersion, IntPtr.Zero, out _, out handle) == 0 && handle != IntPtr.Zero &&
                WlanQueryInterface(handle, in interfaceId, InterfaceStateOpcode, IntPtr.Zero, out var size, out data, IntPtr.Zero) == 0 &&
                data != IntPtr.Zero && size == sizeof(int))
            {
                state = Marshal.ReadInt32(data) switch
                {
                    1 => WlanAssociationState.Connected,
                    4 => WlanAssociationState.Disconnected,
                    // Not ready, ad hoc formation, transitions and unknown future
                    // values are indeterminate, not proof of disconnection.
                    _ => WlanAssociationState.Unknown
                };
            }
        }
        catch (Exception)
        {
            state = WlanAssociationState.Unknown;
        }
        finally
        {
            try { if (data != IntPtr.Zero) WlanFreeMemory(data); }
            catch (Exception) { state = WlanAssociationState.Unknown; }
            try { if (handle != IntPtr.Zero && WlanCloseHandle(handle, IntPtr.Zero) != 0) state = WlanAssociationState.Unknown; }
            catch (Exception) { state = WlanAssociationState.Unknown; }
        }
        return state;
    }
}

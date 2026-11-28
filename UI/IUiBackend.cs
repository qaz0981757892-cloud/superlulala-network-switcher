namespace SuperLulala.UI;

// The form never changes network settings directly. The backend must refuse
// operations whenever its recovery guarantees cannot be established.
public interface IUiBackend
{
    Task InitializeAsync();
    Task<UiStatus> GetStatusAsync();
    Task<UiResult> ApplyDnsAsync(string mode, string? primary, string? secondary);
    Task<UiResult> RestoreOriginalAsync();
    Task<UiResult> ApplyAdvancedAsync(string operation, string? value);
    Task<string> GetLogAsync();
}

public sealed record UiStatus(string Connection, string PublicIPv4, string PublicIPv6,
    string Dns, string Details, string Safety);
public sealed record UiResult(bool Success, string Message);

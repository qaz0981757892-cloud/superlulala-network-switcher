using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SuperLulala.UI;

internal static class Diagnostics
{
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(8) };

    public static async Task<string> TestDnsAsync(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "請輸入網域名稱。";
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(name.Trim()).WaitAsync(TimeSpan.FromSeconds(8));
            return addresses.Length == 0 ? "沒有取得解析結果。" : "解析成功：\r\n" + string.Join("\r\n", addresses.Select(x => x.ToString()));
        }
        catch (Exception) { return "DNS 解析未成功。請檢查網域名稱、DNS 設定及網路連線。"; }
    }

    public static async Task<string> TestLatencyAsync(string host)
    {
        if (string.IsNullOrWhiteSpace(host)) return "請輸入主機名稱或 IP。";
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host.Trim(), 4000);
            return reply.Status == IPStatus.Success ? $"延遲：{reply.RoundtripTime} 毫秒" : "未收到回應。有些網站不回應 Ping，這不能單獨判定網路斷線。";
        }
        catch (Exception) { return "延遲測試未成功。請檢查輸入的主機名稱及網路連線。"; }
    }

    public static async Task<string> TestWebsiteAsync(string input)
    {
        if (!Uri.TryCreate(input.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            return "請輸入以 http:// 或 https:// 開頭的完整網址。";
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            using var response = await Http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);
            var code = (int)response.StatusCode;
            var explanation = code switch
            {
                200 => "網站正常回應。",
                403 => "網站拒絕存取；這不代表整體網路斷線。",
                429 => "網站要求降低存取頻率；這不代表整體網路斷線。",
                500 => "網站伺服器發生錯誤；這不代表整體網路斷線。",
                >= 200 and < 300 => "網站已回應。",
                >= 300 and < 400 => "網站要求重新導向。",
                >= 400 and < 500 => "網站拒絕或無法處理此要求。",
                >= 500 => "網站伺服器回報錯誤。",
                _ => "網站已回應。"
            };
            return $"HTTP {code}：{explanation}";
        }
        catch (Exception) { return "網站連線未成功。請檢查網址及網路連線。\r\n單一網站測試失敗不能判定整體網路斷線。"; }
    }
}

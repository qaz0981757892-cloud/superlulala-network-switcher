using SuperLulala.Backend;

static string Input(string a, string m, string g) => System.Text.Json.JsonSerializer.Serialize(new { address = a, mask = m, gateway = g });
var good = AdvancedIpOperations.ValidateStatic(Input("192.0.2.10", "255.255.255.0", "192.0.2.1"));
if (good.Prefix != 24 || good.Address != "192.0.2.10" || good.Gateway != "192.0.2.1") throw new Exception("有效輸入未正確解析。");
var bad = new[] {
    Input("192.0.2.10", "255.0.255.0", "192.0.2.1"),
    Input("192.0.2.10", "255.255.255.0", "192.0.3.1"),
    Input("192.0.2.0", "255.255.255.0", "192.0.2.1"),
    Input("192.0.2.255", "255.255.255.0", "192.0.2.1"),
    Input("192.0.2.1", "255.255.255.0", "192.0.2.1"),
    Input("127.0.0.2", "255.255.255.0", "127.0.0.1"),
    Input("169.254.1.3", "255.255.0.0", "169.254.1.1"),
    Input("192.0.2.1", "255.255.255.255", "192.0.2.2"),
    Input("192.0.2", "255.255.255.0", "192.0.2.1"),
    Input("192.000.002.010", "255.255.255.0", "192.0.2.1")
};
foreach (var input in bad)
{
    try { AdvancedIpOperations.ValidateStatic(input); throw new Exception("錯誤的 IPv4 設定未被拒絕。"); }
    catch (ArgumentException) { }
}
Console.WriteLine("通過：IPv4、遮罩、廣播與閘道輸入驗證。");

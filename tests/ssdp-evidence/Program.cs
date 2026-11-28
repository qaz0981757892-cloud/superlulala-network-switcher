using System.Net;
using System.Text;
using SuperLulala.Backend;

var gateway = IPAddress.Parse("192.0.2.1");
var other = IPAddress.Parse("192.0.2.2");
byte[] Reply(string location) => Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nLOCATION: " + location + "\r\n\r\n");
void Check(bool condition) { if (!condition) throw new Exception("設備回應分類不正確。"); }

var empty = new SsdpEvidence();
Check(empty.ExplainNoAcceptedLocations().Contains("未收到"));
var others = new SsdpEvidence();
others.Observe(other, Reply("http://192.0.2.1/device.xml"), gateway);
Check(others.ExplainNoAcceptedLocations().Contains("其他位址"));
var malformed = new SsdpEvidence();
malformed.Observe(gateway, Encoding.ASCII.GetBytes("not a response"), gateway);
Check(malformed.ExplainNoAcceptedLocations().Contains("無法辨識"));
var named = new SsdpEvidence();
named.Observe(gateway, Reply("http://router.example.invalid/device.xml"), gateway);
Check(named.ExplainNoAcceptedLocations().Contains("使用名稱"));
var foreign = new SsdpEvidence();
foreign.Observe(gateway, Reply("http://192.0.2.2/device.xml"), gateway);
Check(foreign.ExplainNoAcceptedLocations().Contains("閘道不同"));
var duplicate = new SsdpEvidence();
duplicate.Observe(gateway, Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/a\r\nLOCATION: http://192.0.2.1/b\r\n\r\n"), gateway);
Check(duplicate.ExplainNoAcceptedLocations().Contains("無法辨識"));
var eligible = new SsdpEvidence();
eligible.Observe(gateway, Reply("http://192.0.2.1/device.xml"), gateway);
Check(eligible.ExplainNoAcceptedLocations().Contains("已收到路由器回應"));
Console.WriteLine("通過：沒有回應、其他設備、無效格式、名稱與不同位置的安全分類。");

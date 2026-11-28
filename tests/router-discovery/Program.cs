using System.Net;
using System.Text;
using System.Xml.Linq;
using SuperLulala.Backend;
var gateway = IPAddress.Parse("192.0.2.1");
byte[] Packet(string headers) => Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\n" + headers + "\r\n\r\n");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.1:8080/device.xml"), gateway) is null) throw new Exception("閘道位置解析失敗");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.2/device.xml"), gateway) is not null) throw new Exception("不應接受其他設備");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://192.0.2.1/device.xml\r\nLOCATION: http://192.0.2.1/other"), gateway) is not null) throw new Exception("不應接受重複位置");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://user@192.0.2.1/device.xml"), gateway) is not null) throw new Exception("不應接受內嵌使用者名稱");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: http://example.invalid/device.xml"), gateway) is not null) throw new Exception("不應接受網域名稱");
if (RouterDiscovery.ParseLocation(Packet("LOCATION: file:///192.0.2.1/device.xml"), gateway) is not null) throw new Exception("不應接受非 HTTP 網址");
if (RouterDiscovery.ParseLocation(Encoding.ASCII.GetBytes("HTTP/1.1 2000 INVALID\r\nLOCATION: http://192.0.2.1/device.xml\r\n\r\n"), gateway) is not null) throw new Exception("不應接受無效的狀態碼");
var requests = RouterDiscovery.SearchRequests().Select(Encoding.ASCII.GetString).ToArray();
if (requests.Length != 3 || !requests.Any(x => x.Contains("ST: upnp:rootdevice\r\n")) ||
    !requests.Any(x => x.Contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n")) ||
    !requests.Any(x => x.Contains("ST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\n")))
    throw new Exception("SSDP 搜尋目標不完整。");
var document = XDocument.Parse("<root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><SCPDURL>/description.xml</SCPDURL><controlURL>/control</controlURL></service></serviceList></device></root>");
var location = new Uri("http://192.0.2.1:8080/device.xml");
if (RouterDiscovery.ParseWanServices(document, location, gateway).Count != 1) throw new Exception("有效 IGD 描述未被接受。");
var otherRoot = XDocument.Parse(document.ToString().Replace("InternetGatewayDevice:1", "MediaServer:1"));
if (RouterDiscovery.ParseWanServices(otherRoot, location, gateway).Count != 0) throw new Exception("非 IGD 根設備不應被接受。");
var otherControl = new XDocument(document);
otherControl.Descendants().Single(x => x.Name.LocalName == "controlURL").Value = "http://192.0.2.2/control";
if (RouterDiscovery.ParseWanServices(otherControl, location, gateway).Count != 0) throw new Exception("非直接閘道控制網址不應被接受。");
static void ExpectReason(WanDiscoveryEvidence evidence, string expected)
{
    var reason = RouterDiscovery.ExplainWanDiscovery(evidence);
    if (reason is null || !reason.Contains(expected) || !reason.Contains("未變更路由器")) throw new Exception("設備偵測原因不正確。");
}
ExpectReason(new(0, 0, 0, 0, 0, 0, 0), "未取得");
ExpectReason(new(1, 0, 1, 0, 0, 0, 0), "無法讀取或解析設備描述");
ExpectReason(new(1, 1, 0, 0, 0, 0, 0), "無法確認 WAN 連線服務");
ExpectReason(new(1, 1, 0, 1, 1, 0, 0), "未同時列出");
ExpectReason(new(1, 1, 0, 2, 2, 0, 2), "多個具有重新連線動作的 WAN 服務");
ExpectReason(new(1, 1, 0, 2, 1, 1, 1), "部分設備或 WAN 服務描述無法讀取");
if (RouterDiscovery.ExplainWanDiscovery(new(1, 1, 0, 1, 1, 0, 1)) is not null) throw new Exception("唯一完整候選不應被拒絕。");
var result = await RouterDiscovery.DiscoverAsync(Guid.NewGuid());
if (result.Manufacturer != "未知" || result.Authority != "未知") throw new Exception("未知網卡不應判為已授權");
Console.WriteLine("通過：SSDP 搜尋目標、直接閘道與 IGD 限制、描述處理及分類原因。");

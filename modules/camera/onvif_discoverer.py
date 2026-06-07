"""FADI Module: ONVIF Device Discoverer | Category: Camera"""
import sys, os, socket, struct
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "ONVIF Device Discoverer"
    description = "Discovers ONVIF-compatible cameras on the local network"
    category = "camera"
    tags = ["onvif", "camera", "discovery", "iot", "network"]
    dependencies = []

    WS_DISCOVERY_MSG = b"""<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
  xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
  xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
  xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
  <e:Header>
    <w:MessageID>uuid:fadi-discovery-001</w:MessageID>
    <w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe>
      <d:Types>dn:NetworkVideoTransmitter</d:Types>
    </d:Probe>
  </e:Body>
</e:Envelope>"""

    def run(self, target=None, session=None, **kwargs):
        timeout_s = input("  Discovery timeout seconds (default 5): ").strip()
        timeout_s = int(timeout_s) if timeout_s.isdigit() else 5

        print(f"\n  Broadcasting WS-Discovery probe ({timeout_s}s)...\n")
        devices = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
            sock.settimeout(timeout_s)
            sock.sendto(self.WS_DISCOVERY_MSG, ("239.255.255.250", 3702))

            while True:
                try:
                    data, addr = sock.recvfrom(4096)
                    text = data.decode("utf-8", errors="ignore")
                    devices.append((addr[0], text[:200]))
                    print(f"  [FOUND] {addr[0]}")
                except socket.timeout:
                    break
        except Exception as e:
            return f"  Discovery failed: {e}"
        finally:
            sock.close()

        if not devices:
            return "  No ONVIF devices found on local network."

        output = f"\n  Found {len(devices)} ONVIF device(s):\n\n"
        for ip, resp in devices:
            output += f"  IP: {ip}\n"
            import re
            xaddrs = re.findall(r'<[^>]*XAddrs[^>]*>([^<]+)</[^>]*XAddrs>', resp)
            if xaddrs:
                output += f"  Service: {xaddrs[0]}\n"
            output += "\n"

        if session:
            session["log"].append({"action": f"ONVIF discovery: {len(devices)} found"})
        return output

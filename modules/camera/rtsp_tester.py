"""FADI Module: RTSP Stream Tester | Category: Camera"""
import sys, os, socket
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "RTSP Stream Tester"
    description = "Tests RTSP stream paths on IP cameras (authorized audit use)"
    category = "camera"
    tags = ["camera", "rtsp", "iot", "audit"]
    dependencies = ["requests"]

    COMMON_PATHS = [
        "/", "/live", "/live/ch0", "/live/ch1", "/stream",
        "/stream1", "/h264", "/video", "/cam/realmonitor",
        "/Streaming/Channels/1", "/axis-media/media.amp",
        "/videostream.cgi", "/mjpg/video.mjpg",
    ]

    def run(self, target=None, session=None, **kwargs):
        host = target or input("  Enter camera IP: ").strip()
        if not host:
            return "No target provided."

        port_input = input("  RTSP port (default 554): ").strip()
        port = int(port_input) if port_input.isdigit() else 554

        print(f"\n  Testing RTSP paths on {host}:{port}...\n")
        found = []

        for path in self.COMMON_PATHS:
            url = f"rtsp://{host}:{port}{path}"
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                result = s.connect_ex((host, port))
                if result == 0:
                    # Send OPTIONS request
                    req = f"OPTIONS {url} RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: FADI\r\n\r\n"
                    s.send(req.encode())
                    try:
                        resp = s.recv(512).decode("utf-8", errors="ignore")
                        if "RTSP/1.0" in resp:
                            status = resp.split("\n")[0].strip()
                            found.append((url, status))
                            print(f"  [OPEN] {url}  —  {status}")
                    except Exception:
                        pass
                s.close()
            except Exception:
                pass

        result = f"\n  Found {len(found)} accessible RTSP path(s) on {host}:{port}"
        if session:
            session["log"].append({"action": f"RTSP test: {host} → {len(found)} paths"})
        return result

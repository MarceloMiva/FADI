"""FADI Module: BLE Device Scanner | Category: Bluetooth"""
import sys, os, asyncio
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "BLE Device Scanner"
    description = "Scans for nearby BLE devices and their advertisements"
    category = "bluetooth"
    tags = ["bluetooth", "ble", "scan", "wireless"]
    dependencies = ["bleak"]

    def run(self, target=None, session=None, **kwargs):
        try:
            from bleak import BleakScanner
        except ImportError:
            return "Missing: pip install bleak"

        duration = input("  Scan duration in seconds (default 10): ").strip()
        duration = int(duration) if duration.isdigit() else 10

        print(f"\n  Scanning for BLE devices ({duration}s)...\n")

        async def scan():
            devices = await BleakScanner.discover(timeout=duration)
            return devices

        try:
            devices = asyncio.run(scan())
        except Exception as e:
            return f"  Scan failed: {e}\n  Ensure Bluetooth is enabled and permissions granted."

        if not devices:
            return "  No BLE devices found."

        output = f"\n  Found {len(devices)} device(s):\n\n"
        output += f"  {'Address':<20} {'RSSI':<8} {'Name'}\n"
        output += "  " + "-"*60 + "\n"

        for d in sorted(devices, key=lambda x: x.rssi or -999, reverse=True):
            name = d.name or "[Unknown]"
            rssi = d.rssi or "?"
            output += f"  {d.address:<20} {str(rssi)+'dBm':<8} {name}\n"

        if session:
            session["log"].append({"action": f"BLE scan: {len(devices)} devices found"})
        return output

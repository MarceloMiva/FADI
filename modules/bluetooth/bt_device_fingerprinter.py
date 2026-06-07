"""FADI Module: Bluetooth Device Fingerprinter | Category: Bluetooth"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "BT Device Fingerprinter"
    description = "Fingerprints Bluetooth devices via OUI and service UUID lookup"
    category = "bluetooth"
    tags = ["bluetooth", "fingerprint", "oui", "recon"]
    dependencies = ["requests"]

    # Common BLE Service UUIDs
    SERVICE_UUIDS = {
        "1800": "Generic Access",
        "1801": "Generic Attribute",
        "180A": "Device Information",
        "180D": "Heart Rate",
        "180F": "Battery Service",
        "1810": "Blood Pressure",
        "1812": "Human Interface Device",
        "1816": "Cycling Speed and Cadence",
        "181C": "User Data",
        "FFF0": "Custom (likely proprietary)",
        "FFE0": "HM-10 Serial (common IoT)",
        "FE95": "Xiaomi MiBeacon",
        "FEA0": "Google Nearby",
        "FD5A": "Apple HomeKit",
    }

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests, asyncio
            from bleak import BleakScanner, BleakClient
        except ImportError:
            return "Missing: pip install bleak requests"

        address = input("  Enter BLE device MAC address: ").strip()
        if not address:
            return "No address provided."

        output = f"\n  Fingerprinting: {address}\n\n"

        # OUI lookup
        oui = address.replace(":","").replace("-","")[:6].upper()
        try:
            import requests
            r = requests.get(f"https://api.macvendors.com/{oui}", timeout=5)
            if r.status_code == 200:
                output += f"  OUI Vendor : {r.text.strip()}\n"
            else:
                output += f"  OUI Vendor : Unknown\n"
        except Exception:
            output += f"  OUI Vendor : Lookup failed\n"

        # Connect and read services
        async def connect_and_read():
            try:
                async with BleakClient(address, timeout=10) as client:
                    services_info = []
                    for service in client.services:
                        uuid_short = str(service.uuid).upper()[4:8]
                        svc_name = self.SERVICE_UUIDS.get(uuid_short, "Unknown Service")
                        services_info.append((str(service.uuid), svc_name))
                        for char in service.characteristics:
                            pass
                    return services_info
            except Exception as e:
                return []

        services = asyncio.run(connect_and_read())

        if services:
            output += f"\n  Services ({len(services)}):\n"
            for uuid, name in services:
                output += f"    {uuid}  →  {name}\n"
        else:
            output += "\n  Could not connect or no services found.\n"

        if session:
            session["log"].append({"action": f"BT fingerprint: {address}"})
        return output

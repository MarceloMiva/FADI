"""FADI Module: GATT Attribute Reader | Category: Bluetooth"""
import sys, os, asyncio
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "GATT Attribute Reader"
    description = "Reads GATT characteristics from BLE devices"
    category = "bluetooth"
    tags = ["bluetooth", "gatt", "ble", "attributes"]
    dependencies = ["bleak"]

    def run(self, target=None, session=None, **kwargs):
        try:
            from bleak import BleakClient
        except ImportError:
            return "Missing: pip install bleak"

        address = input("  Enter BLE device MAC address: ").strip()
        if not address:
            return "No address provided."

        print(f"\n  Connecting to {address}...")

        async def read_gatt():
            output = ""
            try:
                async with BleakClient(address, timeout=15) as client:
                    output += f"  Connected: {client.is_connected}\n"
                    output += f"  MTU: {client.mtu_size}\n\n"

                    for service in client.services:
                        output += f"  SERVICE: {service.uuid} — {service.description}\n"
                        for char in service.characteristics:
                            props = ", ".join(char.properties)
                            output += f"    CHAR: {char.uuid} [{props}]\n"
                            if "read" in char.properties:
                                try:
                                    val = await client.read_gatt_char(char.uuid)
                                    try:
                                        readable = val.decode("utf-8", errors="replace")
                                    except Exception:
                                        readable = val.hex()
                                    output += f"      Value: {readable[:60]}\n"
                                except Exception:
                                    pass
                        output += "\n"
            except Exception as e:
                output += f"  Connection failed: {e}\n"
            return output

        result = asyncio.run(read_gatt())
        if session:
            session["log"].append({"action": f"GATT read: {address}"})
        return "\n" + result

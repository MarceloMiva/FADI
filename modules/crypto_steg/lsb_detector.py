"""FADI Module: LSB Steganography Detector | Category: Crypto/Steg"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "LSB Steg Detector"
    description = "Detects LSB steganography in images and attempts extraction"
    category = "crypto_steg"
    tags = ["steganography", "lsb", "image", "forensics"]
    dependencies = ["Pillow"]

    def run(self, target=None, session=None, **kwargs):
        try:
            from PIL import Image
        except ImportError:
            return "Missing: pip install Pillow"

        path = input("  Enter image path (PNG/BMP recommended): ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        try:
            img = Image.open(path).convert("RGB")
        except Exception as e:
            return f"  Failed to open image: {e}"

        pixels = list(img.getdata())
        width, height = img.size

        # Extract LSBs from R channel
        bits = ""
        for r, g, b in pixels[:8000]:
            bits += str(r & 1)

        # Try to decode as ASCII
        chars = []
        for i in range(0, len(bits) - 8, 8):
            byte = bits[i:i+8]
            val = int(byte, 2)
            if val == 0:
                break
            if 32 <= val <= 126:
                chars.append(chr(val))
            else:
                chars.append(".")

        extracted = "".join(chars[:200])
        printable_ratio = sum(1 for c in extracted if c != ".") / max(len(extracted), 1)

        output  = f"\n  ┌─ LSB STEGANOGRAPHY ANALYSIS ─────────────\n"
        output += f"  │  File       : {os.path.basename(path)}\n"
        output += f"  │  Dimensions : {width} x {height}\n"
        output += f"  │  Pixels     : {len(pixels):,}\n"
        output += f"  │  LSB capacity: ~{len(pixels)*3//8:,} bytes\n"
        output += f"  │\n"

        if printable_ratio > 0.7:
            output += f"  │  [DETECTED] High printable ratio ({printable_ratio:.0%}) — likely hidden text\n"
            output += f"  │  Extracted preview:\n"
            output += f"  │  {extracted[:100]}\n"
        else:
            output += f"  │  [CLEAN] Low printable ratio ({printable_ratio:.0%}) — no obvious LSB text\n"
            output += f"  │  (May still contain non-text hidden data)\n"

        output += "  └───────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"LSB scan: {os.path.basename(path)}"})
        return output

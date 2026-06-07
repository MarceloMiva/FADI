"""FADI Module: Encoding Chain Detector | Category: Crypto/Steg"""
import sys, os, base64, binascii, re
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Encoding Chain Detector"
    description = "Detects and decodes nested encoding chains (base64, hex, URL, rot13...)"
    category = "crypto_steg"
    tags = ["encoding", "ctf", "crypto", "base64", "decode"]
    dependencies = []

    def _try_base64(self, s):
        try:
            padded = s + "=" * (4 - len(s) % 4)
            decoded = base64.b64decode(padded).decode("utf-8")
            if decoded.isprintable():
                return decoded
        except Exception:
            pass
        return None

    def _try_hex(self, s):
        try:
            clean = s.replace(" ","").replace("0x","").replace("\\x","")
            decoded = bytes.fromhex(clean).decode("utf-8")
            if decoded.isprintable():
                return decoded
        except Exception:
            pass
        return None

    def _try_rot13(self, s):
        import codecs
        return codecs.decode(s, "rot_13")

    def _try_url(self, s):
        from urllib.parse import unquote
        decoded = unquote(s)
        return decoded if decoded != s else None

    def _try_binary(self, s):
        try:
            bits = s.replace(" ","")
            if all(c in "01" for c in bits) and len(bits) % 8 == 0:
                chars = [chr(int(bits[i:i+8], 2)) for i in range(0, len(bits), 8)]
                result = "".join(chars)
                if result.isprintable():
                    return result
        except Exception:
            pass
        return None

    def run(self, target=None, session=None, **kwargs):
        data = input("  Enter encoded string: ").strip()
        if not data:
            return "No input provided."

        chain = [("Original", data)]
        current = data
        max_depth = 8

        for depth in range(max_depth):
            decoded = None
            method  = None

            result = self._try_base64(current)
            if result and result != current:
                decoded, method = result, "Base64"
            elif (result := self._try_hex(current)) and result != current:
                decoded, method = result, "Hex"
            elif (result := self._try_url(current)) and result != current:
                decoded, method = result, "URL"
            elif (result := self._try_binary(current)) and result != current:
                decoded, method = result, "Binary"
            else:
                rot = self._try_rot13(current)
                if rot and rot != current and rot.isprintable():
                    decoded, method = rot, "ROT13"

            if decoded:
                chain.append((method, decoded))
                current = decoded
            else:
                break

        output = f"\n  ┌─ ENCODING CHAIN ANALYSIS ────────────────\n"
        output += f"  │  Depth: {len(chain)-1} encoding layer(s)\n  │\n"
        for i, (method, value) in enumerate(chain):
            prefix = "Input  " if i == 0 else f"Layer {i} ({method})"
            output += f"  │  {prefix}: {value[:70]}\n"
        if len(chain) > 1:
            output += f"  │\n  │  Final decoded value:\n  │  {chain[-1][1]}\n"
        output += "  └───────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"Encoding chain decoded: {len(chain)-1} layers"})
        return output

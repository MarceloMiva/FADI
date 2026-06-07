"""FADI Module: File Entropy Analyzer | Category: Crypto/Steg"""
import sys, os, math, collections
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "File Entropy Analyzer"
    description = "Detects packed, encrypted or compressed files via entropy scoring"
    category = "crypto_steg"
    tags = ["entropy", "malware", "forensics", "crypto", "packed"]
    dependencies = []

    def _entropy(self, data):
        if not data: return 0.0
        counts = collections.Counter(data)
        total = len(data)
        return -sum((c/total)*math.log2(c/total) for c in counts.values())

    def run(self, target=None, session=None, **kwargs):
        path = input("  Enter file path: ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        size = os.path.getsize(path)
        if size == 0:
            return "  File is empty."

        with open(path, "rb") as f:
            data = f.read()

        overall = self._entropy(data)

        # Section analysis — split into 256-byte chunks
        chunk_size = 256
        chunks = [data[i:i+chunk_size] for i in range(0, min(len(data), 8192), chunk_size)]
        chunk_entropies = [self._entropy(c) for c in chunks]
        max_e = max(chunk_entropies)
        min_e = min(chunk_entropies)

        # Interpretation
        if overall > 7.5:
            verdict = "[HIGH] Likely encrypted, compressed or packed"
            flag = "⚠"
        elif overall > 6.5:
            verdict = "[MEDIUM] Possibly compressed or contains binary data"
            flag = "~"
        elif overall > 5.0:
            verdict = "[LOW] Mixed content — text + binary"
            flag = "i"
        else:
            verdict = "[NORMAL] Likely plaintext or structured data"
            flag = "✓"

        # Magic bytes
        magic = data[:4].hex().upper()
        magic_map = {
            "504B0304": "ZIP archive",
            "52617221": "RAR archive",
            "7F454C46": "ELF binary (Linux)",
            "4D5A9000": "PE binary (Windows .exe)",
            "25504446": "PDF document",
            "FFD8FFE0": "JPEG image",
            "89504E47": "PNG image",
            "1F8B0800": "GZIP compressed",
        }
        file_type = magic_map.get(magic, f"Unknown (magic: {magic})")

        output  = f"\n  ┌─ ENTROPY ANALYSIS ───────────────────────\n"
        output += f"  │  File     : {os.path.basename(path)}\n"
        output += f"  │  Size     : {size:,} bytes\n"
        output += f"  │  Type     : {file_type}\n"
        output += f"  │  Entropy  : {overall:.4f} / 8.0  {flag}\n"
        output += f"  │  Max chunk: {max_e:.4f}\n"
        output += f"  │  Min chunk: {min_e:.4f}\n"
        output += f"  │\n  │  {verdict}\n"
        output += "  └───────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"Entropy: {os.path.basename(path)} → {overall:.2f}"})
        return output

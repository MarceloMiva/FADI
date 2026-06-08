"""FADI Module: Hash Tool | Category: Forensics"""
import sys, os, hashlib
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Hash Tool"
    description = "Hash files, compare hashes, verify file integrity"
    category = "forensics"
    tags = ["hash", "md5", "sha256", "integrity", "forensics"]
    termux = True
    kali   = True
    dependencies = []

    def _hash_file(self, path, algos):
        results = {}
        with open(path, "rb") as f:
            data = f.read()
        for algo in algos:
            h = hashlib.new(algo)
            h.update(data)
            results[algo] = h.hexdigest()
        return results

    def run(self, target=None, session=None, **kwargs):
        print("\n  [1] Hash a file")
        print("  [2] Compare two files")
        print("  [3] Verify hash against known value\n")
        choice = input("  Select: ").strip()

        if choice == "1":
            path = input("  File path: ").strip()
            if not os.path.exists(path): return "  File not found."
            algos = ["md5","sha1","sha256","sha512"]
            hashes = self._hash_file(path, algos)
            output  = f"\n  File: {os.path.basename(path)} ({os.path.getsize(path):,} bytes)\n\n"
            for algo, val in hashes.items():
                output += f"  {algo.upper():<8} {val}\n"
            return output

        elif choice == "2":
            path1 = input("  First file:  ").strip()
            path2 = input("  Second file: ").strip()
            if not os.path.exists(path1): return "  First file not found."
            if not os.path.exists(path2): return "  Second file not found."
            h1 = self._hash_file(path1, ["sha256"])["sha256"]
            h2 = self._hash_file(path2, ["sha256"])["sha256"]
            match = h1 == h2
            output  = f"\n  File 1: {os.path.basename(path1)}\n  SHA256: {h1}\n\n"
            output += f"  File 2: {os.path.basename(path2)}\n  SHA256: {h2}\n\n"
            output += f"  Result: {'[MATCH] Files are identical' if match else '[DIFFERENT] Files do not match'}\n"
            return output

        elif choice == "3":
            path  = input("  File path:       ").strip()
            known = input("  Known hash:      ").strip().lower()
            algo  = input("  Algorithm (md5/sha1/sha256/sha512): ").strip().lower() or "sha256"
            if not os.path.exists(path): return "  File not found."
            hashes = self._hash_file(path, [algo])
            actual = hashes[algo]
            match  = actual == known
            output  = f"\n  File:     {os.path.basename(path)}\n"
            output += f"  Expected: {known}\n"
            output += f"  Actual:   {actual}\n\n"
            output += f"  Result: {'[VERIFIED] Hash matches' if match else '[TAMPERED] Hash does not match!'}\n"
            return output
        else:
            return "Invalid choice."

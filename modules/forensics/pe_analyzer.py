"""FADI Module: PE File Analyzer | Category: Forensics"""
import sys, os, struct, math, collections
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "PE File Analyzer"
    description = "Analyzes Windows PE binaries — imports, sections, entropy, indicators"
    category = "forensics"
    tags = ["pe", "malware", "forensics", "windows", "binary"]
    termux = True
    kali   = True
    dependencies = ["pefile"]

    def _entropy(self, data):
        if not data: return 0.0
        counts = collections.Counter(data)
        total  = len(data)
        return -sum((c/total)*math.log2(c/total) for c in counts.values())

    def run(self, target=None, session=None, **kwargs):
        try:
            import pefile
        except ImportError:
            return "Missing: pip install pefile"

        path = input("  Enter PE file path (.exe, .dll, .sys): ").strip()
        if not path or not os.path.exists(path):
            return "  File not found."

        try:
            pe = pefile.PE(path)
        except Exception as e:
            return f"  Failed to parse PE: {e}"

        with open(path, "rb") as f:
            raw = f.read()

        output = f"\n  ┌─ PE ANALYSIS: {os.path.basename(path)} ────────────\n"

        # Basic info
        machine_map = {0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0x1c0: "ARM"}
        machine = machine_map.get(pe.FILE_HEADER.Machine, f"Unknown (0x{pe.FILE_HEADER.Machine:04x})")
        output += f"  │  Architecture : {machine}\n"
        output += f"  │  File Size    : {os.path.getsize(path):,} bytes\n"
        output += f"  │  Sections     : {pe.FILE_HEADER.NumberOfSections}\n"
        output += f"  │  Timestamp    : {pe.FILE_HEADER.dump_dict()['TimeDateStamp']['Value']}\n"

        # Entropy
        overall_entropy = self._entropy(raw)
        flag = "⚠ PACKED/ENCRYPTED" if overall_entropy > 7.2 else "OK"
        output += f"  │  Entropy      : {overall_entropy:.4f} / 8.0  [{flag}]\n"

        # Sections
        output += "  │\n  │  SECTIONS:\n"
        for section in pe.sections:
            name    = section.Name.decode("utf-8","ignore").strip("\x00")
            entropy = self._entropy(section.get_data())
            vsize   = section.Misc_VirtualSize
            rsize   = section.SizeOfRawData
            flag_s  = "⚠ HIGH ENTROPY" if entropy > 7.0 else ""
            output += f"  │    {name:<10} entropy:{entropy:.2f}  vsize:{vsize:<8} rsize:{rsize} {flag_s}\n"

        # Imports
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            output += "  │\n  │  IMPORTS:\n"
            suspicious = ["VirtualAlloc","WriteProcessMemory","CreateRemoteThread",
                          "LoadLibrary","GetProcAddress","WinExec","ShellExecute",
                          "URLDownloadToFile","InternetOpen","CreateProcess",
                          "RegSetValue","OpenProcess","NtUnmapViewOfSection"]
            sus_found = []
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:8]:
                dll = entry.dll.decode("utf-8","ignore")
                funcs = [imp.name.decode("utf-8","ignore")
                         for imp in entry.imports if imp.name][:6]
                output += f"  │    {dll}: {', '.join(funcs[:4])}\n"
                sus_found += [f for f in funcs if f in suspicious]

            if sus_found:
                output += f"  │\n  │  ⚠ SUSPICIOUS IMPORTS: {', '.join(set(sus_found))}\n"

        output += "  └────────────────────────────────────────────────\n"
        if session:
            session["log"].append({"action": f"PE analyzed: {os.path.basename(path)}"})
        return output

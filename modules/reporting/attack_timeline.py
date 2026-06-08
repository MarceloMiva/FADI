"""FADI Module: Attack Timeline Builder | Category: Reporting"""
import sys, os, json, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Attack Timeline Builder"
    description = "Builds a chronological attack timeline from session logs"
    category = "reporting"
    tags = ["timeline", "reporting", "pentest", "documentation"]
    termux = True
    kali   = True
    dependencies = []

    def run(self, target=None, session=None, **kwargs):
        entries = []

        if session and session.get("log"):
            entries = session["log"]
            print(f"\n  Using current session ({len(entries)} entries)")
        else:
            print("\n  No active session log. Enter timeline events manually.")
            print("  Format: HH:MM — Description (blank to stop)\n")
            while True:
                entry = input("  Event: ").strip()
                if not entry: break
                entries.append({"time": entry.split("—")[0].strip(),
                                 "action": entry.split("—")[-1].strip()})

        if not entries:
            return "  No entries to build timeline from."

        target_name = session.get("target","Unknown") if session else "Unknown"
        date  = time.strftime("%Y-%m-%d")
        output  = f"\n  ┌─ ATTACK TIMELINE ────────────────────────────\n"
        output += f"  │  Target : {target_name}\n"
        output += f"  │  Date   : {date}\n"
        output += f"  │  Events : {len(entries)}\n"
        output += "  ├───────────────────────────────────────────────\n"

        for i, entry in enumerate(entries, 1):
            t = entry.get("time","?")
            a = entry.get("action","?")
            output += f"  │  [{i:02d}] {t}  →  {a}\n"

        output += "  └───────────────────────────────────────────────\n"

        # Save
        os.makedirs("reports", exist_ok=True)
        outpath = f"reports/timeline_{date}.txt"
        with open(outpath, "w") as f:
            f.write(output)
        output += f"\n  Saved to: {outpath}\n"

        if session:
            session["log"].append({"action": "Attack timeline built"})
        return output

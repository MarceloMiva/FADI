"""FADI Module: Mask Attack Builder | Category: Password"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Mask Attack Builder"
    description = "Generates Hashcat mask attack syntax from password patterns"
    category = "password"
    tags = ["hashcat", "mask", "password", "cracking"]
    dependencies = []

    CHARSETS = {
        "?l": "lowercase (a-z)",
        "?u": "uppercase (A-Z)",
        "?d": "digits (0-9)",
        "?s": "special (!@#$...)",
        "?a": "all printable",
        "?h": "hex lowercase (0-9a-f)",
        "?H": "hex uppercase (0-9A-F)",
    }

    TEMPLATES = [
        ("Company + Year",    "?u?l?l?l?l?l?l?d?d?d?d",  "e.g. Company2024"),
        ("Name + Numbers",    "?u?l?l?l?l?d?d?d?d",        "e.g. John1234"),
        ("8 char mixed",      "?u?l?l?l?d?d?d?s",          "e.g. Pass123!"),
        ("4 digit PIN",       "?d?d?d?d",                   "e.g. 1234"),
        ("6 digit PIN",       "?d?d?d?d?d?d",               "e.g. 123456"),
        ("Keyboard walk",     "?l?l?l?l?l?l?d?d",          "e.g. qwerty12"),
        ("Month + Year",      "?u?l?l?d?d?d?d",             "e.g. Jan2024"),
        ("All lower 8",       "?l?l?l?l?l?l?l?l",          "e.g. password"),
        ("Complex 10",        "?u?l?l?l?l?d?d?d?s?s",      "e.g. Hello123!!"),
    ]

    def run(self, target=None, session=None, **kwargs):
        print("\n  ┌─ MASK ATTACK BUILDER ──────────────────────")
        print("  │")
        print("  │  Charset Reference:")
        for k, v in self.CHARSETS.items():
            print(f"  │    {k}  →  {v}")
        print("  │")
        print("  │  Common Templates:")
        for i, (name, mask, example) in enumerate(self.TEMPLATES, 1):
            print(f"  │  [{i:2}] {name:<20} {mask}  ({example})")
        print("  └────────────────────────────────────────────\n")

        print("  [B] Build custom mask")
        print("  [1-9] Use template above\n")
        choice = input("  Select: ").strip().lower()

        if choice == "b":
            mask = input("  Enter mask (e.g. ?u?l?l?l?d?d): ").strip()
            name = "Custom"
        else:
            try:
                idx = int(choice) - 1
                name, mask, _ = self.TEMPLATES[idx]
            except (ValueError, IndexError):
                return "Invalid selection."

        hash_type = input("  Hash type ID (e.g. 0=MD5, 1000=NTLM, 1800=sha512crypt): ").strip() or "0"
        hash_file = input("  Hash file path (e.g. hashes.txt): ").strip() or "hashes.txt"

        # Estimate keyspace
        sizes = {"?l":26,"?u":26,"?d":10,"?s":32,"?a":95,"?h":16,"?H":16}
        keyspace = 1
        i = 0
        chars = list(mask)
        while i < len(chars):
            if chars[i] == "?" and i+1 < len(chars):
                token = "?" + chars[i+1]
                keyspace *= sizes.get(token, 1)
                i += 2
            else:
                i += 1

        output  = f"\n  ┌─ HASHCAT COMMAND ──────────────────────────\n"
        output += f"  │  Template : {name}\n"
        output += f"  │  Mask     : {mask}\n"
        output += f"  │  Keyspace : {keyspace:,} combinations\n"
        output += f"  │\n"
        output += f"  │  Command:\n"
        output += f"  │  hashcat -a 3 -m {hash_type} {hash_file} {mask}\n"
        output += f"  │\n"
        output += f"  │  With rules:\n"
        output += f"  │  hashcat -a 3 -m {hash_type} {hash_file} {mask} --increment\n"
        output += "  └────────────────────────────────────────────\n"

        if session:
            session["log"].append({"action": f"Mask built: {mask}"})
        return output

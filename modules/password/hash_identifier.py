"""
FADI Module: Hash Identifier
Category: Password
"""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from core.base_module import BaseModule
import re

class FADIModule(BaseModule):
    name         = "Hash Identifier"
    description  = "Auto-detects hash type from a given hash string"
    author       = "Marcelo"
    version      = "1.0.0"
    category     = "password"
    tags         = ["hash", "crypto", "identify", "password"]
    termux       = True
    kali         = True
    dependencies = []

    HASH_PATTERNS = [
        (r"^[a-f0-9]{32}$",                          "MD5"),
        (r"^[a-f0-9]{40}$",                          "SHA-1"),
        (r"^[a-f0-9]{56}$",                          "SHA-224"),
        (r"^[a-f0-9]{64}$",                          "SHA-256"),
        (r"^[a-f0-9]{96}$",                          "SHA-384"),
        (r"^[a-f0-9]{128}$",                         "SHA-512"),
        (r"^\$2[aby]\$\d{2}\$.{53}$",                "bcrypt"),
        (r"^\$1\$.+\$.+$",                            "MD5-crypt"),
        (r"^\$5\$.+\$.+$",                            "SHA-256-crypt"),
        (r"^\$6\$.+\$.+$",                            "SHA-512-crypt"),
        (r"^[a-f0-9]{32}:[a-f0-9]{32}$",             "MD5 (salted)"),
        (r"^[A-Z0-9]{32}$",                           "NTLM"),
        (r"^[a-f0-9]{16}$",                           "MySQL 3.x / DES"),
        (r"^\*[A-F0-9]{40}$",                         "MySQL 4.1+"),
        (r"^[a-zA-Z0-9+/]{43}=$",                    "SHA-256 (Base64)"),
        (r"^pbkdf2_sha256\$.+\$.+\$.+$",              "Django PBKDF2-SHA256"),
        (r"^md5\$.+\$.+$",                            "Django MD5"),
        (r"^\$argon2(i|d|id)\$",                      "Argon2"),
        (r"^\$scrypt\$",                              "scrypt"),
        (r"^[a-f0-9]{8}$",                            "CRC-32 / Adler-32"),
        (r"^[a-f0-9]{48}$",                           "RIPEMD-192 / Tiger-192"),
        (r"^[a-f0-9]{28}$",                           "SHA-112 / Haval-224"),
        (r"^\{SHA\}[a-zA-Z0-9+/=]+$",                "LDAP SHA"),
        (r"^\{SSHA\}[a-zA-Z0-9+/=]+$",               "LDAP SSHA"),
    ]

    def run(self, target=None, session=None, **kwargs):
        hash_input = input("  Enter hash to identify: ").strip()
        if not hash_input:
            return "No hash provided."

        hash_clean = hash_input.lower().strip()
        matches = []

        for pattern, name in self.HASH_PATTERNS:
            if re.match(pattern, hash_clean, re.IGNORECASE):
                matches.append(name)

        if matches:
            output = f"\n  Hash   : {hash_input}"
            output += f"\n  Length : {len(hash_input)} chars\n"
            output += f"\n  Possible type(s):\n"
            for m in matches:
                output += f"    → {m}\n"
        else:
            output = f"\n  Hash   : {hash_input}"
            output += f"\n  Length : {len(hash_input)} chars"
            output += f"\n  Result : Unknown hash type\n"

        if session:
            session["log"].append({"action": f"Hash identified: {hash_input[:20]}... → {matches}"})

        return output

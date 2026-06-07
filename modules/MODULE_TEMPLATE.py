"""
FADI Module Template
Copy this file into the appropriate category folder to create a new module.
Rename the file and update the class attributes.
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from core.base_module import BaseModule


class FADIModule(BaseModule):
    # ─── Module Identity ──────────────────────────────────────────────────────
    name        = "Module Name"
    description = "What this module does in one line"
    author      = "Marcelo"
    version     = "1.0.0"
    category    = "category_name"   # recon, osint, web, network, etc.
    tags        = ["tag1", "tag2"]
    termux      = True
    kali        = True
    dependencies = []               # pip package names

    # ─── Run Method ───────────────────────────────────────────────────────────
    def run(self, target=None, session=None, **kwargs):
        """
        Main execution method.
        - target  : IP/URL from current session (may be None)
        - session : FADI session dict for logging/scope checking
        Returns: string result to display, or None
        """

        # 1. Get input
        if not target:
            target = input("  Enter target: ").strip()

        # 2. Validate / scope check
        if not target:
            return "No target provided."

        # 3. Run your logic here
        result = f"Module ran against: {target}"

        # 4. Log finding if significant (optional)
        # if session:
        #     session["log"].append({"time": "...", "action": f"Found X on {target}"})

        return result

"""FADI Module: Pretexting Script Builder | Category: Social Engineering"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Pretexting Script Builder"
    description = "Builds social engineering pretext scripts for authorized awareness training"
    category = "social_engineering"
    tags = ["social engineering", "awareness", "training", "pretext"]
    dependencies = []

    SCENARIOS = {
        "1": ("IT Helpdesk Reset",     "IT staff requesting password reset verification"),
        "2": ("HR Benefits Update",    "HR following up on open enrollment"),
        "3": ("Vendor Audit",          "External auditor requesting system access"),
        "4": ("Executive Request",     "C-suite urgent request (CEO fraud scenario)"),
        "5": ("Delivery Notification", "Package delivery requiring confirmation"),
    }

    def run(self, target=None, session=None, **kwargs):
        print("\n  PRETEXTING SCRIPT BUILDER")
        print("  [For authorized security awareness training ONLY]\n")
        for k, (name, desc) in self.SCENARIOS.items():
            print(f"  [{k}] {name} — {desc}")

        choice = input("\n  Select scenario: ").strip()
        if choice not in self.SCENARIOS:
            return "Invalid selection."

        scenario_name, _ = self.SCENARIOS[choice]
        org  = input("  Target organization name: ").strip() or "Acme Corp"
        name = input("  Target employee name (optional): ").strip() or "[Employee Name]"

        scripts = {
            "1": f"""
  === IT HELPDESK RESET — AWARENESS TRAINING SCRIPT ===
  Caller: "Hi {name}, this is [Name] from the IT Help Desk at {org}.
  We detected some unusual login attempts on your account and need
  to verify your identity before the next system maintenance window.
  Can you confirm your current password so I can reset it properly?"

  RED FLAGS this demonstrates:
  → IT will NEVER ask for your current password
  → Urgency and time pressure tactics
  → Unsolicited outreach claiming security issues
  → No way to verify caller identity
""",
            "2": f"""
  === HR BENEFITS UPDATE — AWARENESS TRAINING SCRIPT ===
  Email subject: "Action Required: Update Your Benefits Before Deadline"
  Body: "Hi {name}, HR at {org} needs you to verify your direct
  deposit information for the updated benefits package. Please click
  the link below and log in to confirm your bank details by EOD."

  RED FLAGS this demonstrates:
  → Links to external sites asking for login credentials
  → Artificial deadlines creating urgency
  → Requests for financial/personal info via email
  → Sender may spoof hr@{org.lower().replace(' ','')} .com
""",
            "3": f"""
  === VENDOR AUDIT — AWARENESS TRAINING SCRIPT ===
  Caller: "Hello, I'm [Name] from [Audit Firm], conducting a
  scheduled IT compliance audit for {org}. Your manager approved
  my access. I need temporary admin credentials to complete the
  assessment. Can you create a guest account for me?"

  RED FLAGS this demonstrates:
  → Claiming manager approval without verification
  → Requesting privileged access without formal process
  → Third-party audit should go through official channels
  → Always verify vendor identity via callback to known number
""",
            "4": f"""
  === CEO FRAUD (BEC) — AWARENESS TRAINING SCRIPT ===
  Email from: ceo@{org.lower().replace(' ','-')}-corp.com (note spoofed domain)
  Subject: "Urgent — Confidential Wire Transfer"
  Body: "Hi {name}, I'm in a meeting and can't talk. I need you
  to process an urgent wire transfer of $47,500 to a new vendor.
  This is time sensitive and confidential. Do not discuss with others.
  I'll explain everything later. Proceed immediately."

  RED FLAGS this demonstrates:
  → Spoofed domain (extra word/hyphen in domain)
  → Secrecy and isolation tactics
  → Bypassing normal approval processes
  → Urgency + financial request = BEC red flag
""",
            "5": f"""
  === DELIVERY NOTIFICATION — AWARENESS TRAINING SCRIPT ===
  SMS: "FEDEX: Your package for {name} at {org} requires
  confirmation. Track or reschedule: [malicious short link]"

  RED FLAGS this demonstrates:
  → Unsolicited SMS with shortened/suspicious URL
  → No tracking number or order reference
  → Link leads to credential harvesting page
  → Real carriers use official app/website notifications
""",
        }

        output = scripts.get(choice, "Script not found.")
        if session:
            session["log"].append({"action": f"Pretext script: {scenario_name}"})
        return output

"""
FADI Session Manager
Saves and resumes pentest engagement sessions
"""

import json
import os
import time
from pathlib import Path

SESSIONS_DIR = Path(__file__).parent.parent / "reports" / "sessions"
SESSIONS_DIR.mkdir(parents=True, exist_ok=True)


class SessionManager:
    def __init__(self):
        self.current = {
            "id": self._generate_id(),
            "target": None,
            "scope": [],
            "log": [],
            "notes": [],
            "findings": [],
            "start_time": time.strftime("%Y-%m-%d %H:%M:%S")
        }

    def _generate_id(self):
        return f"FADI-{time.strftime('%Y%m%d-%H%M%S')}"

    def set_target(self, target):
        self.current["target"] = target
        self.log_action(f"Target set: {target}")

    def add_scope(self, target):
        if target not in self.current["scope"]:
            self.current["scope"].append(target)
            self.log_action(f"Scope added: {target}")

    def in_scope(self, target):
        if not self.current["scope"]:
            return True  # No scope defined — allow all
        return any(target in s or s in target for s in self.current["scope"])

    def log_action(self, action):
        self.current["log"].append({
            "time": time.strftime("%H:%M:%S"),
            "action": action
        })

    def add_finding(self, severity, title, description, module):
        self.current["findings"].append({
            "time": time.strftime("%H:%M:%S"),
            "severity": severity,
            "title": title,
            "description": description,
            "module": module
        })

    def add_note(self, note):
        self.current["notes"].append({
            "time": time.strftime("%H:%M:%S"),
            "note": note
        })

    def save(self):
        session_file = SESSIONS_DIR / f"{self.current['id']}.json"
        with open(session_file, "w") as f:
            json.dump(self.current, f, indent=2)
        return str(session_file)

    def load(self, session_id):
        session_file = SESSIONS_DIR / f"{session_id}.json"
        if session_file.exists():
            with open(session_file) as f:
                self.current = json.load(f)
            return True
        return False

    def list_sessions(self):
        sessions = []
        for f in SESSIONS_DIR.glob("*.json"):
            try:
                with open(f) as fp:
                    data = json.load(fp)
                    sessions.append({
                        "id": data.get("id"),
                        "target": data.get("target"),
                        "start_time": data.get("start_time"),
                        "findings": len(data.get("findings", []))
                    })
            except Exception:
                pass
        return sessions

    def summary(self):
        s = self.current
        return {
            "id": s["id"],
            "target": s["target"],
            "scope": s["scope"],
            "start_time": s["start_time"],
            "actions": len(s["log"]),
            "findings": len(s["findings"]),
            "notes": len(s["notes"])
        }

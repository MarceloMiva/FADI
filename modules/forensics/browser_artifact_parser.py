"""FADI Module: Browser Artifact Parser | Category: Forensics"""
import sys, os, sqlite3, shutil, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Browser Artifact Parser"
    description = "Parses Chrome/Firefox browser history, cookies and downloads"
    category = "forensics"
    tags = ["forensics", "browser", "chrome", "firefox", "artifacts"]
    dependencies = []

    CHROME_PATHS = [
        os.path.expanduser("~/.config/google-chrome/Default/History"),
        os.path.expanduser("~/.config/chromium/Default/History"),
        "/data/data/com.android.chrome/app_chrome/Default/History",
    ]
    FIREFOX_PATHS = [
        os.path.expanduser("~/.mozilla/firefox"),
    ]

    def run(self, target=None, session=None, **kwargs):
        print("\n  [1] Chrome/Chromium History")
        print("  [2] Firefox History")
        print("  [3] Custom path\n")
        choice = input("  Select: ").strip()

        db_path = None

        if choice == "1":
            for p in self.CHROME_PATHS:
                if os.path.exists(p):
                    db_path = p
                    break
            if not db_path:
                db_path = input("  Chrome History path not found. Enter manually: ").strip()
        elif choice == "2":
            for base in self.FIREFOX_PATHS:
                if os.path.isdir(base):
                    for profile in os.listdir(base):
                        candidate = os.path.join(base, profile, "places.sqlite")
                        if os.path.exists(candidate):
                            db_path = candidate
                            break
            if not db_path:
                db_path = input("  Firefox places.sqlite path: ").strip()
        elif choice == "3":
            db_path = input("  Enter database path: ").strip()

        if not db_path or not os.path.exists(db_path):
            return "  Database not found."

        # Copy to temp (DB may be locked)
        tmp = tempfile.mktemp(suffix=".db")
        shutil.copy2(db_path, tmp)

        output = f"\n  Parsing: {os.path.basename(db_path)}\n\n"

        try:
            conn = sqlite3.connect(tmp)
            cur = conn.cursor()

            # Try Chrome schema
            try:
                cur.execute("SELECT url, title, visit_count, last_visit_time FROM urls ORDER BY last_visit_time DESC LIMIT 20")
                rows = cur.fetchall()
                if rows:
                    output += f"  {'URL':<60} {'Visits':<8} Title\n"
                    output += "  " + "-"*90 + "\n"
                    for url, title, visits, _ in rows:
                        output += f"  {str(url)[:58]:<60} {visits:<8} {str(title)[:30]}\n"
            except Exception:
                # Try Firefox schema
                try:
                    cur.execute("SELECT url, title, visit_count, last_visit_date FROM moz_places ORDER BY last_visit_date DESC LIMIT 20")
                    rows = cur.fetchall()
                    if rows:
                        output += f"  {'URL':<60} {'Visits':<8} Title\n"
                        output += "  " + "-"*90 + "\n"
                        for url, title, visits, _ in rows:
                            output += f"  {str(url)[:58]:<60} {visits:<8} {str(title or '')[:30]}\n"
                except Exception as e:
                    output += f"  Could not parse schema: {e}\n"

            conn.close()
        except Exception as e:
            output += f"  SQLite error: {e}\n"

        os.unlink(tmp)
        if session:
            session["log"].append({"action": "Browser artifacts parsed"})
        return output

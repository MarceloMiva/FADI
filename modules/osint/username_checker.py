"""FADI Module: Username Availability Checker | Category: OSINT"""
import sys, os, threading
from queue import Queue
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name = "Username Checker"
    description = "Checks username existence across 50+ platforms"
    category = "osint"
    tags = ["username", "osint", "sherlock", "social"]
    dependencies = ["requests"]

    PLATFORMS = {
        "GitHub":      "https://github.com/{}",
        "Twitter/X":   "https://twitter.com/{}",
        "Instagram":   "https://www.instagram.com/{}",
        "TikTok":      "https://www.tiktok.com/@{}",
        "Reddit":      "https://www.reddit.com/user/{}",
        "LinkedIn":    "https://www.linkedin.com/in/{}",
        "Pinterest":   "https://www.pinterest.com/{}",
        "Tumblr":      "https://{}.tumblr.com",
        "Medium":      "https://medium.com/@{}",
        "Dev.to":      "https://dev.to/{}",
        "Pastebin":    "https://pastebin.com/u/{}",
        "Keybase":     "https://keybase.io/{}",
        "Twitch":      "https://www.twitch.tv/{}",
        "YouTube":     "https://www.youtube.com/@{}",
        "Spotify":     "https://open.spotify.com/user/{}",
        "SoundCloud":  "https://soundcloud.com/{}",
        "Flickr":      "https://www.flickr.com/people/{}",
        "Steam":       "https://steamcommunity.com/id/{}",
        "Gitlab":      "https://gitlab.com/{}",
        "Bitbucket":   "https://bitbucket.org/{}",
        "HackerNews":  "https://news.ycombinator.com/user?id={}",
        "ProductHunt": "https://www.producthunt.com/@{}",
        "Replit":      "https://replit.com/@{}",
        "CodePen":     "https://codepen.io/{}",
        "Behance":     "https://www.behance.net/{}",
        "Dribbble":    "https://dribbble.com/{}",
        "Vimeo":       "https://vimeo.com/{}",
        "Telegram":    "https://t.me/{}",
        "Snapchat":    "https://www.snapchat.com/add/{}",
        "About.me":    "https://about.me/{}",
    }

    def run(self, target=None, session=None, **kwargs):
        try:
            import requests
        except ImportError:
            return "Missing: pip install requests"

        username = input("  Enter username to check: ").strip()
        if not username:
            return "No username provided."

        print(f"\n  Checking '{username}' across {len(self.PLATFORMS)} platforms...\n")

        found = []
        queue = Queue()
        lock = threading.Lock()

        for platform, url_template in self.PLATFORMS.items():
            queue.put((platform, url_template.format(username)))

        def worker():
            while not queue.empty():
                platform, url = queue.get()
                try:
                    r = requests.get(url, timeout=5, allow_redirects=True,
                                     headers={"User-Agent": "Mozilla/5.0"})
                    if r.status_code == 200:
                        with lock:
                            found.append((platform, url))
                            print(f"  [FOUND] {platform:<15} → {url}")
                except Exception:
                    pass
                queue.task_done()

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(15)]
        for t in threads: t.start()
        queue.join()

        result = f"\n  '{username}' found on {len(found)}/{len(self.PLATFORMS)} platforms."
        if session:
            session["log"].append({"action": f"Username check: {username} → {len(found)} found"})
        return result

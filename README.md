# FADI — Full Attack & Defense Interface
> *Built in Termux. Feared on Kali.*

**Author:** Marcelo (FASHIPE Oluwadamilare Ayoola)  
**Version:** 1.0.0  
**GitHub:** [MarceloMiva/FADI](https://github.com/MarceloMiva/FADI)  
**License:** MIT  

---

> ⚠️ **DISCLAIMER:** FADI is built strictly for authorized security research, penetration testing, CTF challenges, and educational use. Never run any module against systems you do not own or have explicit written permission to test.

---

## What is FADI?

FADI is a modular offensive and defensive security framework built to run natively on **Termux (Android)** and **Kali Linux**. It features a plugin-based architecture, session management, TUI dashboard, and 100+ planned modules across 14 categories.

```
███████╗ █████╗ ██████╗ ██╗
██╔════╝██╔══██╗██╔══██╗██║
█████╗  ███████║██║  ██║██║
██╔══╝  ██╔══██║██║  ██║██║
██║     ██║  ██║██████╔╝██║
╚═╝     ╚═╝  ╚═╝╚═════╝ ╚═╝
```

---

## Installation

### Termux
```bash
pkg update && pkg upgrade
pkg install python git
pip install rich requests
git clone https://github.com/MarceloMiva/FADI
cd FADI
python fadi.py
```

### Kali Linux
```bash
sudo apt update
pip3 install rich requests
git clone https://github.com/MarceloMiva/FADI
cd FADI
python3 fadi.py
```

---

## Directory Structure

```
FADI/
├── fadi.py                    # Entry point
├── core/
│   ├── engine.py              # Core engine + TUI
│   ├── base_module.py         # Base module class
│   └── session_manager.py     # Session save/resume
├── modules/
│   ├── MODULE_TEMPLATE.py     # Template for new modules
│   ├── recon/                 # Reconnaissance
│   ├── osint/                 # OSINT
│   ├── web/                   # Web App Security
│   ├── network/               # Network Attacks
│   ├── bluetooth/             # Bluetooth Security
│   ├── camera/                # Camera Security
│   ├── password/              # Password & Auth
│   ├── social_engineering/    # Social Engineering
│   ├── crypto_steg/           # Crypto & Steganography
│   ├── forensics/             # Forensics
│   ├── cloud/                 # Cloud Security
│   ├── threat_intel/          # Threat Intelligence
│   ├── opsec/                 # OPSEC
│   └── reporting/             # Reporting
├── plugins/                   # External tool wrappers
├── wordlists/                 # Built-in wordlists
├── templates/                 # Phishing/report/payload templates
├── reports/                   # Generated reports + sessions
├── config/                    # API keys, settings
└── docs/                      # Documentation
```

---

## Module Categories (101 modules planned)

| Category | Modules | Termux | Kali |
|---|---|---|---|
| Reconnaissance | 10 | ✅ | ✅ |
| OSINT | 10 | ✅ | ✅ |
| Web Application Security | 10 | ✅ | ✅ |
| Network Attacks | 8 | ⚠️ | ✅ |
| Bluetooth Security | 8 | ✅ | ✅ |
| Camera Security | 8 | ✅ | ✅ |
| Password & Auth | 6 | ✅ | ✅ |
| Social Engineering | 5 | ✅ | ✅ |
| Cryptography & Steganography | 5 | ✅ | ✅ |
| Forensics & Analysis | 5 | ✅ | ✅ |
| Cloud Security | 5 | ✅ | ✅ |
| Threat Intelligence | 5 | ✅ | ✅ |
| OPSEC | 3 | ✅ | ✅ |
| Reporting & Operations | 5 | ✅ | ✅ |
| Core Engine | 7 | ✅ | ✅ |

---

## Built Modules (v1.0.0)

| Module | Category | Status |
|---|---|---|
| IP Tracker | OSINT | ✅ Ready |
| Port Scanner | Recon | ✅ Ready |
| Hash Identifier | Password | ✅ Ready |

---

## CLI Commands

```
FADI > use <n>              Enter a module category
FADI > search <term>        Search modules by name/tag
FADI > set target <ip/url>  Set engagement target
FADI > scope add <target>   Add target to scope
FADI > session              View current session info
FADI > update               Pull latest from GitHub
FADI > exit                 Exit FADI
```

---

## Writing a Module

Copy `modules/MODULE_TEMPLATE.py` into the right category folder:

```python
from core.base_module import BaseModule

class FADIModule(BaseModule):
    name         = "My Module"
    description  = "What it does"
    category     = "recon"
    dependencies = ["requests"]

    def run(self, target=None, session=None, **kwargs):
        # your logic here
        return "result"
```

FADI auto-discovers it on next launch. No registration needed.

---

## Roadmap

- [ ] v1.1 — TUI dashboard (Textual)
- [ ] v1.2 — Plugin wrappers (nmap, hydra, sqlmap)
- [ ] v1.3 — Report generator (HTML/PDF)
- [ ] v1.4 — Session resume + timeline builder
- [ ] v2.0 — Web interface option

---

## Author

**Marcelo** — Cybersecurity student, MIVA Open University  
Builder of AYO, DARE, YSIM, Waka Lagos  
Incoming @ CrowdStrike October 2026  

> *"One framework. Every angle."*

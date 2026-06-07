#!/usr/bin/env python3
"""
███████╗ █████╗ ██████╗ ██╗
██╔════╝██╔══██╗██╔══██╗██║
█████╗  ███████║██║  ██║██║
██╔══╝  ██╔══██║██║  ██║██║
██║     ██║  ██║██████╔╝██║
╚═╝     ╚═╝  ╚═╝╚═════╝ ╚═╝

Full Attack & Defense Interface
Built in Termux. Feared on Kali.

Author  : Marcelo (FASHIPE Oluwadamilare Ayoola)
GitHub  : MarceloMiva/FADI
Version : 1.0.0
License : MIT

DISCLAIMER: For authorized security research,
penetration testing, and educational use only.
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.engine import FADIEngine

def main():
    engine = FADIEngine()
    engine.run()

if __name__ == "__main__":
    main()

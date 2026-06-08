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
Version : 1.1.0
License : MIT

DISCLAIMER: For authorized security research,
penetration testing, and educational use only.
"""

import sys, os, argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def main():
    parser = argparse.ArgumentParser(
        description="FADI — Full Attack & Defense Interface",
        epilog="Built in Termux. Feared on Kali."
    )
    parser.add_argument("--tui",     action="store_true", help="Launch Textual TUI dashboard")
    parser.add_argument("--cli",     action="store_true", help="Force CLI mode (no TUI)")
    parser.add_argument("--target",  type=str,            help="Set initial target")
    parser.add_argument("--version", action="store_true", help="Show version")
    args = parser.parse_args()

    if args.version:
        print("FADI v1.1.0 — Full Attack & Defense Interface")
        print("Author: Marcelo (FASHIPE Oluwadamilare Ayoola)")
        print("GitHub: github.com/MarceloMiva/FADI")
        sys.exit(0)

    from core.engine import FADIEngine
    engine = FADIEngine()

    if args.target:
        engine.session["target"] = args.target
        print(f"  Target set: {args.target}")

    if args.tui:
        from core.tui_textual import launch_textual
        launch_textual(engine)
    elif args.cli:
        engine.run()
    else:
        # Auto-detect: try Textual first, fallback to Rich CLI
        try:
            import textual
            from core.tui_textual import launch_textual
            launch_textual(engine)
        except ImportError:
            engine.run()

if __name__ == "__main__":
    main()

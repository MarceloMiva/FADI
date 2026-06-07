"""
FADI Core Engine
Handles module loading, session management, and TUI rendering
"""

import os
import sys
import json
import time
import importlib
import importlib.util
from pathlib import Path

# Try rich for TUI — fallback to plain if not installed
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich.columns import Columns
    from rich import box
    RICH = True
except ImportError:
    RICH = False

console = Console() if RICH else None

BANNER = r"""
███████╗ █████╗ ██████╗ ██╗
██╔════╝██╔══██╗██╔══██╗██║
█████╗  ███████║██║  ██║██║
██╔══╝  ██╔══██║██║  ██║██║
██║     ██║  ██║██████╔╝██║
╚═╝     ╚═╝  ╚═╝╚═════╝ ╚═╝
Full Attack & Defense Interface
Built in Termux. Feared on Kali.
"""

BASE_DIR = Path(__file__).parent.parent
MODULES_DIR = BASE_DIR / "modules"
CONFIG_DIR = BASE_DIR / "config"
REGISTRY_FILE = BASE_DIR / "modules" / "registry.json"


class FADIEngine:
    def __init__(self):
        self.modules = {}
        self.session = {
            "target": None,
            "scope": [],
            "log": [],
            "start_time": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        self._load_registry()
        self._discover_modules()

    # ─── Registry ────────────────────────────────────────────────────────────

    def _load_registry(self):
        if REGISTRY_FILE.exists():
            with open(REGISTRY_FILE) as f:
                self.registry = json.load(f)
        else:
            self.registry = {"categories": []}

    # ─── Module Discovery ────────────────────────────────────────────────────

    def _discover_modules(self):
        for category_dir in MODULES_DIR.iterdir():
            if not category_dir.is_dir():
                continue
            if category_dir.name.startswith("_"):
                continue
            for module_file in category_dir.glob("*.py"):
                if module_file.name.startswith("_"):
                    continue
                module_key = f"{category_dir.name}.{module_file.stem}"
                spec = importlib.util.spec_from_file_location(
                    module_key, module_file
                )
                try:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    if hasattr(mod, "FADIModule"):
                        instance = mod.FADIModule()
                        self.modules[module_key] = instance
                except Exception as e:
                    pass  # Module not ready yet — skip silently

    # ─── Display ─────────────────────────────────────────────────────────────

    def _print_banner(self):
        if RICH:
            console.print(Panel(
                Text(BANNER, style="bold red", justify="center"),
                subtitle="[dim]v1.0.0 | Author: Marcelo[/dim]",
                border_style="red"
            ))
        else:
            print(BANNER)
            print("=" * 50)

    def _print_menu(self):
        categories = self._get_categories()

        if RICH:
            table = Table(
                title="[bold red]FADI MODULE CATEGORIES[/bold red]",
                box=box.SIMPLE_HEAVY,
                border_style="red",
                show_lines=True
            )
            table.add_column("[bold]#[/bold]", style="bold yellow", width=4)
            table.add_column("[bold]Category[/bold]", style="bold white")
            table.add_column("[bold]Modules[/bold]", style="cyan", width=10)
            table.add_column("[bold]Status[/bold]", style="green")

            for i, cat in enumerate(categories, 1):
                loaded = len([m for k, m in self.modules.items()
                              if k.startswith(cat["id"])])
                total = cat.get("total", "?")
                table.add_row(
                    str(i),
                    cat["name"],
                    f"{loaded}/{total}",
                    "[green]ACTIVE[/green]" if loaded > 0 else "[dim]PLANNED[/dim]"
                )

            console.print(table)
            console.print("\n[bold yellow]OPTIONS:[/bold yellow]")
            console.print("  [cyan]use <category_number>[/cyan]  — Enter a category")
            console.print("  [cyan]search <term>[/cyan]          — Search modules")
            console.print("  [cyan]session[/cyan]                — View current session")
            console.print("  [cyan]set target <ip/url>[/cyan]    — Set engagement target")
            console.print("  [cyan]scope add <target>[/cyan]     — Add to scope")
            console.print("  [cyan]update[/cyan]                 — Pull latest from GitHub")
            console.print("  [cyan]exit[/cyan]                   — Exit FADI\n")
        else:
            print("\nFADI MODULE CATEGORIES")
            print("-" * 40)
            for i, cat in enumerate(categories, 1):
                print(f"  [{i}] {cat['name']}")
            print("\n  [u] use <n>  [s] search  [x] exit\n")

    def _get_categories(self):
        cats = []
        if self.registry.get("categories"):
            for cat in self.registry["categories"]:
                cats.append({
                    "id": cat["id"],
                    "name": cat["name"],
                    "total": len(cat.get("modules", []))
                })
        else:
            for d in sorted(MODULES_DIR.iterdir()):
                if d.is_dir() and not d.name.startswith("_"):
                    cats.append({"id": d.name, "name": d.name.replace("_", " ").title(), "total": "?"})
        return cats

    def _print_category(self, cat_id):
        cat_modules = {k: v for k, v in self.modules.items() if k.startswith(cat_id)}

        if RICH:
            table = Table(
                title=f"[bold red]{cat_id.upper()} MODULES[/bold red]",
                box=box.SIMPLE_HEAVY,
                border_style="red"
            )
            table.add_column("#", style="bold yellow", width=4)
            table.add_column("Module", style="bold white")
            table.add_column("Description", style="dim")
            table.add_column("Status", width=10)

            for i, (key, mod) in enumerate(cat_modules.items(), 1):
                name = getattr(mod, "name", key.split(".")[-1])
                desc = getattr(mod, "description", "No description")
                table.add_row(str(i), name, desc, "[green]READY[/green]")

            if not cat_modules:
                table.add_row("-", "[dim]No modules built yet[/dim]", "Modules planned — see registry", "[dim]PLANNED[/dim]")

            console.print(table)
            console.print("\n  [cyan]run <number>[/cyan] — Run a module")
            console.print("  [cyan]back[/cyan]         — Return to main menu\n")
        else:
            print(f"\n{cat_id.upper()} MODULES")
            print("-" * 40)
            for i, (key, mod) in enumerate(cat_modules.items(), 1):
                name = getattr(mod, "name", key)
                print(f"  [{i}] {name}")
            if not cat_modules:
                print("  No modules built yet for this category.")
            print()

    # ─── Session ─────────────────────────────────────────────────────────────

    def _show_session(self):
        if RICH:
            table = Table(title="[bold red]CURRENT SESSION[/bold red]", box=box.SIMPLE_HEAVY, border_style="red")
            table.add_column("Key", style="bold yellow")
            table.add_column("Value", style="cyan")
            table.add_row("Target", self.session["target"] or "[dim]Not set[/dim]")
            table.add_row("Scope", ", ".join(self.session["scope"]) or "[dim]Empty[/dim]")
            table.add_row("Start Time", self.session["start_time"])
            table.add_row("Actions Logged", str(len(self.session["log"])))
            console.print(table)
        else:
            print(f"\nTarget: {self.session['target']}")
            print(f"Scope: {self.session['scope']}")
            print(f"Start: {self.session['start_time']}\n")

    def _log(self, action):
        entry = {"time": time.strftime("%H:%M:%S"), "action": action}
        self.session["log"].append(entry)

    # ─── Command Handler ──────────────────────────────────────────────────────

    def _handle_command(self, cmd):
        parts = cmd.strip().split()
        if not parts:
            return True

        primary = parts[0].lower()

        if primary == "exit" or primary == "quit":
            if RICH:
                console.print("\n[bold red]Exiting FADI. Stay dangerous.[/bold red]\n")
            else:
                print("\nExiting FADI. Stay dangerous.\n")
            return False

        elif primary == "session":
            self._show_session()

        elif primary == "set" and len(parts) >= 3 and parts[1] == "target":
            self.session["target"] = parts[2]
            self._log(f"Target set: {parts[2]}")
            if RICH:
                console.print(f"[green]Target set:[/green] {parts[2]}")
            else:
                print(f"Target set: {parts[2]}")

        elif primary == "scope" and len(parts) >= 3 and parts[1] == "add":
            self.session["scope"].append(parts[2])
            self._log(f"Scope added: {parts[2]}")
            if RICH:
                console.print(f"[green]Added to scope:[/green] {parts[2]}")
            else:
                print(f"Added to scope: {parts[2]}")

        elif primary == "use" and len(parts) >= 2:
            cats = self._get_categories()
            try:
                idx = int(parts[1]) - 1
                cat = cats[idx]
                self._category_loop(cat["id"])
            except (ValueError, IndexError):
                if RICH:
                    console.print("[red]Invalid category number.[/red]")
                else:
                    print("Invalid category number.")

        elif primary == "search" and len(parts) >= 2:
            term = " ".join(parts[1:]).lower()
            results = [(k, v) for k, v in self.modules.items()
                       if term in k.lower() or term in getattr(v, "name", "").lower()
                       or term in getattr(v, "description", "").lower()]
            if RICH:
                if results:
                    table = Table(title=f"Search: {term}", box=box.SIMPLE_HEAVY, border_style="red")
                    table.add_column("Module", style="bold white")
                    table.add_column("Description", style="dim")
                    for k, v in results:
                        table.add_row(getattr(v, "name", k), getattr(v, "description", ""))
                    console.print(table)
                else:
                    console.print(f"[dim]No modules found for '{term}'[/dim]")
            else:
                for k, v in results:
                    print(f"  {k}: {getattr(v, 'description', '')}")

        elif primary == "update":
            if RICH:
                console.print("[yellow]Pulling latest from GitHub...[/yellow]")
            os.system("git -C " + str(BASE_DIR) + " pull origin main 2>&1")

        elif primary == "help":
            self._print_menu()

        else:
            if RICH:
                console.print(f"[red]Unknown command:[/red] {cmd}. Type [cyan]help[/cyan] for options.")
            else:
                print(f"Unknown command: {cmd}")

        return True

    def _category_loop(self, cat_id):
        self._print_category(cat_id)
        cat_modules = list(self.modules.items())
        cat_modules = [(k, v) for k, v in cat_modules if k.startswith(cat_id)]

        while True:
            try:
                if RICH:
                    cmd = console.input(f"[bold red]FADI[/bold red][white]/{cat_id}[/white] [red]>[/red] ").strip()
                else:
                    cmd = input(f"FADI/{cat_id} > ").strip()
            except (KeyboardInterrupt, EOFError):
                break

            if cmd.lower() == "back" or cmd.lower() == "":
                break
            elif cmd.lower().startswith("run "):
                try:
                    idx = int(cmd.split()[1]) - 1
                    key, mod = cat_modules[idx]
                    self._run_module(mod)
                except (ValueError, IndexError):
                    if RICH:
                        console.print("[red]Invalid module number.[/red]")
                    else:
                        print("Invalid module number.")

    def _run_module(self, mod):
        name = getattr(mod, "name", "Unknown Module")
        if RICH:
            console.print(f"\n[bold red]Running:[/bold red] [bold white]{name}[/bold white]\n")
        else:
            print(f"\nRunning: {name}\n")

        self._log(f"Ran module: {name}")

        try:
            target = self.session.get("target")
            result = mod.run(target=target, session=self.session)
            if result:
                if RICH:
                    console.print(Panel(str(result), title="[green]Result[/green]", border_style="green"))
                else:
                    print(f"\nResult:\n{result}\n")
        except Exception as e:
            if RICH:
                console.print(f"[red]Module error:[/red] {e}")
            else:
                print(f"Module error: {e}")

    # ─── Main Loop ────────────────────────────────────────────────────────────

    def run(self):
        os.system("clear" if os.name != "nt" else "cls")
        self._print_banner()

        if RICH:
            console.print(f"[dim]  Modules loaded: {len(self.modules)} | Session started: {self.session['start_time']}[/dim]\n")
        else:
            print(f"  Modules loaded: {len(self.modules)}\n")

        self._print_menu()

        while True:
            try:
                if RICH:
                    cmd = console.input("[bold red]FADI[/bold red] [red]>[/red] ").strip()
                else:
                    cmd = input("FADI > ").strip()
            except (KeyboardInterrupt, EOFError):
                print()
                break

            if not self._handle_command(cmd):
                break

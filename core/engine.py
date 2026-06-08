"""
FADI Core Engine
Handles module loading, session management, and TUI rendering
"""

import os, sys, json, time, importlib, importlib.util
from pathlib import Path

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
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

BASE_DIR    = Path(__file__).parent.parent
MODULES_DIR = BASE_DIR / "modules"
REGISTRY    = BASE_DIR / "modules" / "registry.json"


class FADIEngine:
    def __init__(self):
        self.modules  = {}
        self.session  = {
            "target": None, "scope": [],
            "log": [], "findings": [],
            "start_time": time.strftime("%Y-%m-%d %H:%M:%S")
        }
        self._load_registry()
        self._discover_modules()

    # ── Registry ──────────────────────────────────────────
    def _load_registry(self):
        if REGISTRY.exists():
            with open(REGISTRY) as f:
                self.registry = json.load(f)
        else:
            self.registry = {"categories": []}

    # ── Module Discovery ──────────────────────────────────
    def _discover_modules(self):
        for cat_dir in sorted(MODULES_DIR.iterdir()):
            if not cat_dir.is_dir() or cat_dir.name.startswith("_"):
                continue
            for mf in sorted(cat_dir.glob("*.py")):
                if mf.name.startswith("_"):
                    continue
                key  = f"{cat_dir.name}.{mf.stem}"
                spec = importlib.util.spec_from_file_location(key, mf)
                try:
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)
                    if hasattr(mod, "FADIModule"):
                        self.modules[key] = mod.FADIModule()
                except Exception:
                    pass

    # ── Categories ────────────────────────────────────────
    def _get_categories(self):
        cats = []
        for d in sorted(MODULES_DIR.iterdir()):
            if d.is_dir() and not d.name.startswith("_"):
                # Count actual .py files (excluding __init__)
                total = len([f for f in d.glob("*.py")
                             if not f.name.startswith("_")])
                cats.append({
                    "id":    d.name,
                    "name":  d.name.replace("_", " ").title(),
                    "total": total
                })
        return cats

    # ── Banner ────────────────────────────────────────────
    def _print_banner(self):
        if RICH:
            console.print(Panel(
                Text(BANNER, style="bold red", justify="center"),
                subtitle=f"[dim]v1.0.0 | Author: Marcelo[/dim]",
                border_style="red"
            ))
        else:
            print(BANNER)

    # ── Main Menu ─────────────────────────────────────────
    def _print_menu(self):
        cats = self._get_categories()
        if RICH:
            t = Table(
                title="[bold red]FADI MODULE CATEGORIES[/bold red]",
                box=box.SIMPLE_HEAVY, border_style="red", show_lines=True
            )
            t.add_column("[bold]#[/bold]",        style="bold yellow", width=4)
            t.add_column("[bold]Category[/bold]",  style="bold white")
            t.add_column("[bold]Modules[/bold]",   style="cyan",  width=10)
            t.add_column("[bold]Status[/bold]",    width=10)

            for i, cat in enumerate(cats, 1):
                loaded = len([k for k in self.modules if k.startswith(cat["id"])])
                total  = cat["total"]
                status = "[bold green]ACTIVE[/bold green]" if loaded > 0 else "[dim]PLANNED[/dim]"
                t.add_row(str(i), cat["name"], f"{loaded}/{total}", status)

            console.print(t)
            console.print("\n[bold yellow]OPTIONS:[/bold yellow]")
            console.print("  [cyan]use <n>[/cyan]              — Enter a category")
            console.print("  [cyan]search <term>[/cyan]        — Search modules")
            console.print("  [cyan]session[/cyan]              — View current session")
            console.print("  [cyan]set target <ip/url>[/cyan]  — Set engagement target")
            console.print("  [cyan]scope add <target>[/cyan]   — Add to scope")
            console.print("  [cyan]save[/cyan]                 — Save session to file")
            console.print("  [cyan]update[/cyan]               — Pull latest from GitHub")
            console.print("  [cyan]exit[/cyan]                 — Exit FADI\n")
        else:
            print("\nFADI MODULE CATEGORIES\n" + "-"*40)
            for i, cat in enumerate(cats, 1):
                loaded = len([k for k in self.modules if k.startswith(cat["id"])])
                print(f"  [{i}] {cat['name']} ({loaded}/{cat['total']})")
            print()

    # ── Category Loop ─────────────────────────────────────
    def _print_category(self, cat_id):
        cat_modules = [(k, v) for k, v in self.modules.items()
                       if k.startswith(cat_id + ".")]
        if RICH:
            t = Table(
                title=f"[bold red]{cat_id.upper()} MODULES[/bold red]",
                box=box.SIMPLE_HEAVY, border_style="red"
            )
            t.add_column("#",           style="bold yellow", width=4)
            t.add_column("Module",      style="bold white")
            t.add_column("Description", style="dim")
            t.add_column("Status",      width=8)
            if cat_modules:
                for i, (k, m) in enumerate(cat_modules, 1):
                    t.add_row(str(i),
                              getattr(m, "name", k.split(".")[-1]),
                              getattr(m, "description", "")[:55],
                              "[green]READY[/green]")
            else:
                t.add_row("-", "[dim]No modules loaded yet[/dim]", "", "[dim]–[/dim]")
            console.print(t)
            console.print("\n  [cyan]run <n>[/cyan]  — Run module   [cyan]back[/cyan]  — Return\n")
        else:
            print(f"\n{cat_id.upper()}\n" + "-"*40)
            for i, (k, m) in enumerate(cat_modules, 1):
                print(f"  [{i}] {getattr(m,'name',k)}")
            print()

    def _category_loop(self, cat_id):
        self._print_category(cat_id)
        cat_modules = [(k, v) for k, v in self.modules.items()
                       if k.startswith(cat_id + ".")]
        while True:
            try:
                prompt = (f"[bold red]FADI[/bold red][white]/{cat_id}[/white] [red]>[/red] "
                          if RICH else f"FADI/{cat_id} > ")
                cmd = (console.input(prompt) if RICH else input(prompt)).strip()
            except (KeyboardInterrupt, EOFError):
                break

            if cmd.lower() in ("back", ""):
                break
            elif cmd.lower().startswith("run "):
                try:
                    idx = int(cmd.split()[1]) - 1
                    _, mod = cat_modules[idx]
                    self._run_module(mod)
                except (ValueError, IndexError):
                    self._err("Invalid module number.")
            elif cmd.lower() == "list":
                self._print_category(cat_id)
            else:
                self._err(f"Unknown command: {cmd}")

    def _run_module(self, mod):
        name = getattr(mod, "name", "Module")
        if RICH:
            console.print(f"\n[bold red]▸ Running:[/bold red] [bold white]{name}[/bold white]\n")
        else:
            print(f"\nRunning: {name}\n")

        self._log(f"Ran: {name}")
        try:
            result = mod.run(target=self.session.get("target"), session=self.session)
            if result:
                if RICH:
                    from rich.panel import Panel
                    console.print(Panel(str(result),
                                        title="[green]Result[/green]",
                                        border_style="green"))
                else:
                    print(f"\n{result}\n")
        except Exception as e:
            self._err(f"Module error: {e}")

    # ── Session ───────────────────────────────────────────
    def _show_session(self):
        if RICH:
            t = Table(title="[bold red]SESSION[/bold red]",
                      box=box.SIMPLE_HEAVY, border_style="red")
            t.add_column("Key",   style="bold yellow")
            t.add_column("Value", style="cyan")
            t.add_row("Target",   self.session["target"] or "[dim]Not set[/dim]")
            t.add_row("Scope",    ", ".join(self.session["scope"]) or "[dim]Empty[/dim]")
            t.add_row("Started",  self.session["start_time"])
            t.add_row("Actions",  str(len(self.session["log"])))
            t.add_row("Findings", str(len(self.session["findings"])))
            console.print(t)
        else:
            print(f"\nTarget: {self.session['target']}\n"
                  f"Scope:  {self.session['scope']}\n"
                  f"Start:  {self.session['start_time']}\n")

    def _save_session(self):
        import json
        path = BASE_DIR / "reports" / f"session_{time.strftime('%Y%m%d_%H%M%S')}.json"
        path.parent.mkdir(exist_ok=True)
        with open(path, "w") as f:
            json.dump(self.session, f, indent=2)
        msg = f"Session saved: {path}"
        if RICH: console.print(f"[green]{msg}[/green]")
        else:    print(msg)

    def _log(self, action):
        self.session["log"].append({
            "time": time.strftime("%H:%M:%S"), "action": action
        })

    # ── Search ────────────────────────────────────────────
    def _search(self, term):
        term = term.lower()
        results = [
            (k, v) for k, v in self.modules.items()
            if term in k.lower()
            or term in getattr(v, "name",        "").lower()
            or term in getattr(v, "description", "").lower()
            or any(term in tag for tag in getattr(v, "tags", []))
        ]
        if RICH:
            if results:
                t = Table(title=f"[bold red]Search: {term}[/bold red]",
                          box=box.SIMPLE_HEAVY, border_style="red")
                t.add_column("#",           style="bold yellow", width=4)
                t.add_column("Module",      style="bold white")
                t.add_column("Category",    style="cyan", width=14)
                t.add_column("Description", style="dim")
                for i, (k, v) in enumerate(results, 1):
                    cat = k.split(".")[0]
                    t.add_row(str(i),
                              getattr(v, "name", k),
                              cat,
                              getattr(v, "description", "")[:50])
                console.print(t)
                console.print(f"\n  [dim]{len(results)} result(s) — type [cyan]use <category>[/cyan] to navigate[/dim]\n")
            else:
                console.print(f"[dim]  No modules found for '{term}'[/dim]\n")
        else:
            for k, v in results:
                print(f"  {k}: {getattr(v,'description','')}")

    # ── Helpers ───────────────────────────────────────────
    def _err(self, msg):
        if RICH: console.print(f"[red]  {msg}[/red]")
        else:    print(f"  {msg}")

    # ── Command Handler ───────────────────────────────────
    def _handle(self, cmd):
        parts = cmd.strip().split()
        if not parts: return True
        p = parts[0].lower()

        if p in ("exit", "quit"):
            if RICH: console.print("\n[bold red]  Exiting FADI. Stay dangerous.[/bold red]\n")
            else:    print("\nExiting FADI. Stay dangerous.\n")
            return False

        elif p == "help":
            self._print_menu()

        elif p == "session":
            self._show_session()

        elif p == "save":
            self._save_session()

        elif p == "set" and len(parts) >= 3 and parts[1] == "target":
            self.session["target"] = parts[2]
            self._log(f"Target set: {parts[2]}")
            if RICH: console.print(f"[green]  Target set:[/green] {parts[2]}")
            else:    print(f"  Target set: {parts[2]}")

        elif p == "scope" and len(parts) >= 3 and parts[1] == "add":
            self.session["scope"].append(parts[2])
            self._log(f"Scope: {parts[2]}")
            if RICH: console.print(f"[green]  Scope added:[/green] {parts[2]}")
            else:    print(f"  Scope added: {parts[2]}")

        elif p == "use" and len(parts) >= 2:
            cats = self._get_categories()
            try:
                cat = cats[int(parts[1]) - 1]
                self._category_loop(cat["id"])
                self._print_menu()
            except (ValueError, IndexError):
                self._err("Invalid category number.")

        elif p == "search" and len(parts) >= 2:
            self._search(" ".join(parts[1:]))

        elif p == "update":
            if RICH: console.print("[yellow]  Pulling latest from GitHub...[/yellow]")
            os.system(f"git -C {BASE_DIR} pull origin main")

        elif p == "modules":
            self._print_menu()

        else:
            self._err(f"Unknown command: '{cmd}'. Type help for options.")

        return True

    # ── Main Loop ─────────────────────────────────────────
    def run(self):
        os.system("clear" if os.name != "nt" else "cls")
        self._print_banner()
        if RICH:
            console.print(
                f"  [dim]Modules loaded: [bold cyan]{len(self.modules)}[/bold cyan]"
                f" | Session started: [bold cyan]{self.session['start_time']}[/bold cyan][/dim]\n"
            )
        self._print_menu()

        while True:
            try:
                prompt = "[bold red]FADI[/bold red] [red]>[/red] " if RICH else "FADI > "
                cmd = (console.input(prompt) if RICH else input(prompt)).strip()
            except (KeyboardInterrupt, EOFError):
                print()
                break
            if not self._handle(cmd):
                break

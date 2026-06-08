"""
FADI Textual TUI Dashboard
Full interactive terminal UI with panels, navigation and live output
Falls back gracefully if textual not installed
"""

try:
    from textual.app import App, ComposeResult
    from textual.widgets import (Header, Footer, Static, ListView,
                                  ListItem, Label, RichLog, Input, Button)
    from textual.containers import Horizontal, Vertical, ScrollableContainer
    from textual.binding import Binding
    from textual.reactive import reactive
    from textual import events
    TEXTUAL = True
except ImportError:
    TEXTUAL = False

try:
    from rich.text import Text
    from rich.panel import Panel
    from rich.table import Table
    from rich import box
    RICH = True
except ImportError:
    RICH = False

BANNER = """███████╗ █████╗ ██████╗ ██╗
██╔════╝██╔══██╗██╔══██╗██║
█████╗  ███████║██║  ██║██║
██╔══╝  ██╔══██║██║  ██║██║
██║     ██║  ██║██████╔╝██║
╚═╝     ╚═╝  ╚═╝╚═════╝ ╚═╝"""

CATEGORY_ICONS = {
    "recon":              "🔭",
    "osint":              "🕵️",
    "web":                "🌐",
    "network":            "🔌",
    "bluetooth":          "📡",
    "camera":             "📷",
    "password":           "🔑",
    "social_engineering": "🎭",
    "crypto_steg":        "🔐",
    "forensics":          "🔬",
    "cloud":              "☁️",
    "threat_intel":       "🛡️",
    "opsec":              "👁️",
    "reporting":          "📋",
}

CSS = """
Screen {
    background: #080c10;
}

Header {
    background: #0d1117;
    color: #ef4444;
    height: 3;
}

Footer {
    background: #0d1117;
    color: #64748b;
}

#sidebar {
    width: 28;
    background: #0d1117;
    border-right: tall #21282f;
}

#main {
    background: #080c10;
}

#output {
    background: #080c10;
    border: tall #21282f;
    height: 1fr;
}

#cmd-input {
    background: #0d1117;
    border: tall #ef4444;
    color: #e2e8f0;
    height: 3;
}

.category-item {
    color: #94a3b8;
    padding: 0 1;
}

.category-item:hover {
    color: #ef4444;
    background: #1e2530;
}

.category-item.--highlight {
    color: #ef4444;
    background: #1e2530;
}

#banner {
    color: #ef4444;
    text-align: center;
    padding: 1;
}

#stats {
    background: #0d1117;
    border-bottom: tall #21282f;
    height: 3;
    padding: 0 2;
    color: #64748b;
}

.stat-val {
    color: #ef4444;
}
"""

if TEXTUAL:
    class FADIApp(App):
        """FADI Textual TUI Application"""
        CSS = CSS
        BINDINGS = [
            Binding("q",      "quit",        "Quit"),
            Binding("escape", "back",        "Back"),
            Binding("ctrl+s", "save",        "Save Session"),
            Binding("f1",     "help",        "Help"),
            Binding("f5",     "refresh",     "Refresh"),
        ]

        def __init__(self, engine):
            super().__init__()
            self.engine = engine
            self.current_cat = None

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal():
                with Vertical(id="sidebar"):
                    yield Static(self._build_sidebar(), id="cat-list")
                with Vertical(id="main"):
                    yield Static(self._build_stats(), id="stats")
                    yield RichLog(id="output", highlight=True, markup=True)
                    yield Input(placeholder="FADI > type a command...", id="cmd-input")
            yield Footer()

        def on_mount(self):
            self._show_welcome()
            self.query_one("#cmd-input").focus()

        def _build_sidebar(self):
            cats = self.engine._get_categories()
            lines = [f"[bold red]  FADI v1.1.0[/bold red]\n"]
            lines.append(f"[dim]  {'─'*22}[/dim]")
            for i, cat in enumerate(cats, 1):
                icon  = CATEGORY_ICONS.get(cat["id"], "▸")
                loaded = len([k for k in self.engine.modules if k.startswith(cat["id"])])
                total  = cat["total"]
                lines.append(f"\n  [yellow]{i:2}[/yellow] {icon} [white]{cat['name'][:16]}[/white] [dim]{loaded}/{total}[/dim]")
            lines.append(f"\n\n  [dim]{'─'*22}[/dim]")
            lines.append(f"\n  [dim]  use <n>  search  exit[/dim]")
            return "\n".join(lines)

        def _build_stats(self):
            s = self.engine.session
            target  = s.get("target") or "Not set"
            actions = len(s.get("log", []))
            mods    = len(self.engine.modules)
            return (f"  [dim]Modules:[/dim] [red]{mods}[/red]  "
                    f"[dim]Target:[/dim] [cyan]{target}[/cyan]  "
                    f"[dim]Actions:[/dim] [green]{actions}[/green]  "
                    f"[dim]Session:[/dim] [dim]{s.get('start_time','?')}[/dim]")

        def _show_welcome(self):
            log = self.query_one("#output")
            log.write(f"[bold red]{BANNER}[/bold red]")
            log.write("")
            log.write("[bold white]Full Attack & Defense Interface[/bold white]")
            log.write("[dim]Built in Termux. Feared on Kali.[/dim]")
            log.write("")
            log.write(f"[green]Modules loaded:[/green] [bold]{len(self.engine.modules)}[/bold]  "
                      f"[green]Categories:[/green] [bold]14[/bold]")
            log.write("")
            log.write("[yellow]Commands:[/yellow]")
            log.write("  [cyan]use <n>[/cyan]          — Enter module category")
            log.write("  [cyan]search <term>[/cyan]    — Search all modules")
            log.write("  [cyan]set target <t>[/cyan]   — Set engagement target")
            log.write("  [cyan]scope add <t>[/cyan]    — Add target to scope")
            log.write("  [cyan]session[/cyan]          — View session info")
            log.write("  [cyan]plugins[/cyan]          — List external tool wrappers")
            log.write("  [cyan]save[/cyan]             — Save session to file")
            log.write("  [cyan]q / exit[/cyan]         — Exit FADI")
            log.write("")

        def on_input_submitted(self, event: Input.Submitted):
            cmd = event.value.strip()
            self.query_one("#cmd-input").value = ""
            if not cmd:
                return
            log = self.query_one("#output")
            log.write(f"\n[bold red]FADI[/bold red] [red]>[/red] [white]{cmd}[/white]")
            self._process_cmd(cmd, log)
            # Refresh sidebar stats
            self.query_one("#stats").update(self._build_stats())
            self.query_one("#cat-list").update(self._build_sidebar())

        def _process_cmd(self, cmd, log):
            parts = cmd.strip().split()
            if not parts:
                return
            p = parts[0].lower()

            if p in ("exit", "quit", "q"):
                self.exit()

            elif p == "use" and len(parts) >= 2:
                cats = self.engine._get_categories()
                try:
                    cat = cats[int(parts[1]) - 1]
                    self.current_cat = cat["id"]
                    self._show_category(cat, log)
                except (ValueError, IndexError):
                    log.write("[red]  Invalid category number.[/red]")

            elif p == "run" and len(parts) >= 2 and self.current_cat:
                cat_mods = [(k, v) for k, v in self.engine.modules.items()
                            if k.startswith(self.current_cat + ".")]
                try:
                    _, mod = cat_mods[int(parts[1]) - 1]
                    log.write(f"\n[bold red]▸ Running:[/bold red] [white]{getattr(mod,'name','?')}[/white]\n")
                    log.write("[yellow]  Switch to terminal for interactive input:[/yellow]")
                    log.write(f"[dim]  python fadi.py → use → run {parts[1]}[/dim]")
                    log.write("[dim]  (Textual TUI shows output; input is in terminal)[/dim]")
                except (ValueError, IndexError):
                    log.write("[red]  Invalid module number.[/red]")

            elif p == "search" and len(parts) >= 2:
                term = " ".join(parts[1:]).lower()
                results = [(k, v) for k, v in self.engine.modules.items()
                           if term in k.lower()
                           or term in getattr(v, "name", "").lower()
                           or term in getattr(v, "description", "").lower()
                           or any(term in t for t in getattr(v, "tags", []))]
                log.write(f"\n  [yellow]Search:[/yellow] '{term}' — {len(results)} result(s)\n")
                for k, v in results:
                    cat = k.split(".")[0]
                    log.write(f"  [cyan]{cat:<18}[/cyan] [white]{getattr(v,'name',k):<30}[/white] "
                              f"[dim]{getattr(v,'description','')[:40]}[/dim]")

            elif p == "set" and len(parts) >= 3 and parts[1] == "target":
                self.engine.session["target"] = parts[2]
                self.engine._log(f"Target: {parts[2]}")
                log.write(f"  [green]Target set:[/green] {parts[2]}")

            elif p == "scope" and len(parts) >= 3 and parts[1] == "add":
                self.engine.session["scope"].append(parts[2])
                log.write(f"  [green]Scope added:[/green] {parts[2]}")

            elif p == "session":
                s = self.engine.session
                log.write(f"\n  [yellow]SESSION INFO[/yellow]")
                log.write(f"  Target  : [cyan]{s.get('target') or 'Not set'}[/cyan]")
                log.write(f"  Scope   : [cyan]{', '.join(s.get('scope',[])) or 'Empty'}[/cyan]")
                log.write(f"  Started : [dim]{s.get('start_time')}[/dim]")
                log.write(f"  Actions : [green]{len(s.get('log',[]))}[/green]")
                log.write(f"  Findings: [red]{len(s.get('findings',[]))}[/red]")

            elif p == "plugins":
                try:
                    import sys, os
                    sys.path.insert(0, str(__import__('pathlib').Path(__file__).parent.parent))
                    from plugins.plugin_loader import PluginLoader
                    pl = PluginLoader()
                    log.write("\n  [yellow]INSTALLED PLUGINS[/yellow]\n")
                    for name, available in pl.list_plugins():
                        status = "[green]INSTALLED[/green]" if available else "[dim]NOT INSTALLED[/dim]"
                        log.write(f"  {name:<15} {status}")
                except Exception as e:
                    log.write(f"[red]  Plugin error: {e}[/red]")

            elif p == "save":
                self.engine._save_session()
                log.write("[green]  Session saved to reports/[/green]")

            elif p == "clear":
                self.query_one("#output").clear()
                self._show_welcome()

            elif p == "back":
                self.current_cat = None
                log.write("  [dim]Returned to main menu.[/dim]")

            else:
                log.write(f"[red]  Unknown: '{cmd}'[/red]  [dim]Type help for commands[/dim]")

        def _show_category(self, cat, log):
            cat_mods = [(k, v) for k, v in self.engine.modules.items()
                        if k.startswith(cat["id"] + ".")]
            icon = CATEGORY_ICONS.get(cat["id"], "▸")
            log.write(f"\n  {icon} [bold white]{cat['name'].upper()}[/bold white] "
                      f"[dim]({len(cat_mods)} modules loaded)[/dim]\n")

            for i, (k, m) in enumerate(cat_mods, 1):
                name = getattr(m, "name", k.split(".")[-1])
                desc = getattr(m, "description", "")[:50]
                termux = "[green]T[/green]" if getattr(m,"termux",True) else "[dim]–[/dim]"
                kali   = "[cyan]K[/cyan]" if getattr(m,"kali",True) else "[dim]–[/dim]"
                log.write(f"  [yellow]{i:2}[/yellow]  {termux}{kali}  [white]{name:<30}[/white] [dim]{desc}[/dim]")

            log.write(f"\n  [dim]run <n> to execute a module[/dim]")

        def action_quit(self):
            self.exit()

        def action_back(self):
            self.current_cat = None
            log = self.query_one("#output")
            log.write("[dim]  Back to main.[/dim]")

        def action_save(self):
            self.engine._save_session()
            log = self.query_one("#output")
            log.write("[green]  Session saved.[/green]")

        def action_refresh(self):
            self.query_one("#cat-list").update(self._build_sidebar())
            self.query_one("#stats").update(self._build_stats())


def launch_textual(engine):
    """Launch Textual TUI if available, fallback to Rich CLI"""
    if TEXTUAL:
        app = FADIApp(engine)
        app.run()
    else:
        print("\n[!] Textual not installed — using Rich CLI")
        print("    Install with: pip install textual\n")
        engine.run()

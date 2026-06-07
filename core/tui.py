"""
FADI Rich TUI Dashboard
Full terminal UI with navigation, live stats, and module runner
"""

try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.columns import Columns
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.live import Live
    from rich import box
    RICH = True
except ImportError:
    RICH = False

import time
import os

console = Console() if RICH else None

BANNER_SMALL = "[bold red]FADI[/bold red] [dim]Full Attack & Defense Interface[/dim]"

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

def render_dashboard(engine):
    """Render the main FADI dashboard with stats"""
    if not RICH:
        return

    console.clear()

    # Top bar
    header = Panel(
        Text("FADI — Full Attack & Defense Interface\nBuilt in Termux. Feared on Kali.",
             style="bold red", justify="center"),
        subtitle=f"[dim]v1.0.0 | {engine.session['start_time']}[/dim]",
        border_style="red",
        padding=(0, 2)
    )
    console.print(header)

    # Stats row
    stats_table = Table.grid(expand=True, padding=(0, 4))
    stats_table.add_column(justify="center")
    stats_table.add_column(justify="center")
    stats_table.add_column(justify="center")
    stats_table.add_column(justify="center")

    stats_table.add_row(
        Panel(f"[bold yellow]{len(engine.modules)}[/bold yellow]\n[dim]Modules Loaded[/dim]",
              border_style="dim", padding=(0,2)),
        Panel(f"[bold cyan]{engine.session['target'] or 'Not Set'}[/bold cyan]\n[dim]Target[/dim]",
              border_style="dim", padding=(0,2)),
        Panel(f"[bold green]{len(engine.session.get('log',[]))}[/bold green]\n[dim]Actions Logged[/dim]",
              border_style="dim", padding=(0,2)),
        Panel(f"[bold red]{len(engine.session.get('scope',[]))}[/bold red]\n[dim]Scope Entries[/dim]",
              border_style="dim", padding=(0,2)),
    )
    console.print(stats_table)

def render_category_grid(engine):
    """Render module categories as a navigable grid"""
    if not RICH:
        return

    cats = engine._get_categories()
    table = Table(
        title=None,
        box=box.SIMPLE_HEAVY,
        border_style="red",
        show_lines=True,
        expand=True
    )
    table.add_column("[bold yellow]#[/bold yellow]", width=4, justify="center")
    table.add_column("[bold]Category[/bold]")
    table.add_column("[bold]Description[/bold]", style="dim")
    table.add_column("[bold]Modules[/bold]", justify="center", width=10)
    table.add_column("[bold]Status[/bold]", justify="center", width=10)

    descriptions = {
        "recon":              "Passive & active info gathering",
        "osint":              "Open source intelligence",
        "web":                "Web application security",
        "network":            "Network analysis & attacks",
        "bluetooth":          "BLE & classic BT auditing",
        "camera":             "IP camera & CCTV auditing",
        "password":           "Password & auth testing",
        "social_engineering": "Awareness training scripts",
        "crypto_steg":        "Crypto attacks & steganography",
        "forensics":          "Digital forensics & analysis",
        "cloud":              "Cloud security & audit",
        "threat_intel":       "IOC enrichment & intel",
        "opsec":              "Operational security",
        "reporting":          "Reports & documentation",
    }

    for i, cat in enumerate(cats, 1):
        loaded = len([m for k in engine.modules if k.startswith(cat["id"])])
        total  = cat.get("total", "?")
        icon   = CATEGORY_ICONS.get(cat["id"], "▸")
        desc   = descriptions.get(cat["id"], "")
        status = "[bold green]LIVE[/bold green]" if loaded > 0 else "[dim]PLANNED[/dim]"
        table.add_row(str(i), f"{icon}  {cat['name']}", desc, f"{loaded}/{total}", status)

    console.print(table)
    console.print()
    _print_commands()

def _print_commands():
    if not RICH:
        return
    cmds = Table.grid(padding=(0,3))
    cmds.add_column(style="bold cyan")
    cmds.add_column(style="dim")
    cmds.add_column(style="bold cyan")
    cmds.add_column(style="dim")
    cmds.add_row("use <n>",          "Enter category",      "set target <t>", "Set engagement target")
    cmds.add_row("search <term>",    "Search modules",      "scope add <t>",  "Add to scope")
    cmds.add_row("session",          "View session info",   "update",         "Pull from GitHub")
    cmds.add_row("save",             "Save session",        "exit",           "Exit FADI")
    console.print(Panel(cmds, title="[bold red]COMMANDS[/bold red]",
                        border_style="dim", padding=(0,1)))
    console.print()

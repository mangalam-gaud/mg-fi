"""
ui/display.py — Rich TUI Components for mg-fi
All banners, tables, panels, progress bars, and live displays live here.
"""

import time
from typing import List, Optional
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.align import Align
from rich.progress import (
    Progress, BarColumn, TextColumn,
    SpinnerColumn, MofNCompleteColumn,
)
from rich.rule import Rule
from rich import box

console = Console()

# ─────────────────────────────────────────────
# BANNER
# ─────────────────────────────────────────────
BANNER = r"""
  _ __ ___   __ _      / _(_)
 | '_ ` _ \ / _` |____| |_| |
 | | | | | | (_| |____|  _| |
 |_| |_| |_|\__, |    |_| |_|
             |___/
"""

def show_banner() -> None:
    """Print the stylised mg-fi ASCII banner."""
    text = Text(BANNER, style="bold cyan", justify="center")
    subtitle = Text(
        "⚡  Automated Wireless Security Auditing Suite  ⚡",
        style="bold magenta", justify="center",
    )
    version = Text(
        "v1.0.0  |  For Authorised Penetration Testing Only",
        style="dim white", justify="center",
    )
    # Rich Text objects cannot be concatenated with plain str — use append_text instead
    text.append("\n")
    text.append_text(subtitle)
    text.append("\n")
    text.append_text(version)
    panel = Panel(
        Align.center(text),
        border_style="bright_cyan",
        box=box.DOUBLE_EDGE,
    )
    console.print(panel)
    console.print()


# ─────────────────────────────────────────────
# DEPENDENCY TABLE
# ─────────────────────────────────────────────
def show_dependency_table(results: dict) -> None:
    """
    Display dependency scan results.
    results  →  { "tool": bool }   (True = found)
    """
    table = Table(
        title="[bold cyan]Pre-Flight Dependency Check[/bold cyan]",
        box=box.ROUNDED,
        border_style="cyan",
        header_style="bold white on dark_blue",
        show_lines=True,
    )
    table.add_column("Tool", style="bold yellow", justify="left")
    table.add_column("Status", justify="center")
    table.add_column("Notes", style="dim")

    notes_map = {
        "aircrack-ng": "WPA/WEP cracking",
        "airodump-ng": "Packet capture (aircrack-ng suite)",
        "aireplay-ng": "Deauth injection (aircrack-ng suite)",
        "airmon-ng":   "Monitor mode management",
        "bully":       "WPS brute-force (primary)",
        "reaver":      "WPS brute-force (fallback)",
        "hashcat":     "GPU-accelerated offline cracking",
        "hcxtools":    "PMKID / PCAPNG conversion",
    }

    all_ok = True
    for tool, found in results.items():
        status = "[bold green]✔ Found[/bold green]" if found else "[bold red]✘ Missing[/bold red]"
        if not found:
            all_ok = False
        note = notes_map.get(tool, "")
        table.add_row(tool, status, note)

    console.print(table)
    if not all_ok:
        console.print(
            Panel(
                "[bold yellow]⚠  Some tools are missing.  Install them via:[/bold yellow]\n"
                "[cyan]sudo apt install aircrack-ng bully reaver hashcat hcxtools[/cyan]",
                border_style="yellow",
                title="[yellow]Warning[/yellow]",
            )
        )
    else:
        console.print(Panel("[bold green]✔ All dependencies satisfied.[/bold green]",
                            border_style="green"))
    console.print()


# ─────────────────────────────────────────────
# INTERFACE TABLE
# ─────────────────────────────────────────────
def show_interface_table(interfaces: List[str]) -> None:
    """Print numbered list of detected wireless interfaces."""
    table = Table(
        title="[bold cyan]Detected Wireless Interfaces[/bold cyan]",
        box=box.SIMPLE_HEAVY,
        border_style="cyan",
        header_style="bold magenta",
    )
    table.add_column("#", style="bold yellow", justify="right")
    table.add_column("Interface", style="bold white")

    for idx, iface in enumerate(interfaces, start=1):
        table.add_row(str(idx), iface)

    console.print(table)


# ─────────────────────────────────────────────
# TARGET TABLE (post-scan)
# ─────────────────────────────────────────────
def show_target_table(targets: List[dict]) -> None:
    """
    Display discovered APs in a numbered table.
    Each target dict: {BSSID, ESSID, CH, ENC, PWR}
    """
    table = Table(
        title=f"[bold cyan]Discovered Targets ({len(targets)} found)[/bold cyan]",
        box=box.ROUNDED,
        border_style="bright_cyan",
        header_style="bold white on dark_blue",
        show_lines=True,
    )
    table.add_column("#",     style="bold yellow",  justify="right")
    table.add_column("ESSID", style="bold white",   justify="left",   no_wrap=True)
    table.add_column("BSSID", style="cyan",         justify="center", no_wrap=True)
    table.add_column("CH",    style="magenta",      justify="center")
    table.add_column("ENC",   style="green",        justify="center")
    table.add_column("PWR",   style="red",          justify="center")

    for idx, t in enumerate(targets, start=1):
        pwr = t.get("PWR", "")
        try:
            pwr_val = int(pwr)
            if pwr_val >= -50:
                pwr_str = f"[bold green]{pwr}[/bold green]"
            elif pwr_val >= -70:
                pwr_str = f"[yellow]{pwr}[/yellow]"
            else:
                pwr_str = f"[red]{pwr}[/red]"
        except (ValueError, TypeError):
            pwr_str = str(pwr)

        table.add_row(
            str(idx),
            t.get("ESSID", "<hidden>") or "<hidden>",
            t.get("BSSID", ""),
            t.get("CH", ""),
            t.get("ENC", ""),
            pwr_str,
        )

    console.print(table)


# ─────────────────────────────────────────────
# PHASE HEADER
# ─────────────────────────────────────────────
def show_phase_header(target: dict, phase: int, label: str) -> None:
    """Print an attack-phase banner for a specific target."""
    bssid = target.get("BSSID", "??")
    essid = target.get("ESSID", "??") or "Hidden"
    title = f"[bold red]Phase {phase}[/bold red] — [bold yellow]{label}[/bold yellow]"
    body  = (
        f"[cyan]Target :[/cyan] [bold white]{essid}[/bold white]  "
        f"([dim]{bssid}[/dim])\n"
        f"[cyan]Phase   :[/cyan] {phase}/3   "
        f"[cyan]Timeout :[/cyan] 300 s"
    )
    console.print(Panel(body, title=title, border_style="red"))


# ─────────────────────────────────────────────
# COUNTDOWN SPINNER
# ─────────────────────────────────────────────
def live_countdown(seconds: int, label: str = "Scanning") -> None:
    """
    Show a rich countdown progress bar for `seconds` seconds.
    Used for the 60-second airodump scan timer.
    Returns when done (or can be interrupted externally).
    """
    with Progress(
        SpinnerColumn(style="bold cyan"),
        TextColumn(f"[bold cyan]{label}[/bold cyan]"),
        BarColumn(bar_width=40, style="cyan", complete_style="bright_cyan"),
        TextColumn("[bold white]{task.percentage:>5.1f}%[/bold white]"),
        TextColumn("[dim]{task.completed}/{task.total}s[/dim]"),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(label, total=seconds)
        for _ in range(seconds):
            time.sleep(1)
            progress.advance(task)


# ─────────────────────────────────────────────
# CRACKING PROGRESS (Live)
# ─────────────────────────────────────────────
def build_crack_progress() -> Progress:
    """
    Return a configured Progress object for the cracking phase.
    Caller manages the Live context.
    """
    return Progress(
        SpinnerColumn(style="bold red"),
        TextColumn("[bold red]Cracking[/bold red]"),
        BarColumn(bar_width=38, style="red", complete_style="bright_green"),
        MofNCompleteColumn(),
        TextColumn("[yellow]{task.percentage:>5.1f}%[/yellow]"),
        TextColumn("| [cyan]{task.fields[keys_sec]}[/cyan] k/s"),
        TextColumn("| [magenta]⏱ {task.fields[countdown]}[/magenta]"),
        console=console,
    )


# ─────────────────────────────────────────────
# MID-ATTACK INTERRUPT MENU
# ─────────────────────────────────────────────
def show_interrupt_menu() -> str:
    """
    Display the mid-attack pause menu.
    Returns the user's choice: 's', 'e', or 'c'.
    """
    console.print()
    console.print(Panel(
        "[bold yellow]⚡ Attack Interrupted[/bold yellow]\n\n"
        "  [[bold cyan]s[/bold cyan]] Skip this target\n"
        "  [[bold red]e[/bold red]] Exit & cleanup\n"
        "  [[bold green]c[/bold green]] Continue attack",
        title="[bold red]Paused[/bold red]",
        border_style="yellow",
        width=40,
    ))
    while True:
        choice = console.input("[bold yellow]Choice [s/e/c]: [/bold yellow]").strip().lower()
        if choice in ("s", "e", "c"):
            return choice
        console.print("[red]Invalid choice. Enter s, e, or c.[/red]")


# ─────────────────────────────────────────────
# SUCCESS / FAILURE PANELS
# ─────────────────────────────────────────────
def show_success(essid: str, bssid: str, psk: str, method: str) -> None:
    console.print(Panel(
        f"[bold green]🔓 Password Found![/bold green]\n\n"
        f"  [cyan]ESSID  :[/cyan] [bold white]{essid}[/bold white]\n"
        f"  [cyan]BSSID  :[/cyan] {bssid}\n"
        f"  [cyan]PSK    :[/cyan] [bold yellow]{psk}[/bold yellow]\n"
        f"  [cyan]Method :[/cyan] {method}",
        border_style="bright_green",
        title="[bold green]✔ SUCCESS[/bold green]",
    ))


def show_failure(essid: str, bssid: str) -> None:
    console.print(Panel(
        f"[bold red]Target not cracked.[/bold red]\n"
        f"  [cyan]ESSID :[/cyan] {essid or 'Hidden'}   "
        f"[cyan]BSSID :[/cyan] {bssid}",
        border_style="red",
        title="[red]✘ FAILED[/red]",
    ))


# ─────────────────────────────────────────────
# SECTION DIVIDERS
# ─────────────────────────────────────────────
def divider(label: str = "") -> None:
    console.print(Rule(f"[bold cyan]{label}[/bold cyan]", style="cyan"))


def print_info(msg: str) -> None:
    console.print(f"[bold blue]ℹ[/bold blue]  {msg}")


def print_ok(msg: str) -> None:
    console.print(f"[bold green]✔[/bold green]  {msg}")


def print_warn(msg: str) -> None:
    console.print(f"[bold yellow]⚠[/bold yellow]  {msg}")


def print_err(msg: str) -> None:
    console.print(f"[bold red]✘[/bold red]  {msg}")

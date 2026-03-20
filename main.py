#!/usr/bin/env python3
"""
main.py — mg-fi Coordinator
Automated Wireless Security Auditing Suite
Run with: sudo python3 main.py
"""

import sys
import atexit
import signal
import json
from typing import Optional

# ── Ensure project root is on sys.path ───────────────────────────────────────
from pathlib import Path
ROOT = Path(__file__).parent.resolve()
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# ── UI must be imported before anything else so console is ready ──────────────
from ui.display import console, show_banner, divider, print_info, print_ok, print_warn

# ── Core modules ─────────────────────────────────────────────────────────────
from core.utils import (
    check_root,
    scan_dependencies,
    select_interface,
    enable_monitor_mode,
    randomize_mac,
    full_cleanup,
    ensure_project_dirs,
)
from core.scanner import run_scan, display_and_select_targets
from core.attack_manager import run_attack_loop


# ─────────────────────────────────────────────
# GLOBAL STATE  (for cleanup on unexpected exit)
# ─────────────────────────────────────────────
_monitor_iface: Optional[str] = None
_cleaned_up: bool = False


def _cleanup_handler() -> None:
    """atexit handler — always restore hardware (runs at most once)."""
    global _cleaned_up
    if _cleaned_up:
        return
    _cleaned_up = True
    full_cleanup(_monitor_iface)


def _signal_handler(sig, frame) -> None:
    """SIGINT / SIGTERM handler."""
    console.print("\n")
    print_warn("[bold red]Signal received — initiating graceful shutdown …[/bold red]")
    _cleanup_handler()
    sys.exit(0)


# ─────────────────────────────────────────────
# MAIN COORDINATOR
# ─────────────────────────────────────────────
def main() -> None:
    global _monitor_iface

    # Register cleanup hooks early
    atexit.register(_cleanup_handler)
    signal.signal(signal.SIGINT,  _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    # ── 0. Directory Integrity ───────────────
    divider("Directory Integrity Check")
    ensure_project_dirs()

    # ── Banner ───────────────────────────────
    show_banner()

    # ── 1. Root Check ────────────────────────
    divider("Pre-Flight Checks")
    check_root()

    # ── 2. Dependency Scan ───────────────────
    divider("Dependency Scan")
    all_deps_ok = scan_dependencies()
    if not all_deps_ok:
        print_warn("One or more tools missing. Some phases may fail.")
        resp = console.input("[yellow]Continue anyway? [y/N]: [/yellow]").strip().lower()
        if resp != "y":
            console.print("[red]Aborting.[/red]")
            sys.exit(1)

    # ── 3. Interface Selection ───────────────
    divider("Interface Selection")
    iface = select_interface()

    # ── 4. MAC Randomization ─────────────────
    divider("MAC Randomization")
    randomize_mac(iface)

    # ── 5. Monitor Mode ──────────────────────
    divider("Monitor Mode")
    _monitor_iface = enable_monitor_mode(iface)

    # ── 6. Discovery Scan (60 s) ─────────────
    divider("Discovery Scan  [60 s]")
    targets_raw = run_scan(_monitor_iface, scan_duration=60)

    if not targets_raw:
        print_warn("No wireless networks discovered. Check adapter & surroundings.")
        sys.exit(0)

    # Save Scan Results
    log_file = ROOT / "logs" / "scan_results.json"
    try:
        log_file.write_text(json.dumps(targets_raw, indent=2))
        print_info(f"Saved {len(targets_raw)} targets to [cyan]logs/scan_results.json[/cyan]")
    except Exception as e:
        print_warn(f"Failed to save scan results: {e}")

    # ── 7. Target Selection (15 s) ───────────
    targets = display_and_select_targets(targets_raw, timeout=15)

    if not targets:
        print_warn("No targets selected. Exiting.")
        sys.exit(0)

    # ── 8. Attack Loop ───────────────────────
    divider("Attack Loop")
    run_attack_loop(targets, _monitor_iface)

    # ── 9. Done ──────────────────────────────
    divider("Session Complete")
    print_ok("[bold cyan]mg-fi[/bold cyan] finished successfully.")
    # atexit will call full_cleanup automatically


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Handled by signal handler — should not reach here, but just in case
        pass

"""
core/scanner.py — airodump-ng Discovery & Target Selection
mg-fi Automated Wireless Security Auditing Suite
"""

import os
import csv
import time
import signal
import select
import sys
import subprocess
import tempfile
from typing import List, Optional
from pathlib import Path

from ui.display import (
    console, show_target_table, divider,
    print_info, print_ok, print_warn, print_err,
)


# ─────────────────────────────────────────────
# 60-SECOND AIRODUMP SCAN
# ─────────────────────────────────────────────
def run_scan(mon_iface: str, scan_duration: int = 60) -> List[dict]:
    """
    Launch airodump-ng for `scan_duration` seconds and return
    a list of parsed AP dictionaries.

    The user may press Ctrl+C to stop early.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        prefix = os.path.join(tmpdir, "mgfi_scan")
        cmd = [
            "airodump-ng",
            "--output-format", "csv",
            "--write", prefix,
            "--write-interval", "5",
            mon_iface,
        ]

        print_info(
            f"Starting [bold cyan]{scan_duration}s[/bold cyan] scan on "
            f"[cyan]{mon_iface}[/cyan] … Press [bold yellow]Ctrl+C[/bold yellow] to stop early."
        )

        proc = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                preexec_fn=os.setsid,   # own process group for clean kill
            )

            # Countdown with early-exit on Ctrl+C
            _countdown_with_interrupt(scan_duration)

        except KeyboardInterrupt:
            print_warn("\nScan interrupted early by user.")
        finally:
            if proc and proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    proc.wait(timeout=3)
                except Exception:
                    proc.kill()

        # Find the CSV airodump-ng wrote
        csv_file = _find_csv(tmpdir)
        if not csv_file:
            print_warn("No scan data produced (CSV not found).")
            return []

        targets = _parse_airodump_csv(csv_file)
        return targets


def _countdown_with_interrupt(seconds: int) -> None:
    """Sleep `seconds` using 1-second ticks; re-raise KeyboardInterrupt."""
    for _ in range(seconds):
        time.sleep(1)


def _find_csv(directory: str) -> Optional[str]:
    """Return path to the first *-01.csv file written by airodump-ng."""
    for fname in os.listdir(directory):
        if fname.endswith(".csv"):
            return os.path.join(directory, fname)
    return None


# ─────────────────────────────────────────────
# CSV PARSING
# ─────────────────────────────────────────────
def _parse_airodump_csv(csv_path: str) -> List[dict]:
    """
    Parse airodump-ng CSV output.
    Returns list of AP dicts: {BSSID, ESSID, CH, ENC, PWR}
    airodump-ng CSV is *not* a standard CSV; it has two sections
    separated by a blank line.
    """
    targets: List[dict] = []

    try:
        with open(csv_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()
    except OSError:
        return []

    # Split on the blank line separating APs from Clients
    # Normalize both \r\n and \n line endings before splitting
    content_normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    sections = content_normalized.split("\n\n")
    if not sections:
        return []

    ap_section = sections[0]
    lines = ap_section.strip().splitlines()

    if not lines:
        return []

    # First line is the AP header
    # BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher,
    # Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
    reader = csv.reader(lines)
    try:
        header = [h.strip() for h in next(reader)]
    except StopIteration:
        return []

    indices = {
        "BSSID": _col_index(header, "BSSID"),
        "ESSID": _col_index(header, "ESSID"),
        "CH":    _col_index(header, "channel"),
        "ENC":   _col_index(header, "Privacy"),
        "PWR":   _col_index(header, "Power"),
    }

    for row in reader:
        if len(row) < 5:
            continue
        bssid = _safe_get(row, indices["BSSID"]).strip()
        if not bssid or bssid.startswith("#") or bssid.lower() == "bssid":
            continue

        targets.append({
            "BSSID": bssid,
            "ESSID": _safe_get(row, indices["ESSID"]).strip(),
            "CH":    _safe_get(row, indices["CH"]).strip(),
            "ENC":   _safe_get(row, indices["ENC"]).strip(),
            "PWR":   _safe_get(row, indices["PWR"]).strip(),
        })

    # Sort by PWR descending (highest signal first)
    def _parse_pwr(t: dict) -> int:
        try:
            return int(t.get("PWR", "-100"))
        except ValueError:
            return -100

    targets.sort(key=_parse_pwr, reverse=True)
    return targets


def _col_index(header: list, name: str) -> Optional[int]:
    """Case-insensitive column lookup."""
    for i, h in enumerate(header):
        if name.lower() in h.lower():
            return i
    return None


def _safe_get(row: list, idx: Optional[int]) -> str:
    if idx is None:
        return ""
    if idx >= len(row):
        return ""
    return row[int(idx)]


# ─────────────────────────────────────────────
# DISPLAY & TARGET SELECTION  (15-second timer)
# ─────────────────────────────────────────────
def display_and_select_targets(targets: List[dict], timeout: int = 15) -> List[dict]:
    """
    Display the scanned targets table, then wait `timeout` seconds
    for the user to pick target numbers or 'all'.
    Returns the selected subset of targets.
    """
    if not targets:
        print_warn("No targets found in scan output.")
        return []

    divider("Targets Discovered")
    show_target_table(targets)

    console.print(
        f"\n[bold yellow]Select targets[/bold yellow] "
        f"(e.g. [cyan]1 3 5[/cyan] or [cyan]all[/cyan]) "
        f"— [dim]{timeout}s timer, defaults to 'all'[/dim]"
    )

    user_input = _timed_input(
        prompt="[bold cyan]Choice[/bold cyan]: ",
        timeout=timeout,
    )

    if not user_input or user_input.strip().lower() == "all":
        print_ok("Selecting ALL targets.")
        return targets

    selected: List[dict] = []
    for token in user_input.split():
        token = token.strip()
        if token.isdigit():
            idx = int(token) - 1
            if 0 <= idx < len(targets):
                selected.append(targets[idx])
            else:
                print_warn(f"Index {token} out of range — skipped.")
        else:
            print_warn(f"Invalid token '{token}' — skipped.")

    if not selected:
        print_warn("No valid targets selected; defaulting to ALL.")
        return targets

    print_ok(f"Selected [bold]{len(selected)}[/bold] target(s).")
    return selected


# ─────────────────────────────────────────────
# NON-BLOCKING INPUT WITH TIMEOUT
# ─────────────────────────────────────────────
def _timed_input(prompt: str, timeout: int) -> str:
    """
    Wait up to `timeout` seconds for stdin input using select.select.
    Returns the stripped string (may be empty on timeout).
    Works on Linux (requires real stdin file descriptor).
    """
    console.print(prompt, end="")
    sys.stdout.flush()

    start = time.time()
    remaining = timeout

    try:
        while remaining > 0:
            rlist, _, _ = select.select([sys.stdin], [], [], 1.0)
            if rlist:
                line = sys.stdin.readline()
                return line.strip()
            remaining = timeout - (time.time() - start)
    except (select.error, ValueError):
        # stdin may not be a real fd in some environments; fall back
        pass

    console.print()  # newline after timer expires
    print_warn(f"Timer expired — defaulting.")
    return ""

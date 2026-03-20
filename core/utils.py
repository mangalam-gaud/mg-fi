"""
core/utils.py — Hardware, MAC Randomization, Sudo Check, Dependency Scan
mg-fi Automated Wireless Security Auditing Suite
"""

import os
import sys
import shutil
import random
import subprocess
import re
from pathlib import Path
from typing import List, Optional

from ui.display import (
    console, show_dependency_table, show_interface_table,
    print_info, print_ok, print_warn, print_err,
)

# ─────────────────────────────────────────────
# PROJECT DIRECTORY INTEGRITY CHECK
# ─────────────────────────────────────────────
# All directories that must exist at runtime.
# Add new required dirs here as the project grows.
REQUIRED_DIRS: List[str] = [
    "captures",
    "logs",
]

# The project root is two levels up from this file (core/utils.py → mg-fi/)
_PROJECT_ROOT = Path(__file__).parent.parent.resolve()


def ensure_project_dirs() -> None:
    """
    Check that every required runtime directory exists under the project root.
    Missing directories are created automatically, and a .gitkeep placeholder
    is placed inside each one so that Git can track the (otherwise empty) folder.
    """
    created: List[str] = []
    for dirname in REQUIRED_DIRS:
        target = _PROJECT_ROOT / dirname
        if not target.exists():
            target.mkdir(parents=True, exist_ok=True)
            # Add a .gitkeep so git tracks the folder even when empty
            gitkeep = target / ".gitkeep"
            gitkeep.touch()
            created.append(dirname)

    if created:
        for d in created:
            print_warn(f"Missing directory created: [bold cyan]{d}/[/bold cyan]")
    else:
        print_ok("All required directories are present.")


# ─────────────────────────────────────────────
# ROOT CHECK
# ─────────────────────────────────────────────
def check_root() -> None:
    """Abort if not running as root (sudo)."""
    if os.geteuid() != 0:
        print_err("mg-fi must be run with sudo privileges.")
        print_err("Re-run: [bold cyan]sudo python3 main.py[/bold cyan]")
        sys.exit(1)
    print_ok("Running as root.")


# ─────────────────────────────────────────────
# DEPENDENCY SCAN
# ─────────────────────────────────────────────
REQUIRED_TOOLS = [
    "aircrack-ng",
    "airodump-ng",
    "aireplay-ng",
    "airmon-ng",
    "bully",
    "reaver",
    "hashcat",
    "hcxdumptool",   # hcxtools suite — also check hcxtools alias
    "hcxtools",      # some distros install as 'hcxtools'
]


def scan_dependencies() -> bool:
    """
    Check if each required tool is on PATH.
    Displays rich table. Returns True only if all found.
    hcxtools: accept either 'hcxdumptool' OR 'hcxtools' on PATH.
    """
    results: dict = {}
    for tool in REQUIRED_TOOLS:
        found = bool(shutil.which(tool))
        # For hcxtools, accept either binary name
        if tool == "hcxtools" and not found:
            found = bool(shutil.which("hcxdumptool"))
        if tool == "hcxdumptool" and not found:
            found = bool(shutil.which("hcxtools"))
        results[tool] = found
    show_dependency_table(results)
    return all(results.values())


# ─────────────────────────────────────────────
# INTERFACE DETECTION
# ─────────────────────────────────────────────
def get_wireless_interfaces() -> List[str]:
    """
    Parse `iw dev` output and return a list of wireless interface names.
    """
    try:
        out = subprocess.check_output(["iw", "dev"], text=True, stderr=subprocess.DEVNULL)
    except (FileNotFoundError, subprocess.CalledProcessError):
        print_err("'iw' not found. Install iw: sudo apt install iw")
        sys.exit(1)

    interfaces: List[str] = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Interface"):
            interfaces.append(line.split()[-1])
    return interfaces


def select_interface() -> str:
    """
    Detect wireless interfaces, prompt the user if multiple exist,
    and return the chosen interface name.
    """
    ifaces = get_wireless_interfaces()
    if not ifaces:
        print_err("No wireless interfaces found. Plug in a compatible adapter.")
        sys.exit(1)

    if len(ifaces) == 1:
        print_ok(f"Auto-selected interface: [bold cyan]{ifaces[0]}[/bold cyan]")
        return ifaces[0]

    show_interface_table(ifaces)
    while True:
        raw = console.input(
            f"[bold yellow]Select interface (1–{len(ifaces)}): [/bold yellow]"
        ).strip()
        if raw.isdigit() and 1 <= int(raw) <= len(ifaces):
            chosen = ifaces[int(raw) - 1]
            print_ok(f"Selected: [bold cyan]{chosen}[/bold cyan]")
            return chosen
        print_err("Invalid selection. Enter a number from the list.")


# ─────────────────────────────────────────────
# MONITOR MODE
# ─────────────────────────────────────────────
def is_in_monitor_mode(iface: str) -> bool:
    """Return True if the interface is already in monitor mode."""
    try:
        out = subprocess.check_output(
            ["iw", "dev", iface, "info"], text=True, stderr=subprocess.DEVNULL
        )
        return "type monitor" in out
    except subprocess.CalledProcessError:
        return False


def enable_monitor_mode(iface: str) -> str:
    """
    Put interface into monitor mode via airmon-ng.
    Handles the common rename (e.g. wlan0 → wlan0mon).
    Returns the new monitor interface name.
    """
    if is_in_monitor_mode(iface):
        print_ok(f"[cyan]{iface}[/cyan] is already in monitor mode.")
        return iface

    print_info(f"Enabling monitor mode on [cyan]{iface}[/cyan] …")
    # Kill interfering processes first
    subprocess.run(["airmon-ng", "check", "kill"], capture_output=True)

    result = subprocess.run(
        ["airmon-ng", "start", iface],
        capture_output=True, text=True,
    )
    # Try to detect renamed interface from airmon-ng output
    mon_iface = _detect_monitor_iface(result.stdout + result.stderr, iface)
    print_ok(f"Monitor interface: [bold cyan]{mon_iface}[/bold cyan]")
    return mon_iface


def _detect_monitor_iface(output: str, original: str) -> str:
    """
    Parse airmon-ng output to find the new monitor interface name.
    Falls back to <original>mon if not found.
    """
    # Pattern: "monitor mode vif enabled for [...] on [phy0]wlan0mon"
    match = re.search(r"on\s+(?:\[phy\d+\])?(\w+mon\w*)", output)
    if match:
        return match.group(1)
    # Secondary pattern: "monitor mode enabled on ..."
    match2 = re.search(r"monitor mode enabled on (\S+)", output)
    if match2:
        return match2.group(1)
    # Fallback — try appending 'mon'
    candidate = original + "mon"
    return candidate


def disable_monitor_mode(mon_iface: str) -> None:
    """Stop monitor mode and restore normal operation."""
    print_info(f"Stopping monitor mode on [cyan]{mon_iface}[/cyan] …")
    subprocess.run(["airmon-ng", "stop", mon_iface], capture_output=True)
    subprocess.run(["systemctl", "restart", "NetworkManager"], capture_output=True)
    print_ok("NetworkManager restarted. Connectivity restored.")


# ─────────────────────────────────────────────
# MAC RANDOMIZATION  (no macchanger — native Python)
# ─────────────────────────────────────────────
def _random_mac() -> str:
    """
    Generate a random, locally-administered unicast MAC address.
    Bit 1 of first octet = 1 (locally administered)
    Bit 0 of first octet = 0 (unicast)
    """
    octets = [random.randint(0x00, 0xFF) for _ in range(6)]
    octets[0] = (octets[0] | 0x02) & 0xFE   # locally administered, unicast
    return ":".join(f"{b:02x}" for b in octets)


def randomize_mac(iface: str) -> Optional[str]:
    """
    Randomize the MAC address of `iface` using `ip link`.
    Returns the new MAC on success, None on failure.
    Does NOT require macchanger.
    """
    new_mac = _random_mac()
    print_info(f"Randomizing MAC on [cyan]{iface}[/cyan] → [yellow]{new_mac}[/yellow]")

    try:
        # Bring interface down
        subprocess.run(["ip", "link", "set", iface, "down"], check=True,
                       capture_output=True)
        # Set new MAC
        subprocess.run(["ip", "link", "set", iface, "address", new_mac],
                       check=True, capture_output=True)
        # Bring interface back up
        subprocess.run(["ip", "link", "set", iface, "up"], check=True,
                       capture_output=True)

        # Verify
        out = subprocess.check_output(["ip", "link", "show", iface], text=True)
        if new_mac in out:
            print_ok(f"MAC randomized: [yellow]{new_mac}[/yellow]")
            return new_mac
        else:
            print_warn("MAC change could not be verified — driver may not support it.")
            return None

    except subprocess.CalledProcessError as exc:
        print_err(f"MAC randomization failed: {exc}")
        return None


# ─────────────────────────────────────────────
# CLEANUP
# ─────────────────────────────────────────────
def full_cleanup(mon_iface: Optional[str]) -> None:
    """
    Called on any exit: stop monitor mode, restart NetworkManager.
    Safe to call even if mon_iface is None.
    """
    console.print()
    from ui.display import divider
    divider("Cleanup")
    if mon_iface:
        disable_monitor_mode(mon_iface)
    else:
        subprocess.run(["systemctl", "restart", "NetworkManager"],
                       capture_output=True)
        print_ok("NetworkManager restarted.")
    print_ok("[bold cyan]mg-fi[/bold cyan] session ended cleanly.")

"""Dependency checks.

Every tool the core group can drive is a well-known package from the official
Debian/Kali repositories (or an upstream project with a solid reputation). The
check reports what is present and, for anything missing, the exact package and
where it comes from, so you can verify the source before installing. The tool
never downloads or runs anything itself.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from typing import Callable, Iterable, Optional


@dataclass(frozen=True)
class Tool:
    key: str          # how modules refer to it
    binary: str       # the executable to look for on PATH
    package: str      # official package that provides it
    source: str       # where that package comes from
    optional: bool = False
    note: str = ""


# Only standard, trusted tools. apt packages are from Debian/Kali's own repos.
TOOLS: dict[str, Tool] = {
    "ip": Tool("ip", "ip", "iproute2", "Debian/Kali apt"),
    "iw": Tool("iw", "iw", "iw", "Debian/Kali apt"),
    "nmap": Tool("nmap", "nmap", "nmap", "Debian/Kali apt"),
    "whois": Tool("whois", "whois", "whois", "Debian/Kali apt"),
    "dig": Tool("dig", "dig", "bind9-dnsutils", "Debian/Kali apt"),
    "curl": Tool("curl", "curl", "curl", "Debian/Kali apt"),
    "tor": Tool("tor", "tor", "tor", "Debian/Kali apt (torproject.org)"),
    "torsocks": Tool("torsocks", "torsocks", "torsocks", "Debian/Kali apt"),
    "ssh": Tool("ssh", "ssh", "openssh-client", "Debian/Kali apt"),
    # Optional niceties; the tool works without them.
    "macchanger": Tool(
        "macchanger", "macchanger", "macchanger", "Debian/Kali apt",
        optional=True, note="resets the MAC only when ethtool is absent",
    ),
    "ethtool": Tool(
        "ethtool", "ethtool", "ethtool", "Debian/Kali apt",
        optional=True, note="reads the permanent MAC for reset",
    ),
}


def check(
    keys: Iterable[str],
    which: Callable[[str], Optional[str]] = shutil.which,
) -> dict[str, Optional[str]]:
    """Return {key: path-or-None} for each requested tool key."""
    return {k: which(TOOLS[k].binary) for k in keys}


def missing_required(
    keys: Iterable[str],
    which: Callable[[str], Optional[str]] = shutil.which,
) -> list[str]:
    """Keys whose tool is required (not optional) and not found on PATH."""
    return [k for k, path in check(keys, which).items()
            if path is None and not TOOLS[k].optional]


def install_hint(key: str) -> str:
    t = TOOLS[key]
    tail = f" — {t.note}" if t.note else ""
    return f"{t.binary}: sudo apt install {t.package}  (from {t.source}){tail}"

"""Network helpers that are pure functions (easy to test), plus small readers
that touch /sys. No privileged action happens here; modules do that through
the runner.
"""

from __future__ import annotations

import ipaddress
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):/+")
_MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")


@dataclass(frozen=True)
class Target:
    """What was typed at a host prompt, reduced to the parts the tools need."""

    host: str
    url: str  # the site's root, keeping a typed http:// or port
    user: str = ""
    port: Optional[int] = None

    @property
    def login(self) -> str:
        return f"{self.user}@{self.host}" if self.user else self.host


def parse_target(text: str, *, host_networks: bool = False) -> Optional[Target]:
    """Reduce a pasted web address to its host. None if there is no usable host.

    Addresses, networks (10.0.0.0/24) and nmap ranges (10.0.0.1-50) are kept as
    typed. host_networks also keeps nmap's example.com/24 form.
    """
    text = text.strip()
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass
    else:
        return Target(text, f"https://[{text}]" if ":" in text else f"https://{text}")
    if host_networks and re.fullmatch(r"[^/:@?#]+/\d+", text):
        return _usable(text, f"https://{text}")
    found = _SCHEME_RE.match(text)
    scheme = found.group(1).lower() if found else ""
    if scheme not in ("http", "https"):
        scheme = "https"
    try:
        parts = urlsplit("//" + (text[found.end():] if found else text))
        host, port, user = parts.hostname or "", parts.port, parts.username or ""
    except ValueError:  # bad port or brackets
        return None
    if host.lower() == text.lower():
        host = text
    netloc = f"[{host}]" if ":" in host else host
    return _usable(host, f"{scheme}://{netloc}" + (f":{port}" if port else ""), user, port)


def _usable(host: str, url: str, user: str = "", port: Optional[int] = None) -> Optional[Target]:
    # A leading - or + would be read as an option by nmap, whois, dig or ssh.
    if not host or host[0] in "-+" or user.startswith("-"):
        return None
    return Target(host, url, user, port)


def is_valid_mac(mac: str) -> bool:
    return bool(_MAC_RE.match(mac.strip()))


def random_mac(rng: Optional[random.Random] = None) -> str:
    """Generate a random, locally-administered, unicast MAC.

    The first octet has the locally-administered bit set (0x02) and the
    multicast bit cleared, which is the correct form for a spoofed NIC address.
    """
    rng = rng or random.Random()
    first = (rng.randint(0, 255) & 0xFE) | 0x02  # clear multicast, set local
    octets = [first] + [rng.randint(0, 255) for _ in range(5)]
    return ":".join(f"{o:02x}" for o in octets)


def is_locally_administered(mac: str) -> bool:
    if not is_valid_mac(mac):
        return False
    first = int(mac.split(":")[0], 16)
    return bool(first & 0x02) and not (first & 0x01)


def parse_permanent_mac(output: str) -> Optional[str]:
    """Parse `ethtool -P` output ("Permanent address: aa:bb:...").

    Returns None when the driver reports no usable address ("not set", or all
    zeros / all ones on older ethtool versions).
    """
    _, _, value = output.partition("Permanent address:")
    mac = value.strip().lower()
    if not is_valid_mac(mac) or mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
        return None
    return mac


def parse_iw_dev(output: str) -> list[dict]:
    """Parse `iw dev` output into a list of {'interface', 'type', 'addr'}.

    Only the fields the core group needs are extracted.
    """
    interfaces: list[dict] = []
    current: Optional[dict] = None
    for raw in output.splitlines():
        line = raw.strip()
        if line.startswith("Interface "):
            if current:
                interfaces.append(current)
            current = {"interface": line.split(None, 1)[1].strip(), "type": None, "addr": None}
        elif current is not None:
            if line.startswith("type "):
                current["type"] = line.split(None, 1)[1].strip()
            elif line.startswith("addr "):
                current["addr"] = line.split(None, 1)[1].strip()
    if current:
        interfaces.append(current)
    return interfaces


def read_sys_mac(interface: str, sysfs: Path = Path("/sys/class/net")) -> Optional[str]:
    try:
        return (sysfs / interface / "address").read_text().strip()
    except OSError:
        return None

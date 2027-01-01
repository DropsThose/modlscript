"""Module registry.

Only the core group is wired up. The other lscript groups (Wi-Fi auditing,
AP phishing / MITM, payloads / RATs / remote exploit) are intentionally not
built here; add them later behind their own explicit opt-in.
"""

from __future__ import annotations

from .modules.anon import AnonModule
from .modules.base import Module
from .modules.interfaces import InterfacesModule
from .modules.macaddr import MacModule
from .modules.recon_network import NetworkReconModule
from .modules.recon_web import WebReconModule

# Shown in this order in the main menu.
CORE_MODULES: list[type[Module]] = [
    InterfacesModule,
    MacModule,
    NetworkReconModule,
    WebReconModule,
    AnonModule,
]

# Named but deliberately absent, so the scope is explicit in the code.
PARKED_GROUPS = (
    "wifi-audit (handshake/PMKID capture + hashcat)",
    "ap-phishing/mitm (evil-twin, eaphammer, bettercap, BeEF, sqlmap)",
    "payloads/rat/remote-exploit (RAT generation, ngrok, EternalBlue)",
)


def build_modules() -> list[Module]:
    return [cls() for cls in CORE_MODULES]

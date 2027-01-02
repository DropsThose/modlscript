"""Network recon with nmap.

A few sensible nmap presets instead of a grab-bag of niche scanners.
"""

from __future__ import annotations

from .base import Context, Module
from .flag_lists import NMAP_DISCOVERY, NMAP_SCAN
from ..core.flags import Choice

# Name, flags that cannot be changed, flags to choose from, and those ticked at first.
PRESETS = [
    ("Host discovery (ping sweep)", ["-sn"], NMAP_DISCOVERY, {}),
    ("Quick scan (top ports)", [], NMAP_SCAN, {"-F": "", "-T": "4"}),
    ("Service & version detection", [], NMAP_SCAN, {"-sV": "", "-T": "4"}),
    ("Full TCP port scan", [], NMAP_SCAN, {"-p-": "", "-T": "4"}),
]


def scan_command(flags: list[str], target: str) -> list[str]:
    return ["nmap", *flags, target]


class NetworkReconModule(Module):
    key = "recon_net"
    title = "Network recon"
    description = "Find hosts, scan ports and services"
    required_tools = ("nmap",)

    def run(self, ctx: Context) -> None:
        def command(number: int, flags: Choice, target: str = "<target>") -> list[str]:
            return scan_command([*PRESETS[number][1], *flags.args()], target)

        menus = {i: ctx.flag_menu(name, offered, ticked,
                                  lambda flags, i=i: [command(i, flags)])
                 for i, (name, _, offered, ticked) in enumerate(PRESETS)}
        while True:
            choice = ctx.menu(self.title, [preset[0] for preset in PRESETS],
                              needs_tools=[("nmap",)] * len(PRESETS), flag_menus=menus)
            if choice == -1:
                return
            menu = menus[choice]
            ctx.preview(*menu.commands())
            target = ctx.ask_target("Target (IP, CIDR, or host): ", host_networks=True,
                                    flag_menu=menu)
            if target is None:
                continue
            ctx.run(menu, command(choice, menu.choice, target.host))

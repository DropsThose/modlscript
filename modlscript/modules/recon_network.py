"""Network recon with nmap.

A few sensible nmap presets instead of a grab-bag of niche scanners.
"""

from __future__ import annotations

from .base import Context, Module

PRESETS = [
    ("Host discovery (ping sweep)", ["-sn"]),
    ("Quick scan (top ports)", ["-F", "-T4"]),
    ("Service & version detection", ["-sV", "-T4"]),
    ("Full TCP port scan", ["-p-", "-T4"]),
]


class NetworkReconModule(Module):
    key = "recon_net"
    title = "Network recon"
    description = "Find hosts, scan ports and services"
    required_tools = ("nmap",)

    def run(self, ctx: Context) -> None:
        if not self.tools_ready(ctx):
            return
        while True:
            choice = ctx.ui.menu(self.title, [name for name, _ in PRESETS])
            if choice == -1:
                return
            target = ctx.ask_target("Target (IP, CIDR, or host): ", host_networks=True)
            if target is None:
                continue
            _, flags = PRESETS[choice]
            ctx.runner.run(["nmap", *flags, target.host])

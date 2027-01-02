"""Web / domain recon with standard tools.

lscript shelled out to niche recon scripts (red_hawk, sniper, recon-dog). This
keeps to the plain, trusted equivalents: whois for registration, dig for DNS, curl for HTTP headers, and nmap for web service/version. Same information,
nothing unvetted pulled in.
"""

from __future__ import annotations

from .base import Context, Module
from ..core.netutil import Target

# Stands for the answer that has not been typed yet, in a preview.
DOMAIN = Target("<domain>", "https://<domain>")

# Each option's name and the commands it runs.
ACTIONS = [
    ("WHOIS registration", lambda t: [["whois", t.host]]),
    ("DNS records (A/AAAA/MX/NS/TXT)",
     lambda t: [["dig", "+noall", "+answer", t.host, rtype]
                for rtype in ("A", "AAAA", "MX", "NS", "TXT")]),
    ("HTTP response headers", lambda t: [["curl", "-sSIL", t.url]]),
    ("Web service & version scan",
     lambda t: [["nmap", "-sV", "-p", "80,443,8080,8443", t.host]]),
]


class WebReconModule(Module):
    key = "recon_web"
    title = "Web & domain recon"
    description = "Domain registration, DNS, HTTP headers, web services"
    required_tools = ("whois", "dig", "curl", "nmap")

    def run(self, ctx: Context) -> None:
        if not self.tools_ready(ctx):
            return
        while True:
            choice = ctx.ui.menu(self.title, [name for name, _ in ACTIONS])
            if choice == -1:
                return
            _, commands = ACTIONS[choice]
            ctx.preview(*commands(DOMAIN))
            target = ctx.ask_target("Domain or host: ")
            if target is None:
                continue
            for command in commands(target):
                if ctx.runner.run(command).stopped:
                    break

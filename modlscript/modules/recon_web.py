"""Web / domain recon with standard tools.

lscript shelled out to niche recon scripts (red_hawk, sniper, recon-dog). This
keeps to the plain, trusted equivalents: whois for registration, dig for DNS, curl for HTTP headers, and nmap for web service/version. Same information,
nothing unvetted pulled in.
"""

from __future__ import annotations

from .base import Context, Module


class WebReconModule(Module):
    key = "recon_web"
    title = "Web & domain recon"
    description = "Domain registration, DNS, HTTP headers, web services"
    required_tools = ("whois", "dig", "curl", "nmap")

    def run(self, ctx: Context) -> None:
        if not self.tools_ready(ctx):
            return
        while True:
            choice = ctx.ui.menu(
                self.title,
                [
                    "WHOIS registration",
                    "DNS records (A/AAAA/MX/NS/TXT)",
                    "HTTP response headers",
                    "Web service & version scan",
                ],
            )
            if choice == -1:
                return
            target = ctx.ask_target("Domain or host: ")
            if target is None:
                continue
            domain = target.host
            if choice == 0:
                ctx.runner.run(["whois", domain])
            elif choice == 1:
                for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
                    if ctx.runner.run(["dig", "+noall", "+answer", domain, rtype]).stopped:
                        break
            elif choice == 2:
                ctx.runner.run(["curl", "-sSIL", target.url])
            elif choice == 3:
                ctx.runner.run(["nmap", "-sV", "-p", "80,443,8080,8443", domain])

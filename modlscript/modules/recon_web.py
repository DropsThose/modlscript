"""Web / domain recon with standard tools.

lscript shelled out to niche recon scripts (red_hawk, sniper, recon-dog). This
keeps to the plain, trusted equivalents: whois for registration, dig for DNS, curl for HTTP headers, and nmap for web service/version. Same information,
nothing unvetted pulled in.
"""

from __future__ import annotations

from .base import Context, Module
from .flag_lists import CURL_HEADERS, DIG, NMAP_SCAN, WHOIS
from ..core.netutil import Target

# Stands for the answer that has not been typed yet, in a preview.
DOMAIN = Target("<domain>", "https://<domain>")

# Each option's name, the commands it runs for a target and the ticked flags,
# the flags to choose from, and those ticked at first.
ACTIONS = [
    ("WHOIS registration", lambda t, flags: [["whois", *flags, t.host]], WHOIS, {}),
    ("DNS records (A/AAAA/MX/NS/TXT)",
     lambda t, flags: [["dig", "+noall", "+answer", *flags, t.host, rtype]
                       for rtype in ("A", "AAAA", "MX", "NS", "TXT")], DIG, {}),
    ("HTTP response headers",
     lambda t, flags: [["curl", "-sSI", *flags, t.url]], CURL_HEADERS, {"-L": ""}),
    ("Web service & version scan",
     lambda t, flags: [["nmap", *flags, t.host]],
     NMAP_SCAN, {"-sV": "", "-p": "80,443,8080,8443"}),
]


class WebReconModule(Module):
    key = "recon_web"
    title = "Web & domain recon"
    description = "Domain registration, DNS, HTTP headers, web services"
    required_tools = ("whois", "dig", "curl", "nmap")

    def run(self, ctx: Context) -> None:
        tools = [[command[0] for command in commands(DOMAIN, [])] for _, commands, _, _ in ACTIONS]
        menus = {i: ctx.flag_menu(name, offered, ticked,
                                  lambda flags, build=build: build(DOMAIN, flags.args()))
                 for i, (name, build, offered, ticked) in enumerate(ACTIONS)}
        while True:
            choice = ctx.menu(self.title, [action[0] for action in ACTIONS], needs_tools=tools,
                              flag_menus=menus)
            if choice == -1:
                return
            menu = menus[choice]
            ctx.preview(*menu.commands())
            target = ctx.ask_target("Domain or host: ", flag_menu=menu)
            if target is None:
                continue
            for command in ACTIONS[choice][1](target, menu.choice.args()):
                if ctx.run(menu, command).stopped:
                    break

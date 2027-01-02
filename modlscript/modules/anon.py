"""Anonymity with Tor, the plain trusted way.

lscript bundled anonsurf / 4nonimizer / anonym8. This uses the Tor project's
own packages (tor + torsocks) instead: show your current public IP, check and
toggle the tor service through systemctl, and run a few set actions through Tor
with torsocks. No transparent system-wide redirection and no third-party
anonymizer scripts.
"""

from __future__ import annotations

from . import flag_lists as lists
from .base import Command, Context, FlagMenu, Module, service_command
from ..core.flags import Choice
from ..core.netutil import Target

IP_SERVICES = ("https://api.ipify.org", "https://ifconfig.co/ip")

TOR_CHECK = "https://check.torproject.org/api/ip"

NMAP_WARNING = """\
WARNING: do not count on Tor to hide a scan.
  - Tor only carries ordinary TCP connections, so this scan uses only those
    (-sT -Pn -n). Other nmap scans cannot use Tor. Run outside this menu,
    especially with sudo, they can show your real IP address.
  - Results are less reliable than a direct scan, and slower. If Tor is not
    running, every port is reported as closed."""

SSH_HELP = """\

********************************************************
  TO LEAVE SSH: type exit and press Enter, NOT Ctrl+C.
********************************************************
Once you are logged in, Ctrl+C goes to the remote machine and will not
close SSH or modlscript. If SSH hangs, press Enter, then ~ and a full stop.
"""

# Stand for answers that have not been typed yet, in a preview.
DOMAIN = Target("<domain>", "https://<domain>")
LOGIN = Target("<host>", "", user="<user>")


def status_command(flags: Choice) -> list[str]:
    return ["systemctl", "status", "tor", "--no-pager", *flags.args()]


def change_command(action: str, flags: Choice) -> list[str]:
    return [*service_command(action, "tor"), *flags.args()]


def ip_command(url: str, flags: Choice) -> list[str]:
    return ["curl", "-sSf", *flags.args(), "-w", "\\n", url]


def through_tor(flags: Choice, *command: str) -> list[str]:
    """torsocks with its own ticked flags, then the command it runs."""
    return ["torsocks", *flags.args(first=True), *command]


def check_command(flags: Choice) -> list[str]:
    return through_tor(flags, *ip_command(TOR_CHECK, flags))


def headers_command(target: Target, flags: Choice) -> list[str]:
    return through_tor(flags, "curl", "-sSI", *flags.args(), target.url)


def whois_command(target: Target, flags: Choice) -> list[str]:
    return through_tor(flags, "whois", *flags.args(), target.host)


def nmap_command(host: str, flags: Choice) -> list[str]:
    # -sT -Pn -n keep the scan inside Tor, so they are not in the flag menu.
    return through_tor(flags, "nmap", "-sT", "-Pn", "-n", *flags.args(), host)


def ssh_command(target: Target, flags: Choice) -> list[str]:
    port = ["-p", str(target.port)] if target.port else []
    return through_tor(flags, "ssh", *flags.args(), *port, target.login)


class AnonModule(Module):
    key = "anon"
    title = "Anonymity (Tor)"
    description = "Public IP, Tor service, actions through Tor"
    required_tools = ("tor", "torsocks")

    def run(self, ctx: Context) -> None:
        menus = {
            0: ctx.flag_menu("Show current public IP", lists.CURL_IP, {"--max-time": "6"},
                             self._ip_commands),
            1: ctx.flag_menu("Tor service status", lists.SERVICE_STATUS, {},
                             lambda flags: [status_command(flags)]),
            2: ctx.flag_menu("Start Tor service", lists.SERVICE_CHANGE, {},
                             lambda flags: [change_command("start", flags)]),
            3: ctx.flag_menu("Stop Tor service", lists.SERVICE_CHANGE, {},
                             lambda flags: [change_command("stop", flags)]),
        }
        while True:
            choice = ctx.menu(
                self.title,
                [
                    "Show current public IP",
                    "Tor service status",
                    "Start Tor service",
                    "Stop Tor service",
                    "Actions through Tor",
                ],
                # The actions have a menu of their own, which checks their tools.
                needs_tools=[("curl",), ("tor",), ("tor",), ("tor",), ()],
                flag_menus=menus,
            )
            if choice == -1:
                return
            if choice == 0:
                self._public_ip(ctx, menus[0])
            elif choice == 1:
                ctx.preview(*menus[1].commands())
                ctx.runner.run(status_command(menus[1].choice))
            elif choice in (2, 3):
                ctx.preview(*menus[choice].commands())
                ctx.service("start" if choice == 2 else "stop", "tor",
                            flags=menus[choice].choice.args())
            elif choice == 4:
                self._tor_menu(ctx)

    @staticmethod
    def _ip_commands(flags: Choice) -> list[Command]:
        first, second = (ip_command(url, flags) for url in IP_SERVICES)
        return [first, (second, "only if the first one fails")]

    def _public_ip(self, ctx: Context, menu: FlagMenu) -> None:
        ctx.preview(*menu.commands())
        ctx.ui.say("Your public IP is the address printed below.")
        for url in IP_SERVICES:
            # curl prints the address itself, so q can stop it like any command.
            res = ctx.runner.run(ip_command(url, menu.choice))
            if res.ok or res.stopped or res.skipped:
                return
        ctx.ui.say("Could not determine public IP (no network or services unreachable).")

    def _tor_menu(self, ctx: Context) -> None:
        # Name, tool, flags, those ticked at first, the command for a preview, the action.
        actions = (
            ("Check Tor and show your Tor IP", "curl", lists.TOR_CHECK, {"--max-time": "30"},
             check_command, self._tor_check),
            ("HTTP response headers", "curl", lists.TOR_CURL, {"-L": ""},
             lambda flags: headers_command(DOMAIN, flags), self._tor_headers),
            ("WHOIS registration", "whois", lists.TOR_WHOIS, {},
             lambda flags: whois_command(DOMAIN, flags), self._tor_whois),
            ("Port scan (top 100 ports)", "nmap", lists.TOR_NMAP, {"-F": ""},
             lambda flags: nmap_command("<target>", flags), self._tor_nmap),
            ("SSH to a host", "ssh", lists.TOR_SSH, {},
             lambda flags: (ssh_command(LOGIN, flags), "plus -p <port> if you type one"),
             self._tor_ssh),
        )
        menus = {i: ctx.flag_menu(f"{name}, through Tor", offered, ticked,
                                  lambda flags, build=build: [build(flags)])
                 for i, (name, _, offered, ticked, build, _) in enumerate(actions)}
        while True:
            choice = ctx.menu("Actions through Tor", [action[0] for action in actions],
                              needs_tools=[("torsocks", action[1]) for action in actions],
                              flag_menus=menus)
            if choice == -1:
                return
            ctx.preview(*menus[choice].commands())
            actions[choice][5](ctx, menus[choice])

    def _tor_check(self, ctx: Context, menu: FlagMenu) -> None:
        ctx.ui.say("IsTor should be true. IP is the address other sites see.")
        ctx.runner.run(check_command(menu.choice))

    def _tor_headers(self, ctx: Context, menu: FlagMenu) -> None:
        target = ctx.ask_target("Domain or host: ", tor=True, flag_menu=menu)
        if target:
            ctx.run(menu, headers_command(target, menu.choice))

    def _tor_whois(self, ctx: Context, menu: FlagMenu) -> None:
        target = ctx.ask_target("Domain or host: ", tor=True, flag_menu=menu)
        if target:
            ctx.run(menu, whois_command(target, menu.choice))

    def _tor_nmap(self, ctx: Context, menu: FlagMenu) -> None:
        target = ctx.ask_target("Target (IP, CIDR, or host): ", host_networks=True,
                                tor=True, flag_menu=menu)
        if not target:
            return
        ctx.ui.say(NMAP_WARNING)
        if ctx.ui.confirm("Scan anyway?", default=False):
            ctx.run(menu, nmap_command(target.host, menu.choice))

    def _tor_ssh(self, ctx: Context, menu: FlagMenu) -> None:
        target = ctx.ask_target("SSH to (e.g. user@example.com): ", login=True, flag_menu=menu)
        if not target:
            return
        ctx.ui.say(SSH_HELP)
        ctx.run(menu, ssh_command(target, menu.choice), interactive=True)

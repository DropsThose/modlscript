"""Anonymity with Tor, the plain trusted way.

lscript bundled anonsurf / 4nonimizer / anonym8. This uses the Tor project's
own packages (tor + torsocks) instead: show your current public IP, check and
toggle the tor service through systemctl, and run a few set actions through Tor
with torsocks. No transparent system-wide redirection and no third-party
anonymizer scripts.
"""

from __future__ import annotations

from .base import Context, Module, service_command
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

STATUS_COMMAND = ["systemctl", "status", "tor", "--no-pager"]
CHECK_COMMAND = ["torsocks", "curl", "-sSf", "--max-time", "30", "-w", "\\n", TOR_CHECK]

# Stand for answers that have not been typed yet, in a preview.
DOMAIN = Target("<domain>", "https://<domain>")
LOGIN = Target("<host>", "", user="<user>")


def ip_command(url: str) -> list[str]:
    return ["curl", "-sSf", "--max-time", "6", "-w", "\\n", url]


def headers_command(target: Target) -> list[str]:
    return ["torsocks", "curl", "-sSIL", target.url]


def whois_command(target: Target) -> list[str]:
    return ["torsocks", "whois", target.host]


def nmap_command(host: str) -> list[str]:
    return ["torsocks", "nmap", "-sT", "-Pn", "-n", "-F", host]


def ssh_command(target: Target) -> list[str]:
    port = ["-p", str(target.port)] if target.port else []
    return ["torsocks", "ssh", *port, target.login]


class AnonModule(Module):
    key = "anon"
    title = "Anonymity (Tor)"
    description = "Public IP, Tor service, actions through Tor"
    required_tools = ("tor", "torsocks")

    def run(self, ctx: Context) -> None:
        while True:
            choice = ctx.ui.menu(
                self.title,
                [
                    "Show current public IP",
                    "Tor service status",
                    "Start Tor service",
                    "Stop Tor service",
                    "Actions through Tor",
                ],
            )
            if choice == -1:
                return
            if choice == 0:
                self._public_ip(ctx)
            elif choice == 1:
                ctx.preview(STATUS_COMMAND)
                ctx.runner.run(STATUS_COMMAND)
            elif choice == 2:
                self._service(ctx, "start")
            elif choice == 3:
                self._service(ctx, "stop")
            elif choice == 4:
                self._tor_menu(ctx)

    def _service(self, ctx: Context, action: str) -> None:
        ctx.preview(service_command(action, "tor"))
        ctx.service(action, "tor")

    def _public_ip(self, ctx: Context) -> None:
        if not self.tools_ready(ctx, ("curl",)):
            return
        first, second = map(ip_command, IP_SERVICES)
        ctx.preview(first, (second, "only if the first one fails"))
        ctx.ui.say("Your public IP is the address printed below.")
        for command in (first, second):
            # curl prints the address itself, so q can stop it like any command.
            res = ctx.runner.run(command)
            if res.ok or res.stopped or res.skipped:
                return
        ctx.ui.say("Could not determine public IP (no network or services unreachable).")

    def _tor_menu(self, ctx: Context) -> None:
        actions = (
            ("Check Tor and show your Tor IP", "curl", self._tor_check),
            ("HTTP response headers", "curl", self._tor_headers),
            ("WHOIS registration", "whois", self._tor_whois),
            ("Port scan (top 100 ports)", "nmap", self._tor_nmap),
            ("SSH to a host", "ssh", self._tor_ssh),
        )
        while True:
            choice = ctx.ui.menu("Actions through Tor", [name for name, _, _ in actions])
            if choice == -1:
                return
            _, tool, action = actions[choice]
            if self.tools_ready(ctx, ("torsocks", tool)):
                action(ctx)

    def _tor_check(self, ctx: Context) -> None:
        ctx.preview(CHECK_COMMAND)
        ctx.ui.say("IsTor should be true. IP is the address other sites see.")
        ctx.runner.run(CHECK_COMMAND)

    def _tor_headers(self, ctx: Context) -> None:
        ctx.preview(headers_command(DOMAIN))
        target = ctx.ask_target("Domain or host: ")
        if target:
            ctx.runner.run(headers_command(target))

    def _tor_whois(self, ctx: Context) -> None:
        ctx.preview(whois_command(DOMAIN))
        target = ctx.ask_target("Domain or host: ")
        if target:
            ctx.runner.run(whois_command(target))

    def _tor_nmap(self, ctx: Context) -> None:
        ctx.preview(nmap_command("<target>"))
        target = ctx.ask_target("Target (IP, CIDR, or host): ", host_networks=True)
        if not target:
            return
        ctx.ui.say(NMAP_WARNING)
        if ctx.ui.confirm("Scan anyway?", default=False):
            ctx.runner.run(nmap_command(target.host))

    def _tor_ssh(self, ctx: Context) -> None:
        ctx.preview((ssh_command(LOGIN), "plus -p <port> if you type one"))
        target = ctx.ask_target("SSH to (e.g. user@example.com): ", login=True)
        if not target:
            return
        ctx.ui.say(SSH_HELP)
        ctx.runner.run(ssh_command(target), interactive=True)

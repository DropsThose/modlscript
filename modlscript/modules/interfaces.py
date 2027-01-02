"""Interface and monitor-mode management with ip + iw.

Replaces lscript's airmon-ng-centric flow with the plain iproute2/iw commands
that ship on every modern Kali. Monitor mode is set with `iw set type monitor`
rather than a third-party helper; NetworkManager, which commonly steals the
interface back, can be stopped through systemctl if you choose.
"""

from __future__ import annotations

from .base import INTERFACE, Context, FlagMenu, Module, service_command, while_down
from .flag_lists import IP_ADDRESS, IP_LINK
from ..core import netutil
from ..core.flags import Choice

FIND_COMMAND = ["iw", "dev"]
FIND_STEP = (FIND_COMMAND, "finds your wireless interfaces")


def list_commands(flags: Choice) -> list[list[str]]:
    return [["iw", "dev"], ["ip", *flags.args(), "link"]]


def info_command(iface: str) -> list[str]:
    return ["iw", "dev", iface, "info"]


def details_commands(iface: str, flags: Choice) -> list[list[str]]:
    return [info_command(iface), ["ip", *flags.args(), "addr", "show", "dev", iface]]


def state_command(iface: str, state: str) -> list[str]:
    return ["ip", "link", "set", "dev", iface, state]


def mode_command(iface: str, mode: str) -> list[str]:
    return ["iw", "dev", iface, "set", "type", mode]


class InterfacesModule(Module):
    key = "interfaces"
    title = "Interfaces & monitor mode"
    description = "List, turn on or off, switch to monitor mode"
    required_tools = ("ip", "iw")

    def run(self, ctx: Context) -> None:
        menus = {
            0: ctx.flag_menu("List interfaces", IP_LINK, {"-brief": ""}, list_commands, shown=1),
            1: ctx.flag_menu("Show interface details", IP_ADDRESS, {},
                             lambda flags: [FIND_STEP, *details_commands(INTERFACE, flags)],
                             shown=2),
        }
        while True:
            choice = ctx.menu(
                self.title,
                [
                    "List interfaces",
                    "Show interface details",
                    "Bring interface up",
                    "Bring interface down",
                    "Enable monitor mode",
                    "Disable monitor mode (back to managed)",
                ],
                # All of them use iw, if only to find the interface.
                needs_tools=[("ip", "iw")] * 6,
                needs_sudo=(2, 3, 4, 5),
                flag_menus=menus,
            )
            if choice == -1:
                return
            if choice == 0:
                self._list(ctx, menus[0])
            elif choice == 1:
                self._details(ctx, menus[1])
            elif choice == 2:
                self._set_state(ctx, "up")
            elif choice == 3:
                self._set_state(ctx, "down")
            elif choice == 4:
                self._monitor(ctx, enable=True)
            elif choice == 5:
                self._monitor(ctx, enable=False)

    # -- helpers ---------------------------------------------------------
    def _pick_interface(self, ctx: Context) -> str | None:
        res = ctx.runner.run(FIND_COMMAND, capture=True)
        ifaces = [i["interface"] for i in netutil.parse_iw_dev(res.stdout)]
        if not ifaces:
            return ctx.ask_value("No wireless interface detected. Enter one manually: ",
                                 history="interface", back="0")
        idx = ctx.ui.menu("Select interface", ifaces)
        return None if idx == -1 else ifaces[idx]

    def _list(self, ctx: Context, menu: FlagMenu) -> None:
        ctx.preview(*menu.commands())
        for command in menu.commands():
            ctx.runner.run(command)

    def _details(self, ctx: Context, menu: FlagMenu) -> None:
        ctx.preview(*menu.commands())
        iface = self._pick_interface(ctx)
        if not iface:
            return
        for command in details_commands(iface, menu.choice):
            ctx.runner.run(command)

    def _set_state(self, ctx: Context, state: str) -> None:
        ctx.preview(FIND_STEP, state_command(INTERFACE, state))
        iface = self._pick_interface(ctx)
        if not iface:
            return
        ctx.runner.run(state_command(iface, state))

    def _monitor(self, ctx: Context, enable: bool) -> None:
        mode = "monitor" if enable else "managed"
        commands = [*while_down(INTERFACE, mode_command(INTERFACE, mode)),
                    info_command(INTERFACE)]
        # NetworkManager is stopped before the change, or started again after it.
        manager = (service_command("stop" if enable else "start", "NetworkManager"),
                   "only if you say yes")
        ctx.preview(FIND_STEP, *([manager, *commands] if enable else [*commands, manager]))
        iface = self._pick_interface(ctx)
        if not iface:
            return
        if enable and ctx.ui.confirm(
            "Stop NetworkManager first? It often reclaims the interface", default=True
        ):
            if ctx.service("stop", "NetworkManager").stopped:
                return
        ctx.change_while_down(iface, mode_command(iface, mode))
        ctx.runner.run(info_command(iface))
        if not enable and ctx.ui.confirm("Restart NetworkManager?", default=True):
            ctx.service("start", "NetworkManager")

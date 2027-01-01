"""Interface and monitor-mode management with ip + iw.

Replaces lscript's airmon-ng-centric flow with the plain iproute2/iw commands
that ship on every modern Kali. Monitor mode is set with `iw set type monitor`
rather than a third-party helper; NetworkManager, which commonly steals the
interface back, can be stopped through systemctl if you choose.
"""

from __future__ import annotations

from .base import Context, Module
from ..core import netutil


class InterfacesModule(Module):
    key = "interfaces"
    title = "Interfaces & monitor mode"
    description = "List, turn on or off, switch to monitor mode"
    required_tools = ("ip", "iw")

    def run(self, ctx: Context) -> None:
        if not self.tools_ready(ctx):
            return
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
                needs_sudo=(2, 3, 4, 5),
            )
            if choice == -1:
                return
            if choice == 0:
                self._list(ctx)
            elif choice == 1:
                self._details(ctx)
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
        res = ctx.runner.run(["iw", "dev"], capture=True)
        ifaces = [i["interface"] for i in netutil.parse_iw_dev(res.stdout)]
        if not ifaces:
            return ctx.ask_value("No wireless interface detected. Enter one manually: ",
                                 history="interface")
        idx = ctx.ui.menu("Select interface", ifaces)
        return None if idx == -1 else ifaces[idx]

    def _list(self, ctx: Context) -> None:
        ctx.runner.run(["iw", "dev"])
        ctx.runner.run(["ip", "-brief", "link"])

    def _details(self, ctx: Context) -> None:
        iface = self._pick_interface(ctx)
        if not iface:
            return
        ctx.runner.run(["iw", "dev", iface, "info"])
        ctx.runner.run(["ip", "addr", "show", "dev", iface])

    def _set_state(self, ctx: Context, state: str) -> None:
        iface = self._pick_interface(ctx)
        if not iface:
            return
        ctx.runner.run(["ip", "link", "set", "dev", iface, state])

    def _monitor(self, ctx: Context, enable: bool) -> None:
        iface = self._pick_interface(ctx)
        if not iface:
            return
        if enable and ctx.ui.confirm(
            "Stop NetworkManager first? It often reclaims the interface", default=True
        ):
            if ctx.service("stop", "NetworkManager").stopped:
                return
        mode = "monitor" if enable else "managed"
        ctx.change_while_down(iface, ["iw", "dev", iface, "set", "type", mode])
        ctx.runner.run(["iw", "dev", iface, "info"])
        if not enable and ctx.ui.confirm("Restart NetworkManager?", default=True):
            ctx.service("start", "NetworkManager")

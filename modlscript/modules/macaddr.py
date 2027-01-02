"""MAC address changing with iproute2.

The default path uses only `ip link` plus a locally-administered random MAC
generated in Python, so no extra package is needed. Resetting reads the permanent
MAC with `ethtool -P` and sets it with `ip link`.
"""

from __future__ import annotations

from .base import INTERFACE, Context, Module, while_down
from ..core import netutil


def show_command(iface: str) -> list[str]:
    return ["ip", "-brief", "link", "show", "dev", iface]


def address_command(iface: str, mac: str) -> list[str]:
    return ["ip", "link", "set", "dev", iface, "address", mac]


def permanent_command(iface: str) -> list[str]:
    return ["ethtool", "-P", iface]


class MacModule(Module):
    key = "mac"
    title = "MAC address"
    description = "Show, randomize, set or reset"
    required_tools = ("ip",)

    def run(self, ctx: Context) -> None:
        if not self.tools_ready(ctx):
            return
        while True:
            choice = ctx.menu(
                self.title,
                [
                    "Show current MAC",
                    "Set a random MAC",
                    "Set a specific MAC",
                    "Reset to permanent MAC",
                ],
                needs_sudo=(1, 2, 3),
            )
            if choice == -1:
                return
            if choice == 3 and not ctx.which("ethtool"):
                ctx.ui.say(
                    "Reading the permanent MAC needs ethtool "
                    "(sudo apt install ethtool). Nothing was changed."
                )
                continue
            # Picked now so that the preview can show the real address.
            new_mac = netutil.random_mac() if choice == 1 else ""
            self._preview(ctx, choice, new_mac)
            iface = self._pick_interface(ctx)
            if not iface:
                continue
            if choice == 0:
                self._show(ctx, iface)
            elif choice == 1:
                self._set(ctx, iface, new_mac)
            elif choice == 2:
                mac = ctx.ui.ask("MAC (aa:bb:cc:dd:ee:ff): ", history="mac")
                if mac and netutil.is_valid_mac(mac):
                    self._set(ctx, iface, mac.strip().lower())
                else:
                    ctx.ui.say("Not a valid MAC address.")
            elif choice == 3:
                self._reset(ctx, iface)

    def _preview(self, ctx: Context, choice: int, new_mac: str) -> None:
        commands = [show_command(INTERFACE)]
        if choice != 0:
            mac = new_mac or ("<MAC>" if choice == 2 else "<permanent MAC>")
            commands = while_down(INTERFACE, address_command(INTERFACE, mac)) + commands
        if choice == 3:
            note = "the rest only runs if this finds a different address"
            commands = [(permanent_command(INTERFACE), note), *commands]
        ctx.preview(*commands)

    def _pick_interface(self, ctx: Context) -> str | None:
        return ctx.ask_value("Interface (e.g. wlan0): ", history="interface")

    def _show(self, ctx: Context, iface: str) -> None:
        current = netutil.read_sys_mac(iface)
        if current:
            ctx.ui.say(f"{iface} current MAC: {current}"
                       + ("  (locally administered)" if netutil.is_locally_administered(current) else ""))
        ctx.runner.run(show_command(iface))

    def _set(self, ctx: Context, iface: str, mac: str) -> None:
        ctx.ui.say(f"Setting {iface} -> {mac}")
        ctx.change_while_down(iface, address_command(iface, mac))
        self._show(ctx, iface)

    def _reset(self, ctx: Context, iface: str) -> None:
        res = ctx.runner.run(permanent_command(iface), capture=True)
        if res.skipped:
            ctx.ui.say(f"Dry run: {iface} would be set to the address ethtool reports.")
            return
        if not res.ok:
            detail = res.stderr.strip() or "ethtool failed"
            ctx.ui.say(f"Could not read the permanent MAC of {iface}: "
                       f"{detail}. Nothing was changed.")
            return
        permanent = netutil.parse_permanent_mac(res.stdout)
        if permanent is None:
            ctx.ui.say(
                f"The driver for {iface} does not report a permanent MAC. Nothing "
                "was changed. Reboot to restore it, or use 'Set a specific MAC' "
                "if you know the original address."
            )
            return
        if netutil.read_sys_mac(iface) == permanent:
            ctx.ui.say(f"{iface} is already using its permanent MAC: {permanent}")
            return
        self._set(ctx, iface, permanent)

"""Module base class and shared run context.

Adding a capability is: subclass Module, set key/title/required tools, implement
run(ctx), and register it in registry.py. The menu is built from the registry,
so new modules appear automatically.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

from ..core import deps, netutil
from ..core.banner import SUDO_MARK
from ..core.runner import CommandRunner, Result
from ..core.ui import UI


@dataclass
class Context:
    runner: CommandRunner
    ui: UI
    which: Callable[[str], Optional[str]] = shutil.which
    is_root: bool = field(default_factory=lambda: os.geteuid() == 0)

    def menu(self, title: str, options: Sequence[str], *, needs_sudo: Sequence[int] = ()) -> int:
        """Show a module's menu. Returns the 0-based index, or -1 for back.

        needs_sudo lists the indexes that only work as root. Without root they
        are marked, and choosing one explains why instead of returning it. A dry
        run changes nothing, so there they can still be chosen.
        """
        locked = () if self.is_root else needs_sudo
        shown = [f"{name}  {SUDO_MARK}" if i in locked else name
                 for i, name in enumerate(options)]
        while True:
            choice = self.ui.menu(title, shown)
            if choice not in locked or self.runner.dry_run:
                return choice
            self.ui.say(f"'{options[choice]}' needs sudo, so nothing was run.\n"
                        "To use it, quit and start modlscript again with sudo (sudo ml).\n")

    def ask_value(self, prompt: str, *, history: str) -> Optional[str]:
        """Ask for something that goes into a command. None means back to the menu.

        history names the kind of value, so up recalls earlier ones of that kind.
        A leading dash is refused: the command would read it as an option.
        """
        value = (self.ui.ask(prompt, history=history) or "").strip()
        if value.startswith("-"):
            self.ui.say(f"'{value}' starts with a dash, so it would be read as an option. "
                        "Nothing was run.")
            return None
        return value or None

    def ask_target(self, prompt: str, *, host_networks: bool = False,
                   login: bool = False) -> Optional[netutil.Target]:
        """Ask for a host; a pasted web address is trimmed down to it.

        login is for SSH, where user@host is expected rather than trimmed.
        """
        value = self.ask_value(prompt, history="login" if login else "target")
        if value is None:
            return None
        target = netutil.parse_target(value, host_networks=host_networks)
        if target is None:
            self.ui.say(f"'{value}' is not a host or address. Nothing was run.")
            return None
        used = target.login if login else target.host
        if used != value:
            self.ui.say(f"Using {used}")
        return target

    def change_while_down(self, iface: str, change: Sequence[str]) -> None:
        """Take an interface down, run one change on it and bring it back up.

        Stopping part-way, with q or Ctrl+C, must not leave the interface down.
        """
        link = ["ip", "link", "set", "dev", iface]
        try:
            if not self.runner.run([*link, "down"]).stopped:
                self.runner.run(change)
        finally:
            self.runner.run([*link, "up"])

    def service(self, action: str, name: str) -> Result:
        """Start or stop a systemd service.

        Without root, systemctl asks for a password, so it needs the keyboard.
        """
        return self.runner.run(["systemctl", action, name], interactive=not self.is_root)


class Module:
    key: str = ""
    title: str = ""
    description: str = ""
    required_tools: tuple[str, ...] = ()

    def tools_ready(self, ctx: Context, keys: Optional[Sequence[str]] = None) -> bool:
        """True if the tools (required_tools by default) are installed.

        Otherwise says which packages to install.
        """
        missing = deps.missing_required(self.required_tools if keys is None else keys, ctx.which)
        if missing:
            ctx.ui.say("Missing required tools:")
            for key in missing:
                ctx.ui.say("  - " + deps.install_hint(key))
        return not missing

    def run(self, ctx: Context) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

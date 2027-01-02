"""Module base class and shared run context.

Adding a capability is: subclass Module, set key/title/required tools, implement
run(ctx), and register it in registry.py. The menu is built from the registry,
so new modules appear automatically.

Every option shows its commands with ctx.preview() as soon as it is picked,
before it asks for anything. Build each command in one place and use that for
both the preview and the run, so the two always match.

Options whose flags can be changed build a ctx.flag_menu(...) and put its flags
in their commands. Pass it to ctx.menu(), and to the prompt if there is one. Run
such a command with ctx.run(), which looks after the files it may save.

Every menu names the tools each option needs with needs_tools, so a missing one
blocks only the options that use it.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Mapping, Optional, Sequence, Union

from ..core import deps, files, netutil, picker
from ..core.banner import MISSING_MARK, SUDO_MARK
from ..core.flags import Choice, Flag
from ..core.runner import CommandRunner, Result
from ..core.ui import UI

# Stands for an interface that has not been chosen yet, in a preview.
INTERFACE = "<interface>"

FLAG_KEYS = ("f", "F")  # at a target prompt: open the flag menu

Command = Union[Sequence[str], tuple[Sequence[str], str]]


def service_command(action: str, name: str) -> list[str]:
    return ["systemctl", action, name]


def while_down(iface: str, change: Sequence[str]) -> list[list[str]]:
    """The commands that take an interface down, change it and bring it back up."""
    link = ["ip", "link", "set", "dev", iface]
    return [[*link, "down"], list(change), [*link, "up"]]


def _quote(arg: str) -> str:
    """Quoted like the line printed when it runs, except for <placeholders>."""
    plain = re.sub(r"<[\w ]+>", "", arg)
    return arg if plain != arg and shlex.quote(plain) in (plain, "''") else shlex.quote(arg)


def _preview_line(command: Command) -> str:
    argv, note = command if isinstance(command, tuple) else (command, "")
    line = " ".join(map(_quote, argv))
    return f"{line}   ({note})" if note else line


@dataclass
class FlagMenu:
    """The flags of one option, and the menu to choose them. Made by ctx.flag_menu()."""

    ctx: Context
    title: str
    choice: Choice
    build: Callable[[Choice], Sequence[Command]]
    shown: int

    def commands(self) -> Sequence[Command]:
        return self.build(self.choice)

    def command_line(self) -> str:
        """The command the flags belong to, as shown in the flag menu."""
        argvs = [c[0] if isinstance(c, tuple) else c for c in self.commands()]
        argv = argvs[self.shown]
        alike = sum(other[0] == argv[0] for other in argvs[self.shown + 1:])
        return _preview_line(argv) + (f"   (and {alike} more like it)" if alike else "")

    def open(self) -> bool:
        """Returns False if the user went back instead of finishing with Enter."""
        ctx = self.ctx
        if ctx.pick is picker.pick and not picker.available():
            ctx.ui.say("The flag menu needs a normal terminal window.")
            return False
        # A dry run changes nothing, so there every flag can be ticked.
        return ctx.pick(self.title, self.choice, self.command_line, ctx.ui,
                        sudo_locked=not ctx.is_root and not ctx.runner.dry_run)


@dataclass
class Context:
    runner: CommandRunner
    ui: UI
    which: Callable[[str], Optional[str]] = shutil.which
    is_root: bool = field(default_factory=lambda: os.geteuid() == 0)
    last_target: str = ""  # offered at the next target prompt, never saved
    last_tor_target: str = ""  # the same for actions through Tor
    flags: dict[str, Choice] = field(default_factory=dict)  # by option, never saved
    pick: Callable[..., bool] = picker.pick

    def menu(self, title: str, options: Sequence[str], *,
             needs_tools: Sequence[Sequence[str]], needs_sudo: Sequence[int] = (),
             flag_menus: Mapping[int, FlagMenu] = MappingProxyType({})) -> int:
        """Show a module's menu. Returns the 0-based index, or -1 for back.

        needs_tools lists the tools each option uses, in the same order as the
        options. Options with a missing tool are marked, and choosing one says
        what to install instead of returning it.

        needs_sudo lists the indexes that only work as root. Without root they
        are marked, and choosing one explains why instead of returning it. A dry
        run changes nothing, so there they can still be chosen.

        flag_menus holds the flag menu of each option that has one, by index. It
        opens when f is added to the number, before the option is returned.
        """
        locked = () if self.is_root else needs_sudo
        while True:
            # Checked every time, so a tool installed meanwhile is noticed.
            missing = [deps.missing(tools, self.which) for tools in needs_tools]
            shown = [name + (f"  {MISSING_MARK}" if missing[i] else "")
                     + (f"  {SUDO_MARK}" if i in locked else "")
                     for i, name in enumerate(options)]
            choice = self.ui.menu(title, shown, with_flags=flag_menus)
            if choice != -1 and missing[choice]:
                hints = [f"  - {deps.install_hint(key)}" for key in missing[choice]]
                self.ui.say("\n".join(["Missing required tools:", *hints, ""]))
                continue
            if choice not in locked or self.runner.dry_run:
                if choice != -1 and self.ui.wants_flags and not flag_menus[choice].open():
                    continue
                return choice
            self.ui.say(f"'{options[choice]}' needs sudo, so nothing was run.\n"
                        "To use it, quit and start modlscript again with sudo (sudo ml).\n")

    def preview(self, *commands: Command) -> None:
        """Show what the chosen option runs, with <placeholders> for what is not known yet.

        Each command is an argument list, or (argument list, note).
        """
        lines = [_preview_line(c) for c in commands]
        if len(lines) == 1:
            self.ui.start(f"Command: {lines[0]}")
        else:
            self.ui.start("\n  ".join(["Commands:", *lines]))

    def ask_value(self, prompt: str, *, history: str, default: str = "",
                  back: str = "", flag_menu: Optional[FlagMenu] = None) -> Optional[str]:
        """Ask for something that goes into a command. None means back to the menu.

        history names the kind of value, so up recalls earlier ones of that kind.
        default is used when Enter is pressed on an empty line; back is an answer
        that returns to the menu. A leading dash is refused: the command would
        read it as an option. flag_menu is opened by f, and then it
        asks again.
        """
        keys = FLAG_KEYS if flag_menu else ()
        if flag_menu:
            prompt = f"{prompt.removesuffix(': ')}, f for flags: "
        while True:
            answer = self.ui.ask(prompt, history=history, back=back, keys=keys)
            if answer is None:  # input closed: never fall through to the default
                return None
            if flag_menu is None or answer.strip() not in keys:
                break
            flag_menu.open()
            self.preview(*flag_menu.commands())
        value = answer.strip() or default
        if value == back:
            return None
        if value.startswith("-"):
            self.ui.say(f"'{value}' starts with a dash, so it would be read as an option. "
                        "Nothing was run.")
            return None
        return value or None

    def ask_target(self, prompt: str, *, host_networks: bool = False,
                   login: bool = False, tor: bool = False,
                   flag_menu: Optional[FlagMenu] = None) -> Optional[netutil.Target]:
        """Ask for a host; a pasted web address is trimmed down to it.

        The last target is offered as the default, and 0 goes back. tor is for
        actions through Tor, which keep their targets to themselves: offering one
        elsewhere could contact it from the real IP address by mistake.

        login is for SSH, where user@host is expected rather than trimmed. It has
        no default and is not remembered as the last target.

        flag_menu is opened by f, and then it asks again.
        """
        if login:
            value = self.ask_value(prompt, history="login", back="0", flag_menu=flag_menu)
        else:
            last = self.last_tor_target if tor else self.last_target
            if last:
                prompt = f"{prompt.removesuffix(': ')} [{last}]: "
            value = self.ask_value(prompt, history="tor target" if tor else "target",
                                   flag_menu=flag_menu, default=last, back="0")
        if value is None:
            return None
        target = netutil.parse_target(value, host_networks=host_networks)
        if target is None:
            self.ui.say(f"'{value}' is not a host or address. Nothing was run.")
            return None
        used = target.login if login else target.host
        if used != value:
            self.ui.say(f"Using {used}")
        if not login:
            # Just the host, unless a typed http:// or port would be lost.
            plain = netutil.parse_target(target.host, host_networks=host_networks)
            same = plain is not None and plain.url == target.url
            last = target.host if same else target.url
            if tor:
                self.last_tor_target = last
            else:
                self.last_target = last
        return target

    def flag_menu(self, option: str, flags: Sequence[Flag], defaults: Mapping[str, str],
                  commands: Callable[[Choice], Sequence[Command]], *, shown: int = 0) -> FlagMenu:
        """The flag menu of an option. Its ticks are remembered until modlscript closes.

        commands builds the option's preview from the ticked flags; shown is the
        index of the one that the flags belong to.
        """
        choice = self.flags.setdefault(option, Choice(flags, defaults))
        return FlagMenu(self, option, choice, commands, shown)

    def run(self, menu: FlagMenu, argv: Sequence[str], *, interactive: bool = False) -> Result:
        """Run a command built with a flag menu, and say what it saved, if anything."""
        wanted = menu.choice.files()
        try:
            res = self.runner.run(argv, interactive=interactive)
        finally:  # also when Ctrl+C is about to close modlscript
            if not self.runner.dry_run:
                files.hand_over(wanted)
        if wanted and not res.skipped:
            saved = [path for path in wanted if os.path.exists(path)]
            self.ui.say("\n  ".join(["Saved to:", *saved]) if saved else "No file was saved.")
        return res

    def change_while_down(self, iface: str, change: Sequence[str]) -> None:
        """Take an interface down, run one change on it and bring it back up.

        Stopping part-way, with q or Ctrl+C, must not leave the interface down.
        """
        down, change, up = while_down(iface, change)
        try:
            if not self.runner.run(down).stopped:
                self.runner.run(change)
        finally:
            self.runner.run(up)

    def service(self, action: str, name: str, *, flags: Sequence[str] = ()) -> Result:
        """Start or stop a systemd service.

        Without root, systemctl asks for a password, so it needs the keyboard.
        """
        return self.runner.run([*service_command(action, name), *flags],
                               interactive=not self.is_root)


class Module:
    key: str = ""
    title: str = ""
    description: str = ""
    required_tools: tuple[str, ...] = ()  # listed by --check

    def run(self, ctx: Context) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

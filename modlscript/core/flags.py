"""Flags that can be ticked for a command, and which of them go together.

Nothing here touches the terminal: core/picker.py shows the flags, and
modules/flag_lists.py says which ones each tool offers.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

from .files import free_name

MORE, SAVE = "more", "save"  # the pages of the flag menu besides the main one


@dataclass(frozen=True)
class Value:
    """What a flag needs after it, such as the ports for -p."""

    name: str       # shown as <name> until it is typed
    ask: str        # the question, with an example
    # Returns the value to use, or None if the tool would not accept it.
    check: Callable[[str], Optional[str]]
    rule: str = ""  # said when it is refused, if the question does not make it clear


@dataclass(frozen=True)
class Flag:
    name: str       # as typed, e.g. -p
    text: str       # what it does, from the tool's own help
    detail: str     # more about it, from the tool's manual
    group: str      # the heading it is listed under
    value: Optional[Value] = None
    joined: bool = False  # the value follows directly, as in -T4
    not_with: tuple[str, ...] = ()  # one direction is enough; ticking one unticks the other
    needs: tuple[str, ...] = ()  # does nothing without these, so they are ticked too
    needs_sudo: bool = False
    first: bool = False  # goes before the command that torsocks runs
    page: str = ""  # "" for the main page, or MORE or SAVE
    # For a flag that saves to a file: what the tool adds to the name, such as
    # .xml, or just "". Its value is the full path.
    saves: tuple[str, ...] = ()
    default_end: str = ""  # with saves: ends the file name that is offered, as in scan.txt

    def args(self, value: str) -> list[str]:
        if self.value is None:
            return [self.name]
        return [self.name + value] if self.joined else [self.name, value]

    def label(self, value: Optional[str] = None) -> str:
        """The flag as shown in the list, with <name> for a value not typed yet."""
        if self.value is None:
            return self.name
        return " ".join(self.args(f"<{self.value.name}>" if value is None else value))


@dataclass
class Choice:
    """The flags ticked for one menu option.

    on maps each ticked flag to its value ("" if it takes none), in the order
    they go into the command.
    """

    flags: Sequence[Flag]
    defaults: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.by_name = {flag.name: flag for flag in self.flags}
        self.reset()

    def reset(self) -> None:
        self.on: dict[str, str] = dict(self.defaults)

    def args(self, *, first: bool = False) -> list[str]:
        """The ticked flags for the command, or with first those that go before it."""
        return [arg for name, value in self._values() if self.by_name[name].first == first
                for arg in self.by_name[name].args(value)]

    def files(self) -> list[str]:
        """The files that args() would have the command save."""
        return [value + end for name, value in self._values() for end in self.by_name[name].saves]

    def _values(self) -> list[tuple[str, str]]:
        """Each ticked flag and its value. File names that are taken get a number."""
        values, taken = [], set()
        for name, value in self.on.items():
            endings = self.by_name[name].saves
            if endings:
                value = free_name(value, endings, taken)
                taken.update(value + end for end in endings)
            values.append((name, value))
        return values

    def clashes(self, name: str) -> list[str]:
        """The ticked flags that cannot be used together with this one."""
        return [other for other in self.on
                if other in self.by_name[name].not_with or name in self.by_name[other].not_with]

    def untick(self, name: str) -> list[str]:
        """Untick a flag and those that need it. Returns all that were unticked."""
        if name not in self.on:
            return []
        del self.on[name]
        gone = [name]
        for other in list(self.on):
            if name in self.by_name[other].needs:
                gone += self.untick(other)
        return gone

    def tick(self, name: str, value: str = "") -> list[str]:
        """Tick a flag. Returns the flags it replaced. What it needs must be ticked first."""
        gone = [flag for other in self.clashes(name) for flag in self.untick(other)]
        self.on[name] = value
        return gone

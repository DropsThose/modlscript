"""Tiny terminal UI helpers: numbered menus and prompts.

Kept dependency-free and EOF-safe so the tool degrades gracefully when stdin
closes (returning a 'back/quit' rather than crashing). Ctrl+C is not caught
here: it closes modlscript from any prompt.

Importing readline is what makes input() understand the arrow keys. Up and down
go through earlier answers to the same kind of question, kept in memory only
until modlscript closes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional, Sequence

try:
    import readline
except ImportError:  # Python built without it: prompts work, arrow keys do not
    readline = None  # type: ignore[assignment]
else:
    readline.set_auto_history(False)  # UI.ask decides what is remembered
    if "libedit" not in (readline.__doc__ or ""):
        # Keep a pasted line break meaning Enter, not part of the answer.
        readline.parse_and_bind("set enable-bracketed-paste off")


@dataclass
class UI:
    input_fn: Callable[[str], str] = input
    output_fn: Callable[..., None] = print
    history: dict[str, list[str]] = field(default_factory=dict)

    def say(self, *args) -> None:
        self.output_fn(*args)

    def rule(self, title: str = "") -> None:
        line = "-" * 56
        self.output_fn(line if not title else f"-- {title} " + "-" * max(0, 52 - len(title)))

    def ask(self, prompt: str, *, history: str = "") -> Optional[str]:
        """Ask for one line. None means stdin closed.

        history names the kind of answer: up recalls earlier ones of that kind.
        Without it nothing is recalled or remembered.
        """
        past = self.history.setdefault(history, []) if history else []
        if readline is not None:
            readline.clear_history()
            for line in past:
                readline.add_history(line)
        try:
            answer = self.input_fn(prompt)
        except EOFError:
            return None
        line = answer.strip()
        if history and line and past[-1:] != [line]:
            past.append(line)
        return answer

    def confirm(self, prompt: str, default: bool = False) -> bool:
        suffix = " [Y/n] " if default else " [y/N] "
        ans = self.ask(prompt + suffix)
        if ans is None:
            return False
        ans = ans.strip().lower()
        if not ans:
            return default
        return ans in ("y", "yes")

    def menu(self, title: str, options: Sequence[str], *, back: str = "Back") -> int:
        """Show a numbered menu. Returns the 0-based index, or -1 for back/quit."""
        self.rule(title)
        for i, opt in enumerate(options, 1):
            self.output_fn(f"  {i}. {opt}")
        self.output_fn(f"  0. {back}")
        while True:
            ans = self.ask("> ", history=f"menu: {title}")
            if ans is None:
                return -1
            ans = ans.strip()
            if ans == "0":
                return -1
            if ans.isdigit() and 1 <= int(ans) <= len(options):
                return int(ans) - 1
            self.output_fn("Pick a number from the list.")

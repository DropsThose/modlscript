"""Tiny terminal UI helpers: numbered menus and prompts.

Kept dependency-free and EOF-safe so the tool degrades gracefully when stdin
closes (returning a 'back/quit' rather than crashing). Ctrl+C is not caught
here: it closes modlscript from any prompt.

Importing readline is what makes input() understand the arrow keys. Up and down
go through earlier answers to the same kind of question, kept in memory only
until modlscript closes.

Ctrl+L clears the screen and shows the current menu or question again. readline
can only clear it, so here the key ends the line with a mark in it: UI.ask sees
the mark, draws the screen and puts back what was typed.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import Callable, Collection, Optional, Sequence

CTRL_L = "\f"
CLEAR_SCREEN = "\x1b[H\x1b[2J"

try:
    import readline
except ImportError:  # Python built without it: prompts work, arrow keys do not
    readline = None  # type: ignore[assignment]
else:
    readline.set_auto_history(False)  # UI.ask decides what is remembered
    if "libedit" not in (readline.__doc__ or ""):  # with libedit, Ctrl+L only clears
        # Type a literal Ctrl+L (which takes Ctrl+V first), then press Enter.
        readline.parse_and_bind(r'"\C-l": "\C-v\C-l\C-m"')
        # Keep a pasted line break meaning Enter, not part of the answer.
        readline.parse_and_bind("set enable-bracketed-paste off")


@dataclass
class UI:
    input_fn: Callable[[str], str] = input
    output_fn: Callable[..., None] = print
    history: dict[str, list[str]] = field(default_factory=dict)
    wants_flags: bool = False  # the last menu answer had an f after the number
    shown: list[str] = field(default_factory=list)  # what Ctrl+L brings back

    def say(self, *args) -> None:
        self.output_fn(*args)
        self.shown.append(" ".join(map(str, args)))

    def start(self, text: str) -> None:
        """Say the first lines of something new: Ctrl+L goes back no further than this."""
        self.shown = []
        self.say(text)

    def redraw(self) -> None:
        """Clear the screen and show the current menu, or what led to the question."""
        if sys.stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb":
            sys.stdout.write(CLEAR_SCREEN)
        for text in self.shown:
            self.output_fn(text)

    def rule(self, title: str = "") -> None:
        line = "-" * 56
        self.say(line if not title else f"-- {title} " + "-" * max(0, 52 - len(title)))

    def ask(self, prompt: str, *, history: str = "", back: str = "",
            keys: Sequence[str] = (),
            redraw: Optional[Callable[[], None]] = None) -> Optional[str]:
        """Ask for one line. None means stdin closed.

        history names the kind of answer: up recalls earlier ones of that kind.
        Without it nothing is recalled or remembered. back is an answer that
        means going back, and keys are answers that do something else, such as
        opening the flag menu, so those are not remembered either.
        redraw is what Ctrl+L does, if not showing the menu or question again.
        """
        past = self.history.setdefault(history, []) if history else []
        if readline is not None:
            readline.clear_history()
            for line in past:
                readline.add_history(line)
        answer = self._read(prompt)
        while answer is not None and CTRL_L in answer:
            (redraw or self.redraw)()
            answer = self._read(prompt, answer.replace(CTRL_L, ""))
        if answer is None:
            return None
        line = answer.strip()
        if history and line not in ("", back, *keys) and past[-1:] != [line]:
            past.append(line)
        return answer

    def _read(self, prompt: str, typed: str = "") -> Optional[str]:
        """Read one line, with typed already on it."""
        if readline is not None and typed:
            readline.set_startup_hook(lambda: readline.insert_text(typed))
        try:
            return self.input_fn(prompt)
        except EOFError:
            return None
        finally:
            if readline is not None:
                readline.set_startup_hook()

    def confirm(self, prompt: str, default: bool = False) -> bool:
        suffix = " [Y/n] " if default else " [y/N] "
        ans = self.ask(prompt + suffix)
        if ans is None:
            return False
        ans = ans.strip().lower()
        if not ans:
            return default
        return ans in ("y", "yes")

    def menu(self, title: str, options: Sequence[str], *, back: str = "Back",
             with_flags: Collection[int] = ()) -> int:
        """Show a numbered menu. Returns the 0-based index, or -1 for back/quit.

        with_flags lists the indexes that have a flag menu. Those also take an f
        after the number, as in 2f, which sets wants_flags.
        """
        before, self.shown = self.shown, []
        try:
            return self._menu(title, options, back, with_flags)
        finally:
            self.shown = before  # a question after this menu is not about the menu

    def _menu(self, title: str, options: Sequence[str], back: str,
              with_flags: Collection[int]) -> int:
        self.rule(title)
        for i, opt in enumerate(options, 1):
            self.say(f"  {i}. {opt}")
        self.say(f"  0. {back}")
        if with_flags:
            self.say(f"  Add f to choose flags first, e.g. {min(with_flags) + 1}f")
        self.wants_flags = False
        while True:
            ans = self.ask("> ", history=f"menu: {title}")
            if ans is None:
                return -1
            ans = ans.strip()
            number = ans[:-1]
            if ans[-1:] in ("f", "F") and number.isdigit():
                if int(number) - 1 in with_flags:
                    self.wants_flags = True
                    return int(number) - 1
                if 1 <= int(number) <= len(options):
                    self.output_fn("That option has no flags to choose.")
                    continue
            if ans == "0":
                return -1
            if ans.isdigit() and 1 <= int(ans) <= len(options):
                return int(ans) - 1
            self.output_fn("Pick a number from the list.")

"""The flag menu: arrow keys move, space ticks, Enter finishes.

It uses the terminal's second screen, so the session is back as it was when the
menu closes. The terminal is restored however that happens: Enter, Ctrl+C
(which closes modlscript, as everywhere), or modlscript being terminated.
"""

from __future__ import annotations

import os
import re
import select
import shutil
import signal
import sys
import textwrap
from contextlib import contextmanager
from typing import Callable, Iterator, Optional, Union

from . import files
from .banner import SUDO_MARK
from .flags import MORE, SAVE, Choice, Flag
from .runner import terminal_fd, termios
from .ui import UI

OPEN_SCREEN, CLOSE_SCREEN = "\x1b[?1049h\x1b[?25l", "\x1b[?25h\x1b[?1049l"
SHOW_CURSOR, HIDE_CURSOR = "\x1b[?25h", "\x1b[?25l"
HIGHLIGHT, PLAIN = "\x1b[7m", "\x1b[0m"

# One key: an arrow or other special key, or a single character.
KEY = re.compile(rb"\x1b[\[O][0-9;]*[A-Za-z~]|[^\x1b]", re.S)
PART_KEY = re.compile(rb"\x1b(?:[\[O][0-9;]*)?\Z")  # the rest is still to come
ARROWS = {b"A": "up", b"B": "down", b"C": "right", b"D": "left"}
KEYS = {b" ": "space", b"\r": "enter", b"\n": "enter", b"0": "back", b"\x04": "back",
        b"r": "reset", b"R": "reset"}

HELP = "space tick  enter done  r reset  0 back"
LABEL_WIDTH = 24  # a long value is cut in the list; the command shows all of it
COMMAND_LINES = 3
DETAIL_LINES = 4  # kept free even when the text is shorter, so the list stays put
RESIZE_CHECK_S = 0.25

# The line that leads to each page, and what is said about it.
PAGES = {
    MORE: ("More flags", "Less common flags."),
    SAVE: ("Save output to a file", "Flags that save the output. Nothing is saved unless "
           "you tick one. Files go to your home folder unless you type another, and an existing "
           "file is never overwritten."),
}


def available() -> bool:
    return (terminal_fd() is not None and sys.stdout.isatty()
            and os.environ.get("TERM", "dumb") != "dumb")


def pick(title: str, choice: Choice, command: Callable[[], str], ui: UI,
         sudo_locked: bool = False) -> bool:
    """Let the user change choice. command returns the command line so far.

    Returns True for done and False for back. What was ticked is kept either way.

    sudo_locked: flags that need sudo are marked and cannot be ticked.
    """
    return Picker(title, choice, command, ui, sudo_locked).run()


def cut(text: str, width: int) -> str:
    return text if len(text) <= width else text[:max(0, width - 3)] + "..."[:width]


class Picker:
    def __init__(self, title: str, choice: Choice, command: Callable[[], str], ui: UI,
                 sudo_locked: bool) -> None:
        self.title, self.choice, self.command, self.ui = title, choice, command, ui
        self.sudo_locked = sudo_locked
        self.page = ""  # which page is shown
        self.done = False  # finished with Enter, rather than gone back
        self.at = 0  # the highlighted line, counted over what can be highlighted
        self.top = 0  # the first list line on the screen
        self.note = ""
        self.pending = b""

    # -- what is listed --------------------------------------------------
    def items(self) -> list[Union[Flag, str]]:
        """What can be highlighted: this page's flags, then the pages it leads to."""
        used = {f.page for f in self.choice.flags}
        pages = [""] if self.page else [page for page in PAGES if page in used]
        return [*(f for f in self.choice.flags if f.page == self.page), *pages]

    def _page_line(self, page: str) -> str:
        if not page:
            return "Back to the main flags"
        ticked = sum(self.choice.by_name[name].page == page for name in self.choice.on)
        return PAGES[page][0] + (f"  ({ticked} ticked)" if ticked else "")

    def _flag_line(self, flag: Flag, width: int, columns: int) -> str:
        """A flag's line. A long text is cut, but not the mark after it."""
        label = cut(flag.label(self.choice.on.get(flag.name)), LABEL_WIDTH)
        tick = "x" if flag.name in self.choice.on else " "
        line = f"[{tick}] {label:<{width}}  {flag.text}"
        if not (self.sudo_locked and flag.needs_sudo):
            return cut(line, columns)
        return f"{cut(line, columns - len(SUDO_MARK) - 2)}  {SUDO_MARK}"

    def screen(self, columns: int, rows: int) -> list[str]:
        """The lines to show, no more than fit."""
        width = columns - 1  # the last column would make some terminals wrap
        items = self.items()
        label = max((min(LABEL_WIDTH, len(f.label(self.choice.on.get(f.name))))
                     for f in items if isinstance(f, Flag)), default=0)
        body: list[str] = []
        current = 0
        group: Optional[str] = ""
        about = ""
        for i, flag in enumerate(items):
            if isinstance(flag, str):
                if group is not None:
                    body.append("")
                group = None
            elif flag.group != group:
                group = flag.group
                body.append(cut(f"  {group}", width))
            line = (self._page_line(flag) if isinstance(flag, str)
                    else self._flag_line(flag, label, width - 2))
            line = f"{'>' if i == self.at else ' '} {line}"
            if i == self.at:
                current = len(body)
                if isinstance(flag, str):
                    about = PAGES[flag][1] if flag else ""
                else:
                    # A narrow screen cuts the line, so say all of it here.
                    cut_off = "" if flag.text in line else f"{flag.text}. "
                    about = f"{flag.name.rstrip('=')}: {cut_off}{flag.detail}"
                line = HIGHLIGHT + cut(line, width) + PLAIN
            else:
                line = cut(line, width)
            body.append(line)

        command = f"Command: {self.command()}"
        lines = [command[i:i + width] for i in range(0, len(command), max(1, width))]
        if len(lines) > COMMAND_LINES:
            lines = lines[:COMMAND_LINES - 1] + [cut("".join(lines[COMMAND_LINES - 1:]), width)]
        detail = textwrap.wrap(about, max(1, width))
        detail += [""] * (DETAIL_LINES - len(detail))
        note = textwrap.wrap(self.note, max(1, width)) or [""]
        foot = [*detail, *note, *lines, cut(HELP, width)]
        if rows - len(foot) < 8:  # a very low window: the list matters more
            foot = [*note, lines[0]]
        head = (f"-- Flags: {self.title} " + "-" * 56)[:min(width, 56)]

        room = max(1, rows - len(foot) - 3)
        # Keep the heading above the highlighted line in view too.
        self.top = min(self.top, max(0, current - 1))
        self.top = max(self.top, current - room + 1)
        self.top = max(0, min(self.top, len(body) - room))
        end = self.top + room
        above = "  (more above)" if self.top else ""
        below = "  (more below)" if end < len(body) else ""
        return [head, cut(above, width), *body[self.top:end], cut(below, width), *foot][:rows]

    # -- what the keys do ------------------------------------------------
    def press(self, key: str) -> bool:
        """Act on a key. Returns True when the menu is finished."""
        items = self.items()
        flag = items[self.at]
        if key:
            self.note = ""
        if key in ("up", "down"):
            self.at = (self.at + (1 if key == "down" else -1)) % len(items)
        elif isinstance(flag, str) and key in ("space", "enter", "right"):
            self._turn_to(flag)
        elif key in ("back", "left") and self.page:
            self._turn_to("")
        elif key in ("enter", "back"):
            self.done = key == "enter"
            return True
        elif key == "space" and isinstance(flag, Flag):
            self._toggle(flag)
        elif key == "reset":
            self.choice.reset()
            self.note = "Back to the flags this option starts with."
        return False

    def _turn_to(self, page: str) -> None:
        left, self.page = self.page, page
        # Coming back, stay on the line that led to the other page.
        self.at = 0 if page else self.items().index(left)
        self.top = 0

    def _toggle(self, flag: Flag) -> None:
        if flag.name in self.choice.on:
            gone = self.choice.untick(flag.name)[1:]
            if gone:
                self.note = f"Also turned off {', '.join(gone)}."
            return
        before = dict(self.choice.on)
        gone = self._tick(flag)
        if gone is None:
            self.choice.on = before  # without what it needs, if that was ticked already
            return
        needed = [name for name in flag.needs if name not in before]
        notes = [f"Also turned on {', '.join(needed)}, for {flag.name}."] if needed else []
        if gone:
            notes.append(f"{flag.name} replaces {', '.join(gone)}.")
        self.note = " ".join(notes)

    def _tick(self, flag: Flag) -> Optional[list[str]]:
        """Tick a flag and what it needs. Returns what was replaced, or None if not ticked."""
        if self.sudo_locked and flag.needs_sudo:
            self.note = f"{flag.name} needs sudo. Quit and start again with: sudo ml"
            return None
        gone: list[str] = []
        for name in flag.needs:
            if name not in self.choice.on:
                replaced = self._tick(self.choice.by_name[name])
                if replaced is None:
                    return None
                gone += replaced
        value = ""
        if flag.value is not None:
            typed = self._ask(flag)
            if typed is None:
                return None
            value = typed
        return gone + self.choice.tick(flag.name, value)

    # -- the terminal ----------------------------------------------------
    def _ask(self, flag: Flag) -> Optional[str]:
        """Ask for a flag's value below the list. None means cancelled.

        A flag that saves to a file offers a name, which Enter accepts and 0
        cancels. For the others Enter cancels, as 0 can be a value.
        """
        assert flag.value is not None
        about, default, back = f"{flag.name}: {flag.text}", "", ""
        prompt = f"{flag.value.ask}, or enter to cancel: "
        if flag.saves:
            default, back = files.default_name(self.title) + flag.default_end, "0"
            about = (f"Saved in {files.home()}, unless you type a path such as "
                     f"~/scans/{default}. The folder must exist.")
            prompt = f"{flag.value.ask} [{default}], or 0 to cancel: "
        problem = ""

        def show() -> None:
            self._draw()
            self._write("\r\n" + SHOW_CURSOR)

        while True:
            self.note = problem or about
            show()
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.saved)
            try:
                answer = self.ui.ask(prompt, history=f"flag: {flag.name}", back=back,
                                     redraw=show)
            finally:
                self._write(HIDE_CURSOR)
                self._single_keys()
            self.note = ""
            if answer is None:  # input closed: never fall through to the default
                return None
            typed = answer.strip() or default
            if typed == back:
                return None
            # A leading dash would be read as another option.
            value = flag.value.check(typed) if typed[0] != "-" and typed.isprintable() else None
            if value is not None:
                return value
            problem = f"'{typed}' does not work for {flag.name}. {flag.value.rule or 'Try again.'}"

    def _write(self, text: str) -> None:
        sys.stdout.write(text)
        sys.stdout.flush()

    def _draw(self) -> None:
        self.size = shutil.get_terminal_size()
        # One line is kept free for the question a flag may ask.
        lines = self.screen(self.size.columns, max(1, self.size.lines - 1))
        self._write("\x1b[H" + "\r\n".join(f"{line}\x1b[K" for line in lines) + "\x1b[J")

    def _single_keys(self) -> None:
        """Deliver keys at once and unechoed. Ctrl+C stays as it is.

        Ctrl+Z is off: it would leave the shell on the second screen.
        """
        mode = termios.tcgetattr(self.fd)
        mode[3] &= ~(termios.ICANON | termios.ECHO)
        mode[6][termios.VSUSP] = b"\x00"
        mode[6][termios.VMIN], mode[6][termios.VTIME] = 1, 0
        termios.tcsetattr(self.fd, termios.TCSADRAIN, mode)

    def _keys(self) -> Iterator[str]:
        """Wait for keys. Ends without any when the window was resized."""
        while not select.select([self.fd], [], [], RESIZE_CHECK_S)[0]:
            if shutil.get_terminal_size() != self.size:
                return
        data = os.read(self.fd, 64)
        if not data:  # the terminal closed
            yield "closed"
            return
        self.pending += data
        found = PART_KEY.search(self.pending)
        whole = self.pending[:found.start()] if found else self.pending
        self.pending = found.group() if found else b""
        for key in KEY.findall(whole):
            yield ARROWS.get(key[-1:], "") if key[:1] == b"\x1b" else KEYS.get(key, "")

    def run(self) -> bool:
        fd = terminal_fd()
        assert fd is not None
        self.fd = fd
        self.saved = termios.tcgetattr(fd)
        with _exit_if_terminated():
            try:
                self._single_keys()
                self._write(OPEN_SCREEN)
                while True:
                    self._draw()
                    for key in self._keys():
                        if key == "closed" or self.press(key):
                            return self.done
            finally:
                try:
                    termios.tcsetattr(fd, termios.TCSADRAIN, self.saved)
                    self._write(CLOSE_SCREEN)
                except (OSError, termios.error):  # the terminal went away
                    pass


@contextmanager
def _exit_if_terminated() -> Iterator[None]:
    """Leave normally when modlscript is told to end, so the terminal is restored."""
    def leave(signum: int, _frame: object) -> None:
        sys.exit(128 + signum)

    previous = {}
    try:
        for sig in (signal.SIGHUP, signal.SIGTERM):
            if signal.getsignal(sig) == signal.SIG_DFL:
                previous[sig] = signal.signal(sig, leave)
        yield
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)

"""Subprocess runner.

One rule: commands are always built and executed as argument lists, never as
a shell string. This removes shell-injection surprises. Every command is shown
before it runs. Nothing is saved to disk, except by a flag the user ticked for it.

While a command runs, q stops it and returns a Result with stopped=True. For
this to work the command gets its own session and no keyboard, so a tool that
reads the terminal itself cannot swallow the q. nmap has useful keys of its own
(space shows progress), so it gets a private terminal to read from and every key
except q is passed on to it. Arrow and function keys are dropped: they arrive as
several characters, which nmap would read as separate keys. Commands that need
the whole keyboard are run with interactive=True, where q is an ordinary key.

Ctrl+C stops the command too, but then closes modlscript: the KeyboardInterrupt
is passed on once the command has ended.
"""

from __future__ import annotations

import os
import re
import select
import shlex
import signal
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Optional, Sequence

try:
    import fcntl
    import termios
except ImportError:  # not a POSIX system: no q key, only Ctrl+C
    termios = None  # type: ignore[assignment]

STOP_KEYS = b"qQ"
QUICK_TOOLS = ("ip", "iw", "ethtool")  # done at once, so no "q to stop" on their line
KEY_TOOLS = ("nmap",)  # read single keys from the terminal while they run
# Arrow and function keys: ESC [ ... letter, ESC O letter, ESC [ [ letter. None
# of them contains a plain q, so a real q is never taken for part of one.
SPECIAL_KEY = re.compile(rb"\x1b(?:\[\[[A-E]|\[[0-?]*[@-Z^-pr-~]|O[A-Za-pr-z])")
PART_KEY = re.compile(rb"\x1b(?:\[\[|\[[0-?]*|O)?\Z")  # the rest is still to come
HINT_AFTER_S = 2.0  # quick commands finish before the hint is worth showing
STOP_GRACE_S = 2.0  # wait this long after each signal before a stronger one
POLL_S = 0.05


@dataclass
class Result:
    """Outcome of a single command."""

    argv: list[str]
    returncode: Optional[int] = None
    skipped: bool = False  # True in a dry run
    stopped: bool = False  # True when the operator stopped it with q
    stdout: str = ""  # filled only when run with capture=True
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def display(self) -> str:
        return shlex.join(self.argv)


def _reads_keys(argv: Sequence[str]) -> bool:
    """True for nmap, run directly or through torsocks."""
    if argv[0] == "torsocks":  # its own flags, if any, come before the command
        argv = [a for a in argv[1:] if not a.startswith("-")] or argv
    return argv[0] in KEY_TOOLS


@dataclass
class CommandRunner:
    """Runs argument-list commands, showing each one.

    dry_run=True shows the command but does not execute it, so a cautious
    operator can see exactly what would run.
    """

    dry_run: bool = False

    def run(
        self,
        argv: Sequence[str],
        *,
        capture: bool = False,
        interactive: bool = False,
    ) -> Result:
        argv = [str(a) for a in argv]
        if not argv:
            raise ValueError("empty command")
        res = Result(argv=argv)

        if self.dry_run:
            res.skipped = True
            print(f"[dry-run] + {res.display()}")
            return res

        # Echo the command so the operator can see exactly what runs (set -x style).
        suffix = ""
        if interactive:
            suffix = "   (q is off: this command has the keyboard)"
        elif not capture and argv[0] not in QUICK_TOOLS and terminal_fd() is not None:
            suffix = f"   (press {_stop_hint(argv, '')})"
        print(f"+ {res.display()}{suffix}", flush=True)

        try:
            self._execute(res, capture=capture, interactive=interactive)
        except FileNotFoundError:
            res.returncode = 127
            res.stderr = f"{argv[0]}: command not found"
            if not capture:
                print(res.stderr)
        if res.stopped:
            print(f"\n[stopped {argv[0]}]")
        return res

    def _execute(self, res: Result, *, capture: bool, interactive: bool) -> None:
        """Start the command and wait for it to end or be stopped."""
        tty_fd = terminal_fd()
        watch = tty_fd is not None and not capture and not interactive
        pipe = subprocess.PIPE if capture else None
        proc = None
        with _terminal_restored(tty_fd), _stop_if_terminated(watch) as started, \
                _key_terminal(watch and _reads_keys(res.argv)) as (keys_fd, attach):
            try:
                proc = subprocess.Popen(
                    res.argv,
                    text=True,
                    stdin=subprocess.DEVNULL if watch else None,
                    stdout=pipe,
                    stderr=pipe,
                    start_new_session=watch,
                    preexec_fn=attach,
                )
                started(proc)
                if watch:
                    res.stopped = _wait_or_key(proc, tty_fd, keys_fd)
                    if res.stopped:
                        _stop(proc, group=True)
                else:
                    out, err = proc.communicate()
                    if capture:
                        res.stdout, res.stderr = out, err
            finally:
                if proc is not None:
                    if proc.poll() is None:
                        # Without its own session the command already got the
                        # terminal's Ctrl+C, so do not send a second one.
                        _stop(proc, group=watch, interrupt=watch)
                    res.returncode = proc.returncode


def terminal_fd() -> Optional[int]:
    """stdin's descriptor if it is a terminal we currently control, else None."""
    if termios is None:
        return None
    try:
        fd = sys.stdin.fileno()
        if os.isatty(fd) and os.tcgetpgrp(fd) == os.getpgrp():
            return fd
    except (AttributeError, OSError, ValueError):
        pass
    return None


@contextmanager
def _terminal_restored(fd: Optional[int]):
    """Put the terminal back as it was, dropping keys typed meanwhile."""
    if fd is None:
        yield
        return
    saved = termios.tcgetattr(fd)
    try:
        yield
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        except termios.error:  # the terminal went away
            pass


@contextmanager
def _stop_if_terminated(enabled: bool):
    """Take the command down too if modlscript is killed or its terminal closes.

    The command has its own session, so it would otherwise keep running. Yields
    a function to call with the process once started; a signal that arrives
    while it is still starting is held until then.
    """
    proc: Optional[subprocess.Popen] = None
    held: Optional[int] = None

    def handler(signum, _frame):
        nonlocal held
        if proc is None:
            held = signum
            return
        _signal(proc, signal.SIGTERM, group=True)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    def started(process: subprocess.Popen) -> None:
        nonlocal proc
        proc = process
        if held is not None:
            handler(held, None)

    previous = {}
    try:
        if enabled:
            for sig in (signal.SIGHUP, signal.SIGTERM):
                if signal.getsignal(sig) == signal.SIG_DFL:
                    previous[sig] = signal.signal(sig, handler)
    except ValueError:  # not the main thread
        pass
    try:
        yield started
    finally:
        for sig, old in previous.items():
            signal.signal(sig, old)


def _stop_hint(argv: Sequence[str], after: str) -> str:
    progress = ", or space to show progress" if _reads_keys(argv) else ""
    return f"q to stop{after}{progress}"


@contextmanager
def _key_terminal(enabled: bool):
    """A private terminal a command can read keys from as its /dev/tty.

    Yields our end of it and the function that attaches the command to it. Only
    keys go through it: the command still prints straight to the real terminal.
    """
    if not enabled:
        yield None, None
        return
    ours, theirs = os.openpty()

    def attach() -> None:  # runs in the command's process, after setsid
        fcntl.ioctl(theirs, termios.TIOCSCTTY, 0)

    try:
        os.set_blocking(ours, False)
        yield ours, attach
    finally:
        os.close(ours)
        os.close(theirs)


def _pass_keys(fd: int, keys: bytes) -> None:
    try:
        os.write(fd, keys)
        os.read(fd, 4096)  # drop any echo so it cannot fill up
    except OSError:  # nothing echoed, or the command is not reading its keys
        pass


def _wait_or_key(proc: subprocess.Popen, fd: int, keys_fd: Optional[int] = None) -> bool:
    """Wait for the command. Returns True if a stop key was pressed first.

    Other keys are passed on to keys_fd, if given.
    """
    # Deliver keys at once and unechoed. Ctrl+C and output handling stay as is.
    mode = termios.tcgetattr(fd)
    mode[3] &= ~(termios.ICANON | termios.ECHO)
    termios.tcsetattr(fd, termios.TCSADRAIN, mode)

    start = time.monotonic()
    hinted = False
    keyboard = True
    part = b""
    while proc.poll() is None:
        elapsed = time.monotonic() - start
        if not hinted and elapsed > HINT_AFTER_S:
            hint = _stop_hint(proc.args, " and return to the menu")
            print(f"[still running: press {hint}]", flush=True)
            hinted = True
        if not keyboard:
            time.sleep(POLL_S)
        elif select.select([fd], [], [], POLL_S)[0]:
            data = os.read(fd, 64)
            keyboard = bool(data)
            keys = SPECIAL_KEY.sub(b"", part + data)
            found = PART_KEY.search(keys)
            part = found.group() if found else b""
            keys = keys[:len(keys) - len(part)]
            if any(k in STOP_KEYS for k in keys):
                return True
            if keys and keys_fd is not None:
                _pass_keys(keys_fd, keys)
    return False


def _signal(proc: subprocess.Popen, sig: int, *, group: bool) -> None:
    try:
        if group:
            os.killpg(proc.pid, sig)
        else:
            proc.send_signal(sig)
    except (ProcessLookupError, PermissionError):
        pass


def _stop(proc: subprocess.Popen, *, group: bool, interrupt: bool = True) -> None:
    """Ask the command to stop, then insist. Ctrl+C here skips the waiting."""
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGKILL):
        if sig != signal.SIGINT or interrupt:
            _signal(proc, sig, group=group)
        try:
            proc.wait(timeout=STOP_GRACE_S)
            return
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            continue

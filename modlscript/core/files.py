"""Files that a ticked flag saves output to. Without such a flag nothing is saved.

An existing file is never overwritten: a number is added to the name instead.
With sudo, the files are handed to the user who ran it, not left to root.
"""

from __future__ import annotations

import os
import pwd
import re
import stat
from typing import Collection, Iterable, Optional, Sequence


def _sudo_user() -> Optional[tuple[int, int]]:
    """User and group id of whoever ran sudo, or None without it."""
    uid, gid = os.environ.get("SUDO_UID", ""), os.environ.get("SUDO_GID", "")
    if os.geteuid() == 0 and uid.isdigit() and gid.isdigit():
        return int(uid), int(gid)
    return None


def home() -> str:
    """The user's own home folder, with sudo too."""
    user = _sudo_user()
    if user:
        try:
            return pwd.getpwuid(user[0]).pw_dir
        except KeyError:
            pass
    return os.path.expanduser("~")


def full_path(text: str) -> str:
    """A typed file name, taken from the home folder unless it says otherwise."""
    if text == "~" or text.startswith("~/"):
        text = text[2:]
    return os.path.normpath(os.path.join(home(), text))


def new_file(text: str) -> Optional[str]:
    """The full path for a file to save, or None if it cannot be saved there."""
    path = full_path(text)
    folder = os.path.dirname(path)
    # nmap replaces a % and the letter after it with the time or date.
    if text.endswith("/") or "%" in text or os.path.isdir(path):
        return None
    return path if os.path.isdir(folder) and os.access(folder, os.W_OK) else None


def default_name(title: str) -> str:
    """A file name for a menu option: "Quick scan (top ports)" gives quick-scan."""
    plain = re.sub(r"\(.*?\)|, through(?= Tor)", "", title)
    return "-".join(re.findall(r"[a-z0-9]+", plain.lower()))


def free_name(path: str, endings: Sequence[str], taken: Collection[str] = ()) -> str:
    """path, or path with a number if a file is there already.

    endings are what the tool adds to the name, such as .xml, or just "".
    """
    stem, extension = path, ""
    if endings == ("",) and re.search(r"[^/]\.[A-Za-z]\w*$", path):
        stem, extension = os.path.splitext(path)
    name, number = path, 2
    while any(name + end in taken or os.path.lexists(name + end) for end in endings):
        name = f"{stem}-{number}{extension}"
        number += 1
    return name


def hand_over(paths: Iterable[str]) -> None:
    """With sudo, make the user who ran it the owner of files that were just saved."""
    user = _sudo_user()
    if user is None:
        return
    for path in paths:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:  # not written, or not a plain file
            continue
        try:
            info = os.fstat(fd)
            if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                os.fchown(fd, *user)
        except OSError:  # a file system without owners, such as a shared folder
            pass
        finally:
            os.close(fd)

"""Launch banner, disclaimer, key list and sudo status."""

from __future__ import annotations

from .. import __version__

BANNER = r"""
  _ _   modlscript {ver}
 | | |  modernized lazy script  --  core group
 |_|_|  interfaces . recon . anonymity
""".strip("\n")

DISCLAIMER = """\
DISCLAIMER
Use this tool only on systems and networks you own or have
explicit permission to test. Unauthorized scanning or access
may be illegal. You are responsible for how you use it. It is
provided as is, without warranty, and the author is not liable
for any misuse or damage."""

KEYS_TEXT = (
    "Keys:\n"
    "  q       stop a running command and return to the menu\n"
    "  space   show progress while nmap is scanning\n"
    "  arrows  edit what you are typing; up and down recall earlier answers\n"
    "  0       go back, or quit from the main menu\n"
    "  Ctrl+L  clear the screen and show the menu again\n"
    "  Ctrl+C  close modlscript completely (except while logged in over SSH)\n"
    "  exit    type this to leave SSH; q and Ctrl+C do not work there"
)


SUDO_MARK = "(needs sudo)"
MISSING_MARK = "(not installed)"


def sudo_status(is_root: bool) -> str:
    if is_root:
        return "Running with sudo: all options are available."
    return (f"Running without sudo: options marked {SUDO_MARK} are unavailable,\n"
            "and nmap uses a more basic scan that may miss some devices.")


def render_banner() -> str:
    return BANNER.format(ver=__version__)

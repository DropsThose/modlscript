"""modlscript — a modernized, minimal rewrite of lscript ("the lazy script").

Core group only: interface / monitor-mode management, MAC changing, network
and web recon, and Tor-based anonymity. Every action is a thin wrapper around
a standard, trusted Linux tool (ip, iw, nmap, whois, dig, tor/torsocks) run
through a subprocess call with an argument list (never a shell string).

This is a rewrite, not an original concept: the idea and the features it covers
come from arismelachroinos/lscript (GPL-3.0). The code was written new in Python
rather than copied from the original. It carries the same GPL-3.0 license.
"""

import sys

# modlscript leaves nothing on disk, so Python should not cache its code there.
# This is too late for this one file: start with python3 -B to cover it too.
sys.dont_write_bytecode = True

__version__ = "0.2.0"
__all__ = ["__version__"]

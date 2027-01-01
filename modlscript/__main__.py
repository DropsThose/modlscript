"""Entry point: python3 -B -m modlscript

Flags:
  --check     run the dependency check and exit
  --dry-run   show commands but do not execute them
  --list      list the registered modules and exit
  --version   print version and exit
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .core import deps
from .core.banner import DISCLAIMER, KEYS_TEXT, render_banner, sudo_status
from .core.runner import CommandRunner
from .core.ui import UI
from .modules.base import Context
from .registry import PARKED_GROUPS, build_modules


def _all_required_tool_keys(modules) -> list[str]:
    seen: list[str] = []
    for m in modules:
        for k in m.required_tools:
            if k not in seen:
                seen.append(k)
    return seen


def run_check(modules) -> int:
    print(render_banner())
    print("\nDependency check (official Debian/Kali packages):\n")
    keys = _all_required_tool_keys(modules) + ["ssh", "macchanger", "ethtool"]
    status = deps.check(keys)
    for key in keys:
        path = status[key]
        mark = "ok " if path else "-- "
        label = path or "not found"
        print(f"  [{mark}] {key:<10} {label}")
        if not path:
            print("         " + deps.install_hint(key))
    print("\nParked module groups (not built):")
    for g in PARKED_GROUPS:
        print(f"  - {g}")
    return 0


def main_menu(ctx: Context, modules) -> None:
    width = max(len(m.title) for m in modules)
    while True:
        idx = ctx.ui.menu(
            "modlscript — core",
            [f"{m.title:<{width}}  {m.description}" for m in modules],
            back="Quit",
        )
        if idx == -1:
            ctx.ui.say("Bye.")
            return
        modules[idx].run(ctx)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="modlscript")
    parser.add_argument("--version", action="store_true")
    parser.add_argument("--check", action="store_true", help="dependency check and exit")
    parser.add_argument("--dry-run", action="store_true", help="show commands, do not run them")
    parser.add_argument("--list", action="store_true", help="list modules and exit")
    args = parser.parse_args(argv)

    modules = build_modules()

    if args.version:
        print(f"modlscript {__version__}")
        return 0
    if args.list:
        for m in modules:
            print(f"{m.key:<12} {m.title}")
        return 0
    if args.check:
        return run_check(modules)

    ctx = Context(runner=CommandRunner(dry_run=args.dry_run), ui=UI())
    ctx.ui.say(f"{render_banner()}\n\n{DISCLAIMER}\n")
    if args.dry_run:
        ctx.ui.say("(dry-run: commands are shown, not executed)")
    ctx.ui.say(f"{KEYS_TEXT}\n")
    ctx.ui.say(f"{sudo_status(ctx.is_root)}\n")
    try:
        main_menu(ctx, modules)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())

# modlscript

A modernized, minimal rewrite of [lscript](https://github.com/arismelachroinos/lscript)
("the lazy script"), in Python 3, for your own authorized lab.

This build is the **core group only**: interface and monitor-mode management,
MAC changing, network and web recon, and Tor-based anonymity. Every action is a
thin wrapper around a **standard, trusted Linux tool** run through a
subprocess **argument list** (never a shell string). No third-party scripts are
downloaded or executed, and nothing obscure is pulled in.

> Use only on systems and networks you own or are explicitly authorized to test.
> A disclaimer is shown at every launch.

## Credit to the original

modlscript is a rewrite, not an original concept. The idea, the menu-driven
approach and the features it covers come from
[lscript](https://github.com/arismelachroinos/lscript) by arismelachroinos.
The code here was written new in Python rather than copied from the original
Bash scripts, and it covers only part of what lscript does. The original
repository was archived by its owner in December 2025 and is now read-only, but
its code is still available at that link.

This is a separate project, not an official version of lscript. Please report
problems with modlscript here, not to the original author.

## Requirements

Python 3.9+ and, for the actions you use, these official Debian/Kali packages:

| Use            | Command(s)      | Package                        |
|----------------|-----------------|--------------------------------|
| Interfaces     | `ip`, `iw`      | `iproute2`, `iw`               |
| MAC change     | `ip` (`ethtool` for reset) | `iproute2` (`ethtool`) |
| Network recon  | `nmap`          | `nmap`                         |
| Web recon      | `whois`, `dig`, `curl`, `nmap` | `whois`, `bind9-dnsutils`, `curl`, `nmap` |
| Anonymity      | `tor`, `torsocks`, `curl` (`whois`, `nmap`, `ssh` for those actions) | `tor`, `torsocks`, `curl` (`whois`, `nmap`, `openssh-client`) |

Once it is [installed](#install-the-ml-command), run `ml --check` to see what is present and the exact
`apt install` line (and official source) for anything missing. The tool itself
uses only the Python standard library.

## Download

```bash
git clone https://github.com/DropsThose/modlscript.git
cd modlscript
```

If `git` is missing, install it with `sudo apt install git`.

## Install the `ml` command

This lets you start modlscript from any folder by typing `ml`. Open a terminal in
the folder you downloaded, the one holding this README, and run:

```bash
sudo rm -rf /opt/modlscript
sudo cp -r . /opt/modlscript
printf '%s\n' '#!/bin/sh' 'cd /opt/modlscript && exec python3 -B -m modlscript "$@"' | sudo tee /usr/local/bin/ml
sudo chmod 755 /usr/local/bin/ml
```

It runs from `/opt` because only root can change files there, which is safer for
something you start with `sudo`.

- **Update:** run `git pull` in the folder you downloaded, then run the first two
  lines again.
- **Remove:** `sudo rm -rf /opt/modlscript /usr/local/bin/ml`

On shared computing clusters, `ml` may already be a shortcut from
[Lmod](https://lmod.readthedocs.io/). Run `type ml` before installing: if it finds
something, use another name in place of `ml` in the last two lines and when you
remove it.

## Run

```bash
ml             # interactive menu
sudo ml        # the same, with the options that need sudo
ml --check     # dependency check, then exit
ml --dry-run   # show every command without running it
ml --list      # list modules
```

Only these need `sudo`. Everything else works with plain `ml`, which is safer:

- bringing an interface up or down, and monitor mode
- changing or resetting a MAC address

A line at launch says whether modlscript is running with `sudo`. Without it, those
options are marked `(needs sudo)`, and choosing one explains what to do instead of
running anything. Two other things differ without `sudo`:

- nmap uses a more basic scan. It still finds open ports, but it can be slower and
  may miss some devices on your local network.
- Starting or stopping the Tor service asks for your password.

To run it without installing, use `python3 -B -m modlscript` in place of `ml`, from
the folder holding this README.

## Keys

| Key      | What it does                                             |
|----------|----------------------------------------------------------|
| `q`      | Stops the running command and returns to the menu        |
| space    | Shows progress while nmap is scanning                    |
| arrows   | Left and right move the cursor while you type; up and down bring back earlier answers |
| `0`      | Goes back one menu, or quits from the main menu          |
| Ctrl+C   | Closes modlscript from anywhere, stopping any command, except while logged in over SSH |
| `exit`   | Type this to leave SSH; `q` and Ctrl+C do not work there |

The keys are listed at launch, and `q` is shown next to each command that can
take a while, with a reminder if it runs for more than two seconds.

- `q` is off for commands you need to type into: SSH through Tor,
  and starting or stopping a service without root (it asks for a password).
  Leave SSH with `exit`, not Ctrl+C. Once you are logged in there, Ctrl+C goes to the remote
  machine; at a password prompt it closes modlscript.
- Up and down recall answers to the same kind of question: targets at a target
  prompt, menu choices in that menu. Yes/no questions have no history. The
  history is forgotten when modlscript closes.
- Arrow keys do nothing while a command runs, except in SSH, where they work as
  usual on the remote machine.
- nmap's other keys work too: `v` and `d` for more verbose or debug output
  (`V` and `D` for less), `p` for packet tracing, and `?` for its list.
- Stopping a MAC or monitor-mode change part-way, with either key, still tries
  to bring the interface back up.

## What you can type

- Where a host is asked for, you can paste a full web address.
  `https://example.com/page` becomes `example.com`, and the script shows what it
  is using. The HTTP headers check also keeps a typed `http://` or port.
- Anything that starts with a dash is refused, because the command would read it
  as an option.

## Using Tor

The Tor menu runs a set list of actions through `torsocks`: check Tor and show
your Tor IP, HTTP headers, WHOIS, an nmap scan, and SSH. For any other command,
use `torsocks` yourself in a terminal.

Do not count on Tor to hide an nmap scan. Tor only carries ordinary TCP
connections, so this scan uses only those (`-sT -Pn -n`), and the script warns you
before it starts. Other kinds of nmap scan cannot use Tor. If Tor is not running,
nmap reports every port as closed. Tor also cannot reach machines on your own
network.

## What it leaves on disk

modlscript writes no files: no logs, no config file, no saved history. Output
stays in your terminal. The `ml` command already includes `-B`. If you start it with
`python3` yourself, keep the `-B`; without it, Python saves one small `__pycache__`
file in the modlscript folder. Installing `ml` adds only `/opt/modlscript` and
`/usr/local/bin/ml`.

Some things are recorded by other programs, not by modlscript:

- SSH adds each new server to its `known_hosts` file, so that it can warn you if
  someone later impersonates that server.
- The system keeps its own logs, which include the `sudo` command that started
  modlscript and services being started or stopped.
- Tor keeps its own data while its service is installed.

## What changed from the original lscript

| Original leaned on | modlscript uses | why |
|--------------------|-----------------|-----|
| Python 2, monolithic 10k-line bash | Python 3, one module per capability | maintainable, testable |
| `airmon-ng` for monitor mode | `ip link` + `iw set type monitor` | standard, no extra package |
| vendor MAC via macchanger only | random local MAC via `ip link` (reset reads the permanent MAC with `ethtool`) | no third-party MAC tool needed |
| red_hawk / sniper / recon-dog | `whois`, `dig`, `curl`, `nmap` | plain, trusted, same info |
| anonsurf / 4nonimizer / anonym8 | `tor` + `torsocks` | the project's own packages |
| raw shell command strings | subprocess argument lists | no shell-injection surprises |

## Scope note

The other lscript groups are **not** built here and are listed as parked in
`modlscript/registry.py`: Wi-Fi auditing (handshake/PMKID + hashcat),
AP phishing / MITM (evil-twin, eaphammer, bettercap, BeEF, sqlmap), and
payloads / RATs / remote exploit. Add any of them later behind its own explicit
opt-in.

## Layout

```
modlscript/
  __main__.py        entry point + flags
  registry.py        which modules are enabled (+ parked groups)
  core/              runner, deps, banner, ui, netutil
  modules/           interfaces, macaddr, recon_network, recon_web, anon
tests/               unittest suite (no root or wireless card needed)
```

Run the tests with `python3 -m unittest discover -s tests`.

## License

Copyright (C) 2026-2027 DropsThose

modlscript is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

The full license text is in [`LICENSE`](LICENSE). The original lscript is also
released under GPL-3.0.

# modlscript

A Python rewrite of [lscript](https://github.com/arismelachroinos/lscript), the
old "lazy script" for Kali. You pick what you want from a menu and it runs the
command for you, so you don't have to remember all the flags.

It shows you every command it runs, and it doesn't write logs or anything else
to disk.

## What it does

- **Interfaces:** list them, turn them on or off, switch to monitor mode
- **MAC address:** show it, randomize it, set your own or reset it
- **Network recon:** find hosts, scan ports and services
- **Web recon:** WHOIS, DNS, HTTP headers, web service scan
- **Tor:** check your public IP, start or stop Tor, run lookups, scans and SSH
  through it

## Install

It runs on Kali, Debian and Ubuntu with Python 3.9 or newer. No pip packages
are needed.

Get the tools it uses:

```bash
sudo apt update
sudo apt install git iproute2 iw ethtool nmap whois bind9-dnsutils curl
```

If you want the Tor options, install these too:

```bash
sudo apt install tor torsocks openssh-client
```

Download it:

```bash
git clone https://github.com/DropsThose/modlscript.git
cd modlscript
```

Then set up the `ml` command so you can start it from any folder:

```bash
sudo rm -rf /opt/modlscript
sudo cp -r . /opt/modlscript
printf '%s\n' '#!/bin/sh' 'cd /opt/modlscript && exec python3 -B -m modlscript "$@"' | sudo tee /usr/local/bin/ml
sudo chmod 755 /usr/local/bin/ml
```

To update, run these in the folder you downloaded:

```bash
git pull
sudo rm -rf /opt/modlscript
sudo cp -r . /opt/modlscript
```

To remove it:

```bash
sudo rm -rf /opt/modlscript /usr/local/bin/ml
```

## Use

```bash
ml             # start it
sudo ml        # start it with everything unlocked
ml --check     # see if any tools are missing
ml --dry-run   # show the commands without running them
```

You only need `sudo` to change a MAC, turn an interface on or off, or use monitor
mode. Those are marked `(needs sudo)` in the menu if you start it without. nmap
also works better with `sudo`, especially for finding devices on your local
network.

## Keys

| Key    | What it does                                                   |
|--------|----------------------------------------------------------------|
| `q`    | Stops the running command and goes back to the menu            |
| `0`    | Goes back a menu, or quits from the main menu                  |
| Ctrl+C | Closes the script completely                                   |
| space  | Shows progress during an nmap scan                             |
| arrows | Move the cursor and bring back what you typed earlier          |

If you're logged in over SSH, type `exit` to leave. `q` and Ctrl+C go to the
remote machine instead.

## Good to know

- Start Tor before you scan through it. If it isn't running, nmap reports every
  port as closed.
- Tor isn't a reliable way to hide an nmap scan.
- The script doesn't save anything, but other programs may keep their own records.
  For example, SSH remembers the servers you connect to, and your system logs
  `sudo` commands.

## Credit

This is a rewrite, not an original concept. The idea, the menus and the features
come from [lscript](https://github.com/arismelachroinos/lscript) by
arismelachroinos. The code is new, and it only covers part of what lscript does.

The original is archived now, but its code is still available at that link. If you
run into a problem with modlscript, please open an issue in this repository.

## License

Copyright (C) 2026-2027 DropsThose

modlscript is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

The full license text is in [`LICENSE`](LICENSE).

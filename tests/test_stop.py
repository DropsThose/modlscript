"""q stops a running command, Ctrl+C closes modlscript.

Terminal tests run the real menu or runner inside a pseudo-terminal, with small
stand-in programs on PATH, so they need neither root nor a network.
"""

import os
import pty
import select
import shutil
import signal
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path

from modlscript.core.runner import CommandRunner, Result
from modlscript.core.ui import UI
from modlscript.modules.base import Context

ROOT = str(Path(__file__).resolve().parent.parent)


class Terminal:
    """modlscript running in a pseudo-terminal."""

    def __init__(self, args, env, cwd=ROOT):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(cwd)
            # A test run started in the background may have Ctrl+C ignored.
            signal.signal(signal.SIGINT, signal.SIG_DFL)
            os.execve(sys.executable, [sys.executable, *args], env)
        self.text = ""
        self.status = None

    def expect(self, needle, timeout=10):
        end = time.monotonic() + timeout
        while needle not in self.text:
            if time.monotonic() > end:
                raise AssertionError(f"no {needle!r} in:\n{self.text}")
            if select.select([self.fd], [], [], 0.1)[0]:
                try:
                    self.text += os.read(self.fd, 4096).decode(errors="replace")
                except OSError:
                    raise AssertionError(f"ended before {needle!r}:\n{self.text}")
        before, _, self.text = self.text.partition(needle)
        return before

    def send(self, keys):
        os.write(self.fd, keys.encode())

    def close(self, hang_up=True):
        if self.status is not None:
            return
        if hang_up:
            os.close(self.fd)
        end = time.monotonic() + 5
        while time.monotonic() < end:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
            if pid:
                self.status = status
                if not hang_up:
                    os.close(self.fd)
                return
            time.sleep(0.05)
        os.kill(self.pid, signal.SIGKILL)
        os.waitpid(self.pid, 0)


def alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        return False


@unittest.skipUnless(sys.platform.startswith("linux"), "needs a Linux terminal")
class TerminalStopTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.bin = Path(tmp.name) / "bin"
        self.bin.mkdir()
        for name in ("whois", "dig", "curl", "nmap", "torsocks", "ssh"):
            self.tool(name, "exit 0")
        self.env = {**os.environ, "HOME": tmp.name, "TERM": "dumb",
                    "PATH": f"{self.bin}:{os.environ['PATH']}"}

    def tool(self, name, body):
        path = self.bin / name
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)

    def start(self, cwd=ROOT):
        term = Terminal(["-B", "-m", "modlscript"], self.env, cwd)
        self.addCleanup(term.close)
        term.expect("DISCLAIMER")
        term.expect("q       stop a running command")
        term.expect("Ctrl+C  close modlscript")
        term.expect("exit    type this to leave SSH")
        term.expect("0. Quit")
        return term

    def whois(self, body="echo READY $$; exec sleep 60"):
        self.tool("whois", body)
        term = self.start()
        term.send("4\n")
        term.expect("0. Back")
        term.send("1\n")
        term.expect("Domain or host: ")
        term.send("example.test\n")
        term.expect("+ whois example.test   (press q to stop)")
        term.expect("READY ")
        return term, int(term.expect("\r\n"))

    def quit_normally(self, term):
        term.send("0\n")
        term.expect("0. Quit")
        term.send("0\n")
        term.expect("Bye.")

    def assert_closed(self, term):
        term.expect("Interrupted.")
        self.assertNotIn("0. ", term.text)
        term.close(hang_up=False)
        self.assertEqual(os.waitstatus_to_exitcode(term.status), 130)

    def test_q_returns_to_the_menu(self):
        term, pid = self.whois()
        term.send("q")
        term.expect("[stopped whois]")
        term.expect("0. Back")
        self.assertFalse(alive(pid))
        self.quit_normally(term)

    def test_ctrl_c_closes_during_a_command(self):
        term, pid = self.whois()
        term.send("\x03")
        self.assert_closed(term)
        self.assertFalse(alive(pid))

    def test_ctrl_c_closes_from_menus_and_prompts(self):
        for keys in ([], ["4\n"], ["4\n", "1\n"]):
            with self.subTest(keys=keys):
                term = self.start()
                term.expect("> ")
                for key in keys:
                    term.send(key)
                    term.expect("host: " if key == "1\n" else "> ")
                # The prompt appears just before Python starts reading. A Ctrl+C in
                # that instant waits for the next key, so press it like a person.
                time.sleep(0.3)
                term.send("\x03")
                self.assert_closed(term)

    def test_hint_shows_for_a_slow_command_and_other_keys_do_nothing(self):
        term, pid = self.whois()
        term.send("x\n")
        term.expect("[still running: press q to stop")
        self.assertTrue(alive(pid))
        term.send("q")
        term.expect("0. Back")
        self.quit_normally(term)

    def test_command_that_ignores_ctrl_c_is_still_stopped(self):
        term, pid = self.whois("trap '' INT; echo READY $$; while :; do sleep 0.1; done")
        term.send("q")
        term.expect("[stopped whois]")
        self.assertFalse(alive(pid))

    def test_command_reading_the_terminal_cannot_take_the_q(self):
        term, _ = self.whois("echo READY $$; cat /dev/tty; exec sleep 60")
        term.send("q")
        term.expect("[stopped whois]")

    def test_arrow_keys_edit_and_recall(self):
        self.env["TERM"] = "xterm"
        term = self.start()
        term.send("4\n")
        term.expect("0. Back")
        term.send("1\n")
        term.expect("host: ")
        # Left once, then type: the cursor moved instead of printing ^[[D.
        term.send("example.tt\x1b[D" + "es\n")
        term.expect("+ whois example.test ")
        term.expect("0. Back")
        term.expect("> ")
        term.send("\x1b[A\n")  # the last choice in this menu
        term.expect("host: ")
        term.send("\x1b[A\x1b[D\x1b[D\x1b[D\x1b[Dbest.\n")
        term.expect("+ whois example.best.test ")
        term.expect("0. Back")
        term.expect("> ")
        term.send("1\n")
        term.expect("host: ")
        term.send("\x1b[A\x1b[A\x1b[A\x1b[B\n")
        term.expect("+ whois example.best.test ")
        term.expect("0. Back")
        self.quit_normally(term)

    def test_nmap_gets_every_key_except_q(self):
        # Like nmap: read single keys from /dev/tty, print to stdout.
        self.tool("nmap", """stty -icanon -echo </dev/tty; echo READY $$
while k=$(dd bs=1 count=1 2>/dev/null </dev/tty); do echo "key<$k>"; done""")
        for last in ("q", "\x03"):
            with self.subTest(last=last):
                term = self.start()
                term.send("3\n")
                term.expect("0. Back")
                term.send("1\n")
                term.expect("host): ")
                term.send("127.0.0.1\n")
                term.expect("space to show progress)")
                term.expect("READY ")
                pid = int(term.expect("\r\n"))
                # Arrows, F2 and a split arrow must not reach nmap as D, O or Q.
                term.send("\x1b[D\x1b[A\x1bOQ\x1b[1;5D\x1b")
                time.sleep(0.2)
                term.send("[D")
                for key in " v":
                    term.send(key)
                    self.assertNotIn("key<", term.expect(f"key<{key}>"))
                term.send(last)
                if last == "q":
                    term.expect("[stopped nmap]")
                    self.assertNotIn("key<", term.text)
                    term.expect("0. Back")
                    self.quit_normally(term)
                else:
                    self.assert_closed(term)
                self.assertFalse(alive(pid))

    def test_a_session_writes_no_files(self):
        home = self.bin.parent
        shutil.copytree(Path(ROOT) / "modlscript", home / "modlscript",
                        ignore=shutil.ignore_patterns("__pycache__"))
        before = sorted(home.rglob("*"))
        term = self.start(cwd=home)
        term.send("4\n")
        term.expect("0. Back")
        term.send("1\n")
        term.expect("host: ")
        term.send("example.test\n")
        term.expect("0. Back")
        self.quit_normally(term)
        term.close(hang_up=False)
        self.assertEqual(sorted(home.rglob("*")), before)

    def test_closing_the_terminal_stops_the_command(self):
        term, pid = self.whois()
        os.kill(term.pid, signal.SIGHUP)
        for _ in range(50):
            if not alive(pid):
                break
            time.sleep(0.1)
        self.assertFalse(alive(pid))

    def tor_action(self, number):
        term = self.start()
        term.send("5\n")
        term.expect("0. Back")
        term.send("5\n")
        term.expect("SSH to a host")
        term.expect("0. Back")
        term.send(f"{number}\n")
        return term

    def test_tor_ssh_keeps_the_keyboard(self):
        self.tool("torsocks", "echo READY; read a; echo got:$a; exec sleep 60")
        term = self.tor_action(5)
        term.expect("user@example.com): ")
        term.send("me@example.test\n")
        term.expect("type exit and press Enter, NOT Ctrl+C")
        term.expect("+ torsocks ssh me@example.test   (q is off")
        term.expect("READY")
        term.send("quick\n")
        term.expect("got:quick")
        term.send("\x03")
        self.assert_closed(term)

    def test_q_stops_a_tor_action_without_asking_about_typing(self):
        self.tool("torsocks", "echo READY; exec sleep 60")
        term = self.tor_action(1)
        self.assertNotIn("[y/N]", term.expect("READY"))
        term.send("q")
        term.expect("[stopped torsocks]")
        term.expect("0. Back")
        term.send("0\n")
        term.expect("0. Back")
        self.quit_normally(term)

    def test_nmap_keys_work_through_tor(self):
        self.tool("torsocks", 'exec "$@"')
        self.tool("nmap", """stty -icanon -echo </dev/tty; echo READY
while k=$(dd bs=1 count=1 2>/dev/null </dev/tty); do echo "key<$k>"; done""")
        term = self.tor_action(4)
        term.expect("host): ")
        term.send("example.test\n")
        term.expect("WARNING")
        term.expect("[y/N] ")
        term.send("y\n")
        term.expect("space to show progress)")
        term.expect("READY")
        term.send(" ")
        term.expect("key< >")
        term.send("q")
        term.expect("[stopped torsocks]")

    def test_q_stops_the_public_ip_check(self):
        self.tool("curl", "echo READY; exec sleep 60")
        term = self.start()
        term.send("5\n")
        term.expect("0. Back")
        term.send("1\n")
        term.expect("READY")
        term.send("q")
        term.expect("[stopped curl]")
        # The second service is not tried after a stop.
        self.assertNotIn("+ curl", term.expect("0. Back"))
        self.quit_normally(term)


class StopSequenceTests(unittest.TestCase):
    def _run(self, module, answers, stop_on, ctrl_c=False):
        argvs, it = [], iter(answers)

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                argvs.append(list(argv))
                if ctrl_c and stop_on in argv:
                    raise KeyboardInterrupt
                return Result(argv=list(argv), returncode=0, stopped=stop_on in argv)

        ctx = Context(runner=FakeRunner(),
                      ui=UI(input_fn=lambda _: next(it), output_fn=lambda *a: None),
                      which=lambda b: "/usr/bin/" + b, is_root=True)
        if ctrl_c:
            with self.assertRaises(KeyboardInterrupt):
                module.run(ctx)
        else:
            module.run(ctx)
        return argvs

    def test_interface_comes_back_up(self):
        from modlscript.modules.interfaces import InterfacesModule
        from modlscript.modules.macaddr import MacModule
        up = ["ip", "link", "set", "dev", "wlan0", "up"]
        for module, answers, change in (
            (MacModule(), ["2", "wlan0", "0"], "address"),
            (InterfacesModule(), ["5", "wlan0", "n", "0"], "monitor"),
        ):
            for stop_on in ("down", change):
                for ctrl_c in (False, True):
                    with self.subTest(module=module.key, stop_on=stop_on, ctrl_c=ctrl_c):
                        argvs = self._run(module, answers, stop_on, ctrl_c)
                        self.assertIn(up, argvs)
                        self.assertEqual(any(change in a for a in argvs), stop_on == change)

    def test_stopping_one_dns_query_skips_the_rest(self):
        from modlscript.modules.recon_web import WebReconModule
        argvs = self._run(WebReconModule(), ["2", "example.test", "0"], "AAAA")
        self.assertEqual([a[-1] for a in argvs], ["A", "AAAA"])


class RunnerOptionTests(unittest.TestCase):
    def test_capture(self):
        self.assertEqual(CommandRunner().run(["echo", "hi"], capture=True).stdout, "hi\n")


if __name__ == "__main__":
    unittest.main()

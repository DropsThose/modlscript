"""Unit tests for the pieces that don't need root or a wireless card:
command building, MAC generation, iw parsing, deps,
and a scripted walk through the menu.
"""

import contextlib
import io
import os
import random
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from modlscript.core import deps, netutil
from modlscript.core.runner import CommandRunner, Result
from modlscript.core.ui import UI
from modlscript.modules.base import Context
from modlscript.registry import build_modules


class RecordingRunner(CommandRunner):
    """A dry run that remembers what it was asked to do."""

    def __init__(self):
        super().__init__(dry_run=True)
        self.argvs = []

    def run(self, argv, **kwargs):
        self.argvs.append(list(argv))
        return super().run(argv, **kwargs)


class RunnerTests(unittest.TestCase):
    def test_dry_run_skips(self):
        r = CommandRunner(dry_run=True)
        res = r.run(["ip", "link", "set", "dev", "wlan0", "up"])
        self.assertTrue(res.skipped)
        self.assertIsNone(res.returncode)
        self.assertEqual(res.argv, ["ip", "link", "set", "dev", "wlan0", "up"])

    def test_real_run_true(self):
        r = CommandRunner()
        res = r.run(["true"])
        self.assertTrue(res.ok)
        self.assertEqual(res.returncode, 0)

    def test_missing_binary_is_127(self):
        r = CommandRunner()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            res = r.run(["modlscript-no-such-binary-xyz"])
        self.assertEqual(res.returncode, 127)
        self.assertIn("command not found", out.getvalue())

    def test_empty_command_rejected(self):
        with self.assertRaises(ValueError):
            CommandRunner().run([])


class MacTests(unittest.TestCase):
    def test_random_mac_is_valid_local_unicast(self):
        mac = netutil.random_mac(random.Random(1))
        self.assertTrue(netutil.is_valid_mac(mac))
        self.assertTrue(netutil.is_locally_administered(mac))
        first = int(mac.split(":")[0], 16)
        self.assertEqual(first & 0x01, 0)  # unicast
        self.assertEqual(first & 0x02, 0x02)  # locally administered

    def test_random_mac_deterministic_with_seed(self):
        a = netutil.random_mac(random.Random(42))
        b = netutil.random_mac(random.Random(42))
        self.assertEqual(a, b)

    def test_invalid_macs(self):
        for bad in ("", "zz:zz:zz:zz:zz:zz", "00:11:22:33:44", "001122334455"):
            self.assertFalse(netutil.is_valid_mac(bad))


class IwParseTests(unittest.TestCase):
    SAMPLE = """phy#0
\tInterface wlan0
\t\tifindex 3
\t\taddr 00:11:22:33:44:55
\t\ttype managed
\tInterface wlan1mon
\t\taddr aa:bb:cc:dd:ee:ff
\t\ttype monitor
"""

    def test_parse(self):
        ifaces = netutil.parse_iw_dev(self.SAMPLE)
        self.assertEqual(len(ifaces), 2)
        self.assertEqual(ifaces[0]["interface"], "wlan0")
        self.assertEqual(ifaces[0]["type"], "managed")
        self.assertEqual(ifaces[0]["addr"], "00:11:22:33:44:55")
        self.assertEqual(ifaces[1]["interface"], "wlan1mon")
        self.assertEqual(ifaces[1]["type"], "monitor")

    def test_parse_empty(self):
        self.assertEqual(netutil.parse_iw_dev(""), [])


class DepsTests(unittest.TestCase):
    def test_check_and_missing(self):
        present = {"ip", "nmap"}
        which = lambda b: ("/usr/bin/" + b) if b in present else None  # noqa: E731
        status = deps.check(["ip", "nmap", "iw"], which=which)
        self.assertTrue(status["ip"])
        self.assertIsNone(status["iw"])
        self.assertEqual(deps.missing(["ip", "nmap", "iw"], which=which), ["iw"])

    def test_install_hint_names_package(self):
        self.assertIn("apt install iw", deps.install_hint("iw"))


class MenuSmokeTests(unittest.TestCase):
    def test_main_menu_quit_and_module_back(self):
        # Script: open module 1, immediately go back (0), then quit (0).
        answers = iter(["1", "0", "0"])
        out = []
        ui = UI(input_fn=lambda _: next(answers), output_fn=lambda *a: out.append(" ".join(map(str, a))))
        ctx = Context(runner=CommandRunner(dry_run=True), ui=ui,
                      which=lambda b: "/usr/bin/" + b)
        from modlscript.__main__ import main_menu
        main_menu(ctx, build_modules())
        self.assertTrue(any("modlscript" in line for line in out))


class ModuleCommandTests(unittest.TestCase):
    """Drive modules with a dry-run runner + faked tool presence and assert the
    exact argument lists they build."""

    def _ctx(self, answers):
        it = iter(answers)
        runner = RecordingRunner()
        ui = UI(input_fn=lambda _: next(it), output_fn=lambda *a: None)
        return Context(runner=runner, ui=ui,
                       which=lambda b: "/usr/bin/" + b, is_root=True), runner

    def test_network_recon_builds_nmap(self):
        from modlscript.modules.recon_network import NetworkReconModule
        ctx, runner = self._ctx(["1", "192.168.1.0/24", "0"])
        NetworkReconModule().run(ctx)
        argvs = runner.argvs
        self.assertIn(["nmap", "-sn", "192.168.1.0/24"], argvs)

    def test_web_recon_builds_whois(self):
        from modlscript.modules.recon_web import WebReconModule
        ctx, runner = self._ctx(["1", "example.test", "0"])
        WebReconModule().run(ctx)
        argvs = runner.argvs
        self.assertIn(["whois", "example.test"], argvs)

    def test_interface_monitor_mode_sequence(self):
        from modlscript.modules.interfaces import InterfacesModule
        # enable monitor (5) -> manual iface wlan0 -> confirm stop NM (yes) -> back (0)
        ctx, runner = self._ctx(["5", "wlan0", "y", "0"])
        InterfacesModule().run(ctx)
        argvs = runner.argvs
        self.assertIn(["systemctl", "stop", "NetworkManager"], argvs)
        self.assertIn(["ip", "link", "set", "dev", "wlan0", "down"], argvs)
        self.assertIn(["iw", "dev", "wlan0", "set", "type", "monitor"], argvs)
        self.assertIn(["ip", "link", "set", "dev", "wlan0", "up"], argvs)

    def test_mac_random_sets_valid_local_mac(self):
        from modlscript.modules.macaddr import MacModule
        ctx, runner = self._ctx(["2", "wlan0", "0"])
        MacModule().run(ctx)
        addr_cmds = [a for a in runner.argvs
                     if a[:5] == ["ip", "link", "set", "dev", "wlan0"] and "address" in a]
        self.assertTrue(addr_cmds, "expected an 'ip link set ... address' command")
        mac = addr_cmds[0][-1]
        self.assertTrue(netutil.is_valid_mac(mac))
        self.assertTrue(netutil.is_locally_administered(mac))


class TargetTests(unittest.TestCase):
    def test_host_and_url(self):
        for text, host, url in (
            ("example.com", "example.com", "https://example.com"),
            ("https://example.com/", "example.com", "https://example.com"),
            ("http://example.com:8080/a?b=c#d", "example.com", "http://example.com:8080"),
            ("example.com/page", "example.com", "https://example.com"),
            ("example.com:8443", "example.com", "https://example.com:8443"),
            ("HTTPS://user:pw@Example.com/x", "example.com", "https://example.com"),
            ("ftp://example.com", "example.com", "https://example.com"),
            ("192.168.1.0/24", "192.168.1.0/24", "https://192.168.1.0/24"),
            ("192.168.1.1-50", "192.168.1.1-50", "https://192.168.1.1-50"),
            ("2001:db8::1", "2001:db8::1", "https://[2001:db8::1]"),
            ("http://[2001:db8::1]:81/", "2001:db8::1", "http://[2001:db8::1]:81"),
        ):
            with self.subTest(text=text):
                target = netutil.parse_target(text)
                self.assertEqual((target.host, target.url), (host, url))

    def test_nmap_host_networks(self):
        self.assertEqual(netutil.parse_target("example.com/24").host, "example.com")
        self.assertEqual(netutil.parse_target("example.com/24", host_networks=True).host,
                         "example.com/24")

    def test_unusable(self):
        for text in ("https://", "/etc", "https://-oN/x", "+short", "ssh://-oX=1@host",
                     "https:example.com", "host:port", "http://[bad"):
            with self.subTest(text=text):
                self.assertIsNone(netutil.parse_target(text))


class PromptTests(unittest.TestCase):
    def _run(self, key, answers, tools=None, fail=()):
        it, argvs, said = iter(answers), [], []

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                argvs.append((argv, kwargs.get("interactive", False)))
                return Result(argv=list(argv), returncode=int(argv[-1] in fail))

        ctx = Context(runner=FakeRunner(),
                      ui=UI(input_fn=lambda _: next(it), output_fn=said.append),
                      which=lambda b: "/usr/bin/" + b if tools is None or b in tools else None,
                      is_root=True)
        {m.key: m for m in build_modules()}[key].run(ctx)
        self.assertIsNone(next(it, None), "not every answer was used")
        return argvs, "\n".join(said)

    def test_pasted_address_is_trimmed_and_shown(self):
        argvs, said = self._run("recon_web", ["1", "https://example.com/page", "0"])
        self.assertEqual(argvs, [(["whois", "example.com"], False)])
        self.assertIn("Using example.com", said)

    def test_headers_keep_scheme_and_port(self):
        argvs, _ = self._run("recon_web", ["3", "http://example.com:8080/x", "0"])
        self.assertEqual(argvs[0][0][-1], "http://example.com:8080")

    def test_leading_dash_is_refused_everywhere(self):
        for key, answers in (("recon_net", ["1", " -oN", "0"]),
                             ("recon_web", ["1", "-h", "0"]),
                             ("mac", ["4", "-x", "0"]),
                             ("anon", ["5", "2", "-x", "3", "-x", "4", "-x", "5", "-x", "0", "0"])):
            with self.subTest(key=key):
                argvs, said = self._run(key, answers)
                self.assertEqual(argvs, [])
                self.assertIn("starts with a dash", said)

    def test_tor_actions(self):
        argvs, said = self._run("anon", [
            "5", "1", "2", "https://example.com/x", "3", "example.com",
            "4", "example.com", "y", "4", "example.com", "n",
            "5", "me@example.com:2222", "0", "0"])
        self.assertEqual([a[:2] for a, _ in argvs], [
            ["torsocks", t] for t in ("curl", "curl", "whois", "nmap", "ssh")])
        self.assertEqual(argvs[3][0][2:], ["-sT", "-Pn", "-n", "-F", "example.com"])
        self.assertEqual(argvs[4][0][2:], ["-p", "2222", "me@example.com"])
        self.assertEqual([i for _, i in argvs], [False] * 4 + [True])
        self.assertIn("real IP address", said)

    def test_tor_missing_tool_names_its_package(self):
        argvs, said = self._run("anon", ["5", "5", "0", "0"], tools=("torsocks",))
        self.assertEqual(argvs, [])
        self.assertIn("apt install openssh-client", said)

    def test_public_ip_tries_the_second_service(self):
        from modlscript.modules.anon import IP_SERVICES
        argvs, said = self._run("anon", ["1", "0"], fail=IP_SERVICES[:1])
        self.assertEqual([a[-1] for a, _ in argvs], list(IP_SERVICES))
        self.assertNotIn("Could not", said)


class MissingToolTests(unittest.TestCase):
    def _run(self, key, answers, tools, is_root=True):
        it, said, runner = iter(answers), [], RecordingRunner()
        runner.dry_run = is_root  # a dry run would allow options that need sudo
        ctx = Context(runner=runner, ui=UI(input_fn=lambda _: next(it), output_fn=said.append),
                      which=lambda b: "/usr/bin/" + b if b in tools else None, is_root=is_root)
        {m.key: m for m in build_modules()}[key].run(ctx)
        self.assertIsNone(next(it, None), "not every answer was used")
        return runner.argvs, said

    def test_only_the_options_that_need_it_are_blocked(self):
        argvs, said = self._run("recon_web", ["1", "3", "example.com", "0"],
                                ("dig", "curl", "nmap"))
        self.assertEqual(argvs, [["curl", "-sSI", "-L", "https://example.com"]])
        self.assertIn("  1. WHOIS registration  (not installed)", said)
        self.assertEqual(sum("(not installed)" in line for line in said), 3)  # once per menu
        hint = [line for line in said if line.startswith("Missing required tools:")]
        self.assertEqual(len(hint), 1)
        self.assertIn("sudo apt install whois", hint[0])

    def test_every_module_opens_and_goes_back_with_nothing_installed(self):
        for module, options in (("interfaces", 6), ("mac", 4), ("recon_net", 4),
                                ("recon_web", 4), ("anon", 4)):
            with self.subTest(module=module):
                answers = [str(n) for n in range(1, options + 1)] + ["0"]
                argvs, said = self._run(module, answers, ())
                self.assertEqual(argvs, [])
                self.assertEqual(sum("Missing required tools:" in s for s in said), options)

    def test_tor_actions_name_every_missing_tool(self):
        argvs, said = self._run("anon", ["5", "5", "0", "0"], ())
        self.assertEqual(argvs, [])
        self.assertTrue(any("torsocks" in s and "openssh-client" in s for s in said))

    def test_both_marks_are_shown(self):
        argvs, said = self._run("mac", ["4", "2", "0"], ("ip",), is_root=False)
        self.assertEqual(argvs, [])
        self.assertIn("  4. Reset to permanent MAC  (not installed)  (needs sudo)", said)
        self.assertTrue(any("apt install ethtool" in s for s in said))
        self.assertTrue(any("needs sudo, so nothing was run" in s for s in said))

    def test_tool_installed_meanwhile_is_noticed(self):
        answers, tools, said = iter(["1", "1", "192.0.2.1", "0"]), [], []

        def say(text):
            said.append(text)
            if text.startswith("Missing"):
                tools.append("nmap")  # installed after reading the hint

        runner = RecordingRunner()
        ctx = Context(runner=runner, ui=UI(input_fn=lambda _: next(answers), output_fn=say),
                      which=lambda b: b if b in tools else None, is_root=True)
        {m.key: m for m in build_modules()}["recon_net"].run(ctx)
        self.assertEqual(runner.argvs, [["nmap", "-sn", "192.0.2.1"]])


class LastTargetTests(unittest.TestCase):
    def _run(self, steps):
        """steps: (module, answers). Returns the commands run, the prompts and the context."""
        replies, prompts, runner = [], [], RecordingRunner()

        def reply(prompt):
            prompts.append(prompt)
            answer = replies.pop(0)
            if answer is None:
                raise EOFError
            return answer

        ctx = Context(runner=runner, ui=UI(input_fn=reply, output_fn=lambda *_: None),
                      which=lambda b: "/usr/bin/" + b, is_root=True)
        modules = {m.key: m for m in build_modules()}
        for key, answers in steps:
            replies[:] = answers
            modules[key].run(ctx)
            self.assertEqual(replies, [], "not every answer was used")
        return runner.argvs, [p for p in prompts if p != "> "], ctx

    def test_enter_reuses_it_in_every_target_menu(self):
        argvs, prompts, _ = self._run([
            ("recon_net", ["2", "192.0.2.10", "3", "", "0"]),
            ("recon_web", ["1", "", "0"])])
        self.assertEqual([a[-1] for a in argvs], ["192.0.2.10"] * 3)
        self.assertEqual(prompts[:3], ["Target (IP, CIDR, or host), f for flags: ",
                                       "Target (IP, CIDR, or host) [192.0.2.10], f for flags: ",
                                       "Domain or host [192.0.2.10], f for flags: "])

    def test_tor_keeps_its_own(self):
        argvs, prompts, ctx = self._run([
            ("recon_net", ["1", "192.0.2.1", "0"]),
            ("anon", ["5", "4", "192.0.2.9", "y", "2", "", "3", "", "0", "0"]),
            ("recon_web", ["1", "", "0"])])
        self.assertEqual([a[-1] for a in argvs], ["192.0.2.1", "192.0.2.9", "https://192.0.2.9",
                                                  "192.0.2.9", "192.0.2.1"])
        # Neither as the default nor with the up arrow, in both directions.
        self.assertNotIn("[", prompts[1])
        self.assertIn("[192.0.2.1]", prompts[-1])
        self.assertEqual(ctx.ui.history["target"], ["192.0.2.1"])
        self.assertEqual(ctx.ui.history["tor target"], ["192.0.2.9"])

    def test_typing_replaces_it(self):
        argvs, prompts, _ = self._run([
            ("recon_net", ["1", "192.0.2.1", "1", "192.0.2.2", "1", "", "0"])])
        self.assertEqual([a[-1] for a in argvs], ["192.0.2.1", "192.0.2.2", "192.0.2.2"])

    def test_zero_and_closed_input_go_back_without_running(self):
        for answer in ("0", " 0 ", None):
            with self.subTest(answer=answer):
                argvs, _, ctx = self._run([("recon_net", ["1", "192.0.2.1", "1", answer, "0"])])
                self.assertEqual(len(argvs), 1)
                self.assertEqual(ctx.last_target, "192.0.2.1")
                self.assertEqual(ctx.ui.history["target"], ["192.0.2.1"])

    def test_zero_goes_back_before_there_is_one(self):
        argvs, _, ctx = self._run([("recon_net", ["1", "0", "0"])])
        self.assertEqual((argvs, ctx.last_target), ([], ""))

    def test_zero_goes_back_from_ssh_and_interface_prompts(self):
        for key, answers in (("anon", ["5", "5", "0", "0", "0"]), ("mac", ["1", "0", "0"]),
                             ("mac", ["2", "0", "0"])):
            argvs, _, ctx = self._run([(key, answers)])
            self.assertEqual(argvs, [])
            self.assertNotIn(["0"], [ctx.ui.history.get("login"), ctx.ui.history.get("interface")])

    def test_refused_answer_does_not_replace_it(self):
        _, _, ctx = self._run([
            ("recon_web", ["1", "example.com", "1", "-h", "1", "https://", "0"])])
        self.assertEqual(ctx.last_target, "example.com")

    def test_keeps_only_what_matters_of_a_web_address(self):
        for typed, kept in (("https://example.com/page", "example.com"),
                            ("http://example.com:8080/x", "http://example.com:8080"),
                            ("me@example.com", "example.com"),
                            ("2001:db8::1", "2001:db8::1")):
            with self.subTest(typed=typed):
                argvs, _, ctx = self._run([("recon_web", ["3", typed, "3", "", "0"])])
                self.assertEqual(ctx.last_target, kept)
                self.assertEqual(argvs[0], argvs[1])

    def test_ssh_neither_offers_nor_replaces_it(self):
        argvs, prompts, ctx = self._run([
            ("recon_net", ["1", "192.0.2.1", "0"]),
            ("anon", ["5", "5", "me@example.com", "5", "", "0", "0"])])
        self.assertEqual(len(argvs), 2)
        self.assertEqual(prompts[1:], ["SSH to (e.g. user@example.com), f for flags: "] * 2)
        self.assertEqual(ctx.last_target, "192.0.2.1")


class MacResetTests(unittest.TestCase):
    PERMANENT = "00:00:5e:00:53:01"  # from the range reserved for examples

    def _reset(self, stdout="", returncode=0, stderr="", current="02:00:00:00:00:01",
               tools=("ip", "ethtool"), dry_run=False):
        from modlscript.modules.macaddr import MacModule
        answers, argvs, said = iter(["4", "ens33", "0"]), [], []

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                argvs.append(list(argv))
                if self.dry_run:
                    return super().run(argv, **kwargs)
                res = Result(argv=list(argv), returncode=0)
                if argv[0] == "ethtool":
                    res.returncode, res.stdout, res.stderr = returncode, stdout, stderr
                return res

        ctx = Context(
            runner=FakeRunner(dry_run=dry_run),
            ui=UI(input_fn=lambda _: next(answers),
                  output_fn=lambda *a: said.append(" ".join(map(str, a)))),
            which=lambda b: "/usr/bin/" + b if b in tools else None,
            is_root=True)
        with mock.patch.object(netutil, "read_sys_mac", return_value=current):
            MacModule().run(ctx)
        changes = [a for a in argvs if "set" in a]
        return changes, "\n".join(said)

    def test_sets_address_reported_by_ethtool(self):
        changes, _ = self._reset(f"Permanent address: {self.PERMANENT}\n")
        prefix = ["ip", "link", "set", "dev", "ens33"]
        self.assertEqual(changes, [prefix + ["down"],
                                   prefix + ["address", self.PERMANENT],
                                   prefix + ["up"]])

    def test_no_usable_address_changes_nothing(self):
        for value in ("not set", "00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", ""):
            with self.subTest(value=value):
                changes, said = self._reset(f"Permanent address: {value}\n")
                self.assertEqual(changes, [])
                self.assertIn("does not report a permanent MAC", said)

    def test_ethtool_failure_changes_nothing(self):
        changes, said = self._reset(returncode=1, stderr="No such device\n")
        self.assertEqual(changes, [])
        self.assertIn("No such device", said)

    def test_already_permanent_changes_nothing(self):
        changes, said = self._reset(f"Permanent address: {self.PERMANENT}\n",
                                    current=self.PERMANENT)
        self.assertEqual(changes, [])
        self.assertIn("already using", said)

    def test_no_reader_names_ethtool(self):
        changes, said = self._reset(tools=("ip",))
        self.assertEqual(changes, [])
        self.assertIn("apt install ethtool", said)

    def test_dry_run_changes_nothing(self):
        changes, said = self._reset(dry_run=True)
        self.assertEqual(changes, [])
        self.assertIn("Dry run", said)


class SudoTests(unittest.TestCase):
    def _run(self, key, answers, is_root, dry_run=False):
        it, argvs, said = iter(answers), [], []

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                argvs.append(list(argv))
                return Result(argv=list(argv), returncode=0)

        ctx = Context(runner=FakeRunner(dry_run=dry_run),
                      ui=UI(input_fn=lambda _: next(it), output_fn=said.append),
                      which=lambda b: "/usr/bin/" + b, is_root=is_root)
        {m.key: m for m in build_modules()}[key].run(ctx)
        self.assertIsNone(next(it, None), "not every answer was used")
        return argvs, "\n".join(said)

    def test_without_root_changes_are_marked_and_refused(self):
        for key, locked in (("interfaces", "3456"), ("mac", "234")):
            with self.subTest(key=key):
                argvs, said = self._run(key, [*locked, "0"], is_root=False)
                self.assertEqual(argvs, [])
                self.assertEqual(said.count("needs sudo, so nothing was run"), len(locked))
                marked = {line.split(".")[0].strip() for line in said.splitlines()
                          if line.endswith("(needs sudo)")}
                self.assertEqual(marked, set(locked))

    def test_without_root_reading_still_works(self):
        argvs, _ = self._run("mac", ["1", "lo", "0"], is_root=False)
        self.assertEqual(argvs, [["ip", "-brief", "link", "show", "dev", "lo"]])

    def test_root_and_dry_run_can_choose_everything(self):
        for is_root, dry_run in ((True, False), (False, True)):
            with self.subTest(is_root=is_root):
                argvs, said = self._run("interfaces", ["3", "wlan0", "0"], is_root, dry_run)
                self.assertIn(["ip", "link", "set", "dev", "wlan0", "up"], argvs)
                self.assertEqual("(needs sudo)" in said, not is_root)

    def test_launch_line(self):
        from modlscript.core.banner import sudo_status
        self.assertIn("with sudo", sudo_status(True))
        self.assertIn("without sudo", sudo_status(False))


class PreviewTests(unittest.TestCase):
    """Each option shows its commands before asking anything, and runs those."""

    PERMANENT = "00:00:5e:00:53:01"
    FILL = {"<interface>": "wlan0", "<domain>": "example.com", "<target>": "10.0.0.0/24",
            "<MAC>": "02:00:00:00:00:05", "<permanent MAC>": PERMANENT,
            "<user>": "me", "<host>": "example.com"}
    TARGET, DOMAIN = FILL["<target>"], FILL["<domain>"]
    # Module, menu choices up to the option, the answers it asks for.
    CASES = [
        ("interfaces", "1", []), ("interfaces", "2", ["1"]), ("interfaces", "3", ["1"]),
        ("interfaces", "4", ["1"]), ("interfaces", "5", ["1", "y"]),
        ("interfaces", "6", ["1", "y"]),
        ("mac", "1", ["wlan0"]), ("mac", "2", ["wlan0"]),
        ("mac", "3", ["wlan0", FILL["<MAC>"]]), ("mac", "4", ["wlan0"]),
        ("recon_net", "1", [TARGET]), ("recon_net", "2", [TARGET]),
        ("recon_net", "3", [TARGET]), ("recon_net", "4", [TARGET]),
        ("recon_web", "1", [DOMAIN]), ("recon_web", "2", [DOMAIN]),
        ("recon_web", "3", [DOMAIN]), ("recon_web", "4", [DOMAIN]),
        ("anon", "1", []), ("anon", "2", []), ("anon", "3", []), ("anon", "4", []),
        ("anon", "51", []), ("anon", "52", [DOMAIN]), ("anon", "53", [DOMAIN]),
        ("anon", "54", [TARGET, "y"]), ("anon", "55", ["me@" + DOMAIN]),
    ]

    def _run(self, key, choices, answers):
        """Returns what happened in order: ("say" | "ask" | "run", text)."""
        events = []
        replies = iter([*choices, *answers, *"0" * len(choices)])
        permanent = self.PERMANENT

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                res = Result(argv=list(argv), returncode=int("api.ipify" in argv[-1]))
                if argv == ["iw", "dev"]:
                    res.stdout = "Interface wlan0"
                elif argv[0] == "ethtool":
                    res.stdout = f"Permanent address: {permanent}"
                events.append(("run", res.display()))
                return res

        def reply(prompt):
            events.append(("ask", prompt))
            return next(replies)

        ctx = Context(runner=FakeRunner(),
                      ui=UI(input_fn=reply, output_fn=lambda text: events.append(("say", text))),
                      which=lambda b: "/usr/bin/" + b, is_root=True)
        with mock.patch.object(netutil, "read_sys_mac", return_value="02:00:00:00:00:01"):
            {m.key: m for m in build_modules()}[key].run(ctx)
        self.assertIsNone(next(replies, None), "not every answer was used")
        return events

    def test_every_option_is_covered(self):
        menus = {"interfaces": 6, "mac": 4, "recon_net": 4, "recon_web": 4, "anon": 9}
        self.assertEqual({m.key for m in build_modules()}, set(menus))
        for key, count in menus.items():
            self.assertEqual(sum(case[0] == key for case in self.CASES), count)

    def test_preview_comes_first_and_matches_what_runs(self):
        for key, choices, answers in self.CASES:
            with self.subTest(key=key, choices=choices):
                events = self._run(key, choices, answers)
                asked = [i for i, (kind, _) in enumerate(events) if kind == "ask"]
                kind, shown = events[asked[len(choices) - 1] + 1]
                self.assertEqual(kind, "say")
                self.assertRegex(shown, "^Commands?:")
                lines = shown.partition(":")[2].strip().split("\n")
                lines = [line.strip().partition("   (")[0] for line in lines]
                for placeholder, value in self.FILL.items():
                    lines = [line.replace(placeholder, value) for line in lines]
                self.assertEqual(lines, [text for kind, text in events if kind == "run"])

    def test_placeholder_is_readable(self):
        events = self._run("recon_web", "1", [self.DOMAIN])
        self.assertIn(("say", "Command: whois <domain>"), events)

    def test_empty_answer_goes_back_without_running(self):
        for key, choices in (("recon_web", "1"), ("recon_net", "1"), ("mac", "2"), ("anon", "54")):
            with self.subTest(key=key):
                self.assertNotIn("run", [kind for kind, _ in self._run(key, choices, [""])])


def all_flag_menus():
    """Every option's flag menu, by title."""
    ctx = Context(runner=RecordingRunner(), which=lambda b: "/usr/bin/" + b, is_root=True,
                  ui=UI(input_fn=mock.Mock(side_effect=EOFError), output_fn=lambda *a: None))
    for module in build_modules():
        module.run(ctx)
        if module.key == "anon":
            module._tor_menu(ctx)
    return ctx.flags


class FlagListTests(unittest.TestCase):
    def test_every_option_with_flags_has_a_menu(self):
        # 2 interface, 1 MAC, 4 network, 4 web, 4 Tor service and IP, 5 through Tor.
        self.assertEqual(len(all_flag_menus()), 20)

    def test_lists_are_consistent(self):
        for title, choice in all_flag_menus().items():
            names = [flag.name for flag in choice.flags]
            self.assertEqual(len(names), len(set(names)), title)
            for flag in choice.flags:
                with self.subTest(title=title, flag=flag.name):
                    self.assertTrue(flag.text and flag.detail)
                    self.assertNotIn(flag.name, flag.not_with)
                    self.assertLessEqual(set(flag.needs), set(names))
                    self.assertFalse(set(flag.needs) & set(flag.not_with))
            for name, value in choice.defaults.items():
                spec = choice.by_name[name].value
                self.assertEqual(spec.check(value) if spec else "", value)

    def test_flags_that_save_are_on_their_own_page_and_never_ticked_at_first(self):
        for title, choice in all_flag_menus().items():
            self.assertEqual(choice.files(), [])
            for flag in choice.flags:
                self.assertEqual(bool(flag.saves), flag.page == "save", flag.name)
            names = {flag.name for flag in choice.flags if flag.page != "save"}
            self.assertFalse(names & {"-oN", "-oX", "-oG", "-oA", "-J", "-c", "-E", "--trace"})

    def test_nothing_fakes_the_source(self):
        for title, choice in all_flag_menus().items():
            if "-sV" in choice.by_name or "-PE" in choice.by_name:
                self.assertFalse(set(choice.by_name) & {"-D", "-S", "-f", "-g", "--spoof-mac"})

    def test_tor_scan_stays_inside_tor(self):
        from modlscript.modules import anon
        choice = all_flag_menus()["Port scan (top 100 ports), through Tor"]
        allowed = {"-F", "-p", "-p-", "--top-ports", "-r", "--open", "--reason", "-v", "-T",
                   "--max-retries", "--host-timeout", "--min-rate", "--max-rate",
                   "--isolate", "--debug", "-oN", "-oX", "-oG", "-oA"}
        self.assertEqual({flag.name for flag in choice.flags}, allowed)
        for flag in choice.flags:
            choice.tick(flag.name, "1" if flag.value else "")
            argv = anon.nmap_command("192.0.2.1", choice)
            at = argv.index("nmap")
            self.assertEqual(argv[0], "torsocks")
            self.assertEqual(argv[at:at + 4], ["nmap", "-sT", "-Pn", "-n"])
            self.assertLessEqual(set(argv[1:at]), {"--isolate", "--debug"})

    def test_tor_ssh_offers_no_forwarding(self):
        choice = all_flag_menus()["SSH to a host, through Tor"]
        self.assertFalse({flag.name for flag in choice.flags}
                         & {"-A", "-D", "-J", "-L", "-R", "-W", "-X", "-Y", "-o", "-F", "-6"})

    def test_values(self):
        from modlscript.modules import flag_lists as lists
        for check, good, bad in (
            (lists.port_list, {"22, 80": "22,80", "1 - 1000": "1-1000"},
             ("", "0", "70000", "80-22", "22;80", "-", "22,", "U:53")),
            (lists.whole_number(0, 5), {"0": "0", "05": "5"}, ("6", "-1", "fast", "1.5", "²")),
            (lists.duration, {"30S": "30s", "5 m": "5m"}, ("30", "0s", "m")),
            (lists.host_list, {"10.0.0.1, 10.0.0.0/24": "10.0.0.1,10.0.0.0/24"}, ("", "a,,b", "a,-b")),
            (lists.dns_server, {"1.1.1.1": "1.1.1.1", "@dns.example": "dns.example"}, ("", "+x")),
            (lists.header, {"Accept: a": "Accept: a"}, ("@/etc/passwd", "nothing")),
            (lists.cookie, {"a=b; c=d": "a=b; c=d"}, ("/etc/passwd", "=b")),
            (lists.words, {"person, role": "person,role"}, ("a b", ",")),
            (lists.existing_file, {__file__: __file__}, ("/no/such/file", "/")),
        ):
            for typed, value in good.items():
                self.assertEqual(check(typed), value)
            for typed in bad:
                self.assertIsNone(check(typed), typed)


class PickerTests(unittest.TestCase):
    def _picker(self, title, sudo_locked=False, columns=80, rows=30):
        from modlscript.core.picker import Picker
        choice = all_flag_menus()[title]
        picker = Picker(title, choice, lambda: " ".join(["tool", *choice.args()]), None,
                        sudo_locked)
        picker.size = (columns, rows)
        return picker

    def _go(self, picker, name):
        names = [getattr(item, "name", item) for item in picker.items()]
        picker.at = names.index(name)

    def _space(self, picker, name):
        self._go(picker, name)
        self.assertFalse(picker.press("space"))

    def _text(self, picker):
        return "\n".join(picker.screen(*picker.size))

    def test_clashing_flag_is_replaced_both_ways(self):
        picker = self._picker("Quick scan (top ports)")
        self._space(picker, "-p-")
        self.assertEqual(picker.choice.args(), ["-T4", "-p-"])
        self.assertIn("-p- replaces -F.", self._text(picker))
        self._space(picker, "-F")
        self.assertEqual(picker.choice.args(), ["-T4", "-F"])

    def test_needed_flag_comes_along_and_goes_along(self):
        picker = self._picker("Quick scan (top ports)")
        picker.page = "more"
        self._space(picker, "--version-light")
        self.assertEqual(picker.choice.args(), ["-F", "-T4", "-sV", "--version-light"])
        self.assertIn("Also turned on -sV, for --version-light.", self._text(picker))
        picker.page = ""
        self._space(picker, "-sV")
        self.assertEqual(picker.choice.args(), ["-F", "-T4"])
        self.assertIn("Also turned off --version-light.", self._text(picker))

    def test_sudo_flags_are_marked_only_without_sudo(self):
        expected = {"-sS", "-sU", "-O", "--traceroute", "--osscan-guess"}
        for locked, columns in ((True, 80), (True, 60), (False, 80)):
            picker = self._picker("Quick scan (top ports)", sudo_locked=locked, columns=columns)
            marked = set()
            for picker.page in ("", "more"):
                for line in picker.screen(columns, 60):
                    if line.endswith("(needs sudo)"):
                        marked.add(line.split("]")[1].split()[0])
            self.assertEqual(marked, expected if locked else set())
        picker.page = ""
        self._space(picker, "-O")
        self.assertIn("-O", picker.choice.on)
        self.assertNotIn("sudo", self._text(picker))

    def test_sudo_flags_are_marked_and_refused(self):
        picker = self._picker("Quick scan (top ports)", sudo_locked=True)
        self._space(picker, "-O")
        self.assertNotIn("-O", picker.choice.on)
        self.assertIn("-O needs sudo.", self._text(picker))
        self.assertRegex(self._text(picker), r"-O .*\(needs sudo\)")
        picker.page = "more"
        self._space(picker, "--osscan-guess")
        self.assertEqual(picker.choice.args(), ["-F", "-T4"])

    def test_cancelled_value_leaves_everything_as_it_was(self):
        picker = self._picker("HTTP response headers")
        self._space(picker, "-L")
        picker.page = "more"
        with mock.patch.object(picker, "_ask", return_value=None):
            self._space(picker, "--max-redirs")
        self.assertEqual(picker.choice.args(), [])

    def test_reset_pages_and_leaving(self):
        picker = self._picker("Quick scan (top ports)")
        self._space(picker, "-v")
        picker.press("reset")
        self.assertEqual(picker.choice.args(), ["-F", "-T4"])
        self._go(picker, "more")
        self.assertFalse(picker.press("enter"))
        self.assertEqual(picker.page, "more")
        self._space(picker, "-r")
        self.assertFalse(picker.press("back"))
        self.assertEqual(picker.page, "")
        self.assertIn("> More flags  (1 ticked)", self._text(picker))
        self.assertTrue(picker.press("back"))
        self.assertFalse(picker.done)
        self._go(picker, "-v")
        self.assertTrue(picker.press("enter"))
        self.assertTrue(picker.done)

    def test_everything_fits_and_every_detail_is_shown_in_full(self):
        for title in all_flag_menus():
            for columns, rows in ((80, 24), (40, 24), (100, 50), (20, 5)):
                picker = self._picker(title, columns=columns, rows=rows)
                for picker.page in {flag.page for flag in picker.choice.flags}:
                    for picker.at, flag in enumerate(picker.items()):
                        lines = picker.screen(columns, rows)
                        plain = [line.replace("\x1b[7m", "").replace("\x1b[0m", "") for line in lines]
                        self.assertLessEqual(len(lines), rows)
                        self.assertLess(max(map(len, plain)), columns)
                        self.assertTrue(any(line.startswith("\x1b[7m>") for line in lines))
                        if not isinstance(flag, str) and rows >= 24:
                            squeeze = lambda text: "".join(text.split())  # noqa: E731
                            self.assertIn(squeeze(flag.detail), squeeze("".join(plain)))


class FlagMenuTests(unittest.TestCase):
    """f at a prompt, 2f in a menu, and remembering what was ticked."""

    def _run(self, key, answers, pick, is_root=True):
        said, replies = [], iter(answers)
        runner = RecordingRunner()
        ctx = Context(runner=runner, which=lambda b: "/usr/bin/" + b, is_root=is_root, pick=pick,
                      ui=UI(input_fn=lambda _: next(replies), output_fn=said.append))
        {m.key: m for m in build_modules()}[key].run(ctx)
        self.assertIsNone(next(replies, None), "not every answer was used")
        return runner.argvs, said, ctx

    @staticmethod
    def _ticking(name, done=True):
        def pick(title, choice, command, ui, sudo_locked):
            choice.tick(name)
            return done
        return pick

    def test_f_at_the_prompt_then_remembered(self):
        argvs, said, ctx = self._run("recon_net", ["2", "f", "192.0.2.1", "2", "", "3", "", "0"],
                                     self._ticking("-n"))
        self.assertEqual(argvs, [["nmap", "-F", "-T4", "-n", "192.0.2.1"]] * 2
                         + [["nmap", "-sV", "-T4", "192.0.2.1"]])
        self.assertEqual(said.count("Command: nmap -F -T4 -n <target>"), 2)
        self.assertEqual(ctx.ui.history["target"], ["192.0.2.1"])

    def test_number_with_f_opens_the_flags_first(self):
        for done, ran in ((True, 2), (False, 0)):
            argvs, _, _ = self._run("interfaces", ["1f", "0"], self._ticking("-details", done))
            self.assertEqual(len(argvs), ran)
        argvs, _, _ = self._run("interfaces", ["1F", "0"], self._ticking("-details"))
        self.assertEqual(argvs[1], ["ip", "-details", "link"])

    def test_option_without_flags_says_so(self):
        _, said, _ = self._run("interfaces", ["5f", "9f", "0"], self._ticking("-details"))
        self.assertIn("That option has no flags to choose.", said)
        self.assertIn("Pick a number from the list.", said)

    def test_dns_flags_go_into_every_query(self):
        argvs, _, _ = self._run("recon_web", ["2f", "example.com", "0"], self._ticking("+short"))
        self.assertEqual(len(argvs), 5)
        for argv in argvs:
            self.assertEqual(argv[:5], ["dig", "+noall", "+answer", "+short", "example.com"])

    def test_tor_flags_go_to_torsocks_or_the_command(self):
        for name, start in (("--isolate", ["torsocks", "--isolate", "ssh", "me@example.com"]),
                            ("-C", ["torsocks", "ssh", "-C", "me@example.com"])):
            argvs, _, _ = self._run("anon", ["5", "5", "f", "me@example.com", "0", "0"],
                                    self._ticking(name))
            self.assertEqual(argvs, [start])

    def test_nmap_keeps_its_keys_when_torsocks_has_flags(self):
        from modlscript.core.runner import _reads_keys
        self.assertTrue(_reads_keys(["torsocks", "--isolate", "nmap", "-F", "x"]))
        self.assertFalse(_reads_keys(["torsocks", "--isolate", "whois", "nmap"]))
        self.assertFalse(_reads_keys(["torsocks"]))

    def test_preview_quotes_values_but_not_placeholders(self):
        from modlscript.modules.base import _preview_line
        self.assertEqual(_preview_line(["curl", "-A", "a <b> c", "https://<domain>"]),
                         "curl -A 'a <b> c' https://<domain>")


class SavingTests(unittest.TestCase):
    """Flags that save output: where files go, and never over an earlier one."""

    def setUp(self):
        from modlscript.core import files
        self.files = files
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(os.path.realpath(tmp.name))
        patch = mock.patch.object(files, "home", return_value=str(self.home))
        patch.start()
        self.addCleanup(patch.stop)

    def test_where_a_name_goes(self):
        (self.home / "scans").mkdir()
        for typed, path in (("a.txt", "a.txt"), ("~/a.txt", "a.txt"), ("scans/a b", "scans/a b"),
                            (f"{self.home}/scans/x", "scans/x")):
            self.assertEqual(self.files.new_file(typed), str(self.home / path))
        for bad in ("scans", "scans/", "nowhere/a", "a%T.txt", "~", "."):
            self.assertIsNone(self.files.new_file(bad), bad)

    def test_a_taken_name_gets_a_number(self):
        for name in ("a.txt", "a-2.txt", "all.xml", "10.0.0.1"):
            (self.home / name).touch()
        (self.home / "link").symlink_to("/no/such/file")
        for name, endings, free in (("a.txt", ("",), "a-3.txt"), ("b.txt", ("",), "b.txt"),
                                    ("all", (".nmap", ".xml", ".gnmap"), "all-2"),
                                    ("10.0.0.1", ("",), "10.0.0.1-2"), ("link", ("",), "link-2")):
            self.assertEqual(self.files.free_name(str(self.home / name), endings),
                             str(self.home / free))

    def _ask(self, title, name, *answers):
        from modlscript.core.picker import Picker
        replies = iter(answers)
        ui = UI(input_fn=lambda _: next(replies), output_fn=lambda *a: None)
        choice = all_flag_menus()[title]
        picker = Picker(title, choice, lambda: "", ui, False)
        picker.fd = picker.saved = None
        with mock.patch.multiple(picker, _draw=mock.DEFAULT, _write=mock.DEFAULT,
                                 _single_keys=mock.DEFAULT), \
                mock.patch("modlscript.core.picker.termios"):
            return picker._ask(choice.by_name[name])

    def test_a_name_is_offered(self):
        quick, tor = "Quick scan (top ports)", "Port scan (top 100 ports), through Tor"
        for title, flag, name in ((quick, "-oN", "quick-scan.txt"), (quick, "-oA", "quick-scan"),
                                  (tor, "-oX", "port-scan-tor.xml"),
                                  ("HTTP response headers", "-c",
                                   "http-response-headers-cookies.txt")):
            self.assertEqual(self._ask(title, flag, ""), str(self.home / name))
        self.assertEqual(self._ask(quick, "-oN", "mine.txt"), str(self.home / "mine.txt"))
        self.assertEqual(self._ask(quick, "-oN", "no/such", "b"), str(self.home / "b"))
        self.assertIsNone(self._ask(quick, "-oN", "0"))
        # Without a file, Enter still cancels and 0 is a value.
        self.assertIsNone(self._ask(quick, "-T", ""))
        self.assertEqual(self._ask(quick, "-T", "0"), "0")

    def test_every_offered_name_is_different(self):
        for title, choice in all_flag_menus().items():
            ends = [f.default_end for f in choice.flags if f.saves and f.name != "-D"]
            self.assertEqual(len(ends), len(set(ends)), title)

    def _scan(self, ticked, answers):
        """A quick scan whose nmap writes its files. Returns the commands and what was said."""
        argvs, said, replies = [], [], iter(answers)

        class FakeRunner(CommandRunner):
            def run(self, argv, **kwargs):
                argvs.append(argv)
                for flag, path in zip(argv, argv[1:]):
                    ends = {"-oN": [""], "-oX": [""], "-oA": [".nmap", ".xml", ".gnmap"]}
                    for end in ends.get(flag, []):
                        with open(path + end, "x") as out:
                            out.write("result")
                return Result(argv=argv, returncode=0)

        def pick(title, choice, command, ui, sudo_locked):
            for name, value in ticked.items():
                choice.tick(name, self.files.new_file(value))

        ctx = Context(runner=FakeRunner(), which=lambda b: "/usr/bin/" + b, is_root=True,
                      pick=pick, ui=UI(input_fn=lambda _: next(replies), output_fn=said.append))
        {m.key: m for m in build_modules()}["recon_net"].run(ctx)
        return argvs, said

    def test_repeating_a_scan_saves_to_a_new_file(self):
        argvs, said = self._scan({"-oN": "scan.txt"}, ["2", "f", "192.0.2.1", "2", "", "0"])
        first, second = str(self.home / "scan.txt"), str(self.home / "scan-2.txt")
        self.assertEqual([argv[4] for argv in argvs], [first, second])
        self.assertIn(f"Saved to:\n  {second}", said)
        # The preview names the file that is really used.
        self.assertIn(f"Command: nmap -F -T4 -oN {second} <target>", said)

    def test_all_formats_and_two_flags_with_one_name(self):
        _, said = self._scan({"-oA": "s"}, ["2", "f", "192.0.2.1", "0"])
        self.assertIn("\n  ".join(["Saved to:", *(f"{self.home}/s{end}" for end in
                                                 (".nmap", ".xml", ".gnmap"))]), said)
        argvs, _ = self._scan({"-oN": "x", "-oX": "x"}, ["2", "f", "192.0.2.1", "0"])
        self.assertEqual(argvs[0][3:7], ["-oN", f"{self.home}/x", "-oX", f"{self.home}/x-2"])

    def test_nothing_saved_says_so_and_a_dry_run_says_nothing(self):
        from modlscript.core.flags import Choice
        from modlscript.modules.base import FlagMenu
        from modlscript.modules.flag_lists import NMAP_SCAN
        for dry_run, expected in ((False, ["No file was saved."]), (True, [])):
            said = []
            ctx = Context(runner=CommandRunner(dry_run=dry_run), ui=UI(output_fn=said.append))
            choice = Choice(NMAP_SCAN)
            choice.tick("-oN", str(self.home / "none.txt"))
            with contextlib.redirect_stdout(io.StringIO()):
                ctx.run(FlagMenu(ctx, "", choice, lambda c: [], 0), ["true"])
            self.assertEqual(said, expected)

    def test_sudo_hands_over_plain_files_only(self):
        plain, link = self.home / "plain", self.home / "link"
        plain.touch()
        link.symlink_to(plain)
        with mock.patch.object(self.files, "_sudo_user", return_value=(1000, 1001)), \
                mock.patch.object(os, "fchown") as fchown:
            self.files.hand_over([str(link), str(self.home), str(self.home / "missing")])
            fchown.assert_not_called()
            self.files.hand_over([str(plain)])
            self.assertEqual(fchown.call_args.args[1:], (1000, 1001))


if __name__ == "__main__":
    unittest.main()

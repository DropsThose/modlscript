"""Unit tests for the pieces that don't need root or a wireless card:
command building, MAC generation, iw parsing, deps,
and a scripted walk through the menu.
"""

import contextlib
import io
import random
import unittest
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
        self.assertEqual(deps.missing_required(["ip", "nmap", "iw"], which=which), ["iw"])

    def test_optional_not_required(self):
        which = lambda b: None  # noqa: E731
        self.assertEqual(deps.missing_required(["ethtool"], which=which), [])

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


if __name__ == "__main__":
    unittest.main()

"""RE-011 i3922 simulation-dispatch verify.py must name the Linux target off-host.

The packet compiles harness.rs with --emit=obj and parses the result as ELF
(.gcc_except_table sections). Without --target, a compiler on a non-Linux
host emits that host's object format instead of Linux x86-64 ELF.
"""
import ast
from pathlib import Path
import types
import unittest

VERIFY = (Path(__file__).resolve().parents[1] / "research" / "work-items"
          / "RE-011-i3922-simulation-dispatch" / "verify.py")


def cross_flags(source, plat, machine):
    tree = ast.parse(source)
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and getattr(node.targets[0], "id", "") == "CROSS_FLAGS"):
            env = {"sys": types.SimpleNamespace(platform=plat),
                   "platform": types.SimpleNamespace(machine=lambda: machine)}
            return eval(compile(ast.Expression(node.value), "<cross>", "eval"), env)
    raise AssertionError("verify.py defines no CROSS_FLAGS for the rustc build")


class CrossTargetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = VERIFY.read_text()

    def test_native_linux_command_unchanged(self):
        self.assertEqual(cross_flags(self.source, "linux", "x86_64"), [])

    def test_other_hosts_name_linux_target(self):
        for plat, machine in [("darwin", "arm64"), ("darwin", "x86_64"),
                              ("win32", "AMD64"), ("linux", "aarch64")]:
            self.assertEqual(cross_flags(self.source, plat, machine),
                             ["--target=x86_64-unknown-linux-gnu"], (plat, machine))

    def test_cross_flags_reach_rustc_command(self):
        self.assertIn("*FLAGS, *CROSS_FLAGS,", self.source)


if __name__ == "__main__":
    unittest.main()

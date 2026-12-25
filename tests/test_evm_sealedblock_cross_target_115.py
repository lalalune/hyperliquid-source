"""RE-011 evm-sealedblock verify.py must name the Linux target off-host.

The packet cargo-builds a harness and parses the saved .rcgu.o objects as
Linux x86-64 ELF to compare against the #115 FDE. Without --target, a
compiler on another host emits that host's object format/code instead.
"""
import ast
from pathlib import Path
import types
import unittest

VERIFY = (Path(__file__).resolve().parents[1] / "research" / "work-items"
          / "RE-011-node115-evm-sealedblock-seq-1802490" / "verify.py")


def cross_flags(source, plat, machine):
    tree = ast.parse(source)
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and getattr(node.targets[0], "id", "") == "CROSS_FLAGS"):
            env = {"sys": types.SimpleNamespace(platform=plat),
                   "platform": types.SimpleNamespace(machine=lambda: machine),
                   "TARGET": "x86_64-unknown-linux-gnu",
                   "NATIVE": (plat, machine) == ("linux", "x86_64")}
            return eval(compile(ast.Expression(node.value), "<cross>", "eval"), env)
    raise AssertionError("verify.py defines no CROSS_FLAGS for the cargo build")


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
                             ["--target", "x86_64-unknown-linux-gnu"], (plat, machine))

    def test_cross_flags_reach_cargo_and_deps_path(self):
        self.assertIn("*CROSS_FLAGS]", self.source)
        self.assertIn("('.' if NATIVE else TARGET) / 'release/deps'", self.source)
        # No host linker or cross C compiler exists for the Linux target; only objects are read.
        self.assertIn("'-Clinker=true'", self.source)
        self.assertIn("X86_64_UNKNOWN_LINUX_GNU_JEMALLOC_OVERRIDE", self.source)


if __name__ == "__main__":
    unittest.main()

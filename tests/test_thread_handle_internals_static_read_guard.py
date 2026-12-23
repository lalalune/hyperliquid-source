"""Exact Elf.read() operand guard for tools/thread_handle_internals_static.py."""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BytesSub(bytes):
    pass


class IntSub(int):
    pass


def load():
    artifacts = types.ModuleType("artifacts")
    artifacts.ROOT = ROOT
    saved = sys.modules.get("artifacts")
    sys.modules["artifacts"] = artifacts
    try:
        spec = importlib.util.spec_from_file_location(
            "thread_handle_internals_static",
            ROOT / "tools" / "thread_handle_internals_static.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            sys.modules.pop("artifacts", None)
        else:
            sys.modules["artifacts"] = saved


class ReadGuardTests(unittest.TestCase):
    def test_malformed_operands_refuse_cleanly(self):
        m = load()
        elf = m.Elf.__new__(m.Elf)
        elf.data = bytes(range(16))
        elf.loads = [(0, 0, 16)]
        elf.sections = {}
        for args in [(True, 2), (2, True), (IntSub(2), 2),
                     (2, IntSub(2)), (2, -1), ("2", 2), (2, 2.0)]:
            with self.subTest(args=args):
                with self.assertRaises(AssertionError):
                    elf.read(*args)
        for data in (bytearray(range(16)), BytesSub(range(16))):
            elf.data = data
            with self.subTest(data=type(data)):
                with self.assertRaises(AssertionError):
                    elf.read(2, 2)
        elf.data = bytes(range(16))
        self.assertEqual(elf.read(2, 3), bytes([2, 3, 4]))


if __name__ == "__main__":
    unittest.main()

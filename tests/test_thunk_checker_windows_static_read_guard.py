"""Exact read() operand guard for tools/thunk_checker_windows_static.py."""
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
    elf_index = types.ModuleType("elf_index")
    elf_index.sections = lambda data: [
        {"address": 0, "offset": 0, "size": 16, "name": ".x"}]
    saved = {k: sys.modules.get(k) for k in ("artifacts", "elf_index")}
    sys.modules["artifacts"] = artifacts
    sys.modules["elf_index"] = elf_index
    try:
        spec = importlib.util.spec_from_file_location(
            "thunk_checker_windows_static", ROOT / "tools" / "thunk_checker_windows_static.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for key, value in saved.items():
            if value is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = value


class ReadGuardTests(unittest.TestCase):
    def test_malformed_operands_refuse_cleanly(self):
        m = load()
        data = bytes(range(16))
        bad = [(True, data, 2), (2, data, True),
               (IntSub(2), data, 2), (2, data, IntSub(2)),
               (2, bytearray(data), 2), (2, BytesSub(data), 2),
               (2, data, -1), ("2", data, 2), (2, data, 2.0)]
        for args in bad:
            with self.subTest(args=args):
                with self.assertRaises(ValueError):
                    m.read(*args)
        self.assertEqual(m.read(2, data, 3), bytes([2, 3, 4]))
        self.assertEqual(m.read(14, data), bytes([14, 15]))


if __name__ == "__main__":
    unittest.main()

"""Exact-shape controls for Memory.put() in tools/node_runtime_env_collect.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import node_runtime_env_collect as t  # noqa: E402


class PutExactTests(unittest.TestCase):
    def memory(self):
        mem = t.Memory.__new__(t.Memory)
        mem.image = None
        mem.pages = {1: bytearray(4096)}
        return mem

    def test_put_exact_int_operands(self):
        class IntSub(int):
            pass
        for addr, value, n in ((0x1000, True, 8), (0x1000, IntSub(1), 8),
                               (0x1000, 1, True), (0x1000, 1, 8.0)):
            with self.subTest(addr=addr, value=value, n=n):
                mem = self.memory()
                with self.assertRaisesRegex(t.EmuError, 'exact int'):
                    mem.put(addr, value, n)
                self.assertEqual(bytes(mem.pages[1][:8]), bytes(8))
        mem = self.memory()
        mem.put(0x1000, 0x123, 4)
        self.assertEqual(bytes(mem.pages[1][:4]), bytes((0x23, 0x01, 0, 0)))


if __name__ == '__main__':
    unittest.main()

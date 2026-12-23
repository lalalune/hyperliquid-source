"""Exact-shape controls for put() in tools/amount_wrappers_115.py."""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import amount_wrappers_115 as t  # noqa: E402


class PutExactTests(unittest.TestCase):
    def test_put_exact_int_operands(self):
        class IntSub(int):
            pass
        for addr, value, size in ((0x1000, True, 8), (0x1000, IntSub(1), 8),
                                  (True, 1, 8), (4096.0, 1, 8),
                                  (0x1000, 1, True), (0x1000, 1, 8.0)):
            with self.subTest(addr=addr, value=value, size=size):
                m = types.SimpleNamespace(mem={})
                with self.assertRaisesRegex(t.Error, 'exact int'):
                    t.put(m, addr, value, size)
                self.assertEqual(m.mem, {})
        m = types.SimpleNamespace(mem={})
        t.put(m, 0x1000, 0x123, 4)
        self.assertEqual(m.mem, {0x1000: 0x23, 0x1001: 0x01,
                                  0x1002: 0, 0x1003: 0})


if __name__ == '__main__':
    unittest.main()

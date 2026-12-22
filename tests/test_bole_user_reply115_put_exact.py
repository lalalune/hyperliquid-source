"""Exact-shape controls for Layout.put() in tools/bole_user_reply115.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import bole_user_reply115 as t  # noqa: E402


class PutExactTests(unittest.TestCase):
    def layout(self):
        lay = t.Layout.__new__(t.Layout)
        lay.data = bytearray(t.USED)
        return lay

    def test_put_exact_int_operands(self):
        class IntSub(int):
            pass
        base = t.HEAP_BASE
        for addr, value, size in ((base, True, 8), (base, IntSub(1), 8),
                                  (base, 1, True), (base, 1, 8.0)):
            with self.subTest(addr=addr, value=value, size=size):
                lay = self.layout()
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    lay.put(addr, value, size)
                self.assertEqual(bytes(lay.data[:8]), bytes(8))
        lay = self.layout()
        lay.put(base, 0x123, 4)
        self.assertEqual(bytes(lay.data[:4]), bytes((0x23, 0x01, 0, 0)))


if __name__ == '__main__':
    unittest.main()

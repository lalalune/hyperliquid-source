"""Exact-shape controls for put() in tools/spot_deploy_charge_115.py."""
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import spot_deploy_charge_115 as t  # noqa: E402


class PutExactTests(unittest.TestCase):
    def test_put_exact_int_operands(self):
        class IntSub(int):
            pass
        for at, value, n in ((0x1000, True, 8), (0x1000, IntSub(1), 8),
                             (True, 1, 8), (4096.0, 1, 8),
                             (0x1000, 1, True), (0x1000, 1, 8.0)):
            with self.subTest(at=at, value=value, n=n):
                writes = []
                m = types.SimpleNamespace(
                    wr=lambda a, data: writes.append((a, data)))
                with self.assertRaisesRegex(ValueError, 'exact int'):
                    t.put(m, at, value, n)
                self.assertEqual(writes, [])
        writes = []
        m = types.SimpleNamespace(wr=lambda a, data: writes.append((a, data)))
        t.put(m, 0x1000, 0x123, 4)
        self.assertEqual(writes, [(0x1000, bytes((0x23, 0x01, 0, 0)))])


if __name__ == '__main__':
    unittest.main()

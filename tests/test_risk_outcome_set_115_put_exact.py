"""Exact-shape controls for Machine.put() in tools/risk_outcome_set_115.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_outcome_set_115 as t  # noqa: E402


class PutExactTests(unittest.TestCase):
    def machine(self):
        m = t.Machine.__new__(t.Machine)
        m.regs = [0] * 16
        return m

    def test_put_exact_int_size_and_value(self):
        class IntSub(int):
            pass
        for size, value in ((64, True), (64, 1.0), (64, IntSub(1)),
                            (True, 1), (64.0, 1), (IntSub(64), 1)):
            with self.subTest(size=size, value=value):
                m = self.machine()
                with self.assertRaisesRegex(t.ToolError, 'exact int'):
                    m.put(('r', 0), size, value, {'rex': True}, 0)
                self.assertEqual(m.regs[0], 0)
        m = self.machine()
        m.put(('r', 0), 64, 0x123, {'rex': True}, 0)
        self.assertEqual(m.regs[0], 0x123)


if __name__ == '__main__':
    unittest.main()

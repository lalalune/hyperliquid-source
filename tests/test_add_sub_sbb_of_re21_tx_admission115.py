import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re21_tx_admission115 as target  # noqa: E402


class AddSubSbbOverflowFlagTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.cf = m.zf = m.sf = m.of = False
        return m

    @staticmethod
    def signed(val, size):
        return val - (1 << size) if val >> (size - 1) else val

    def test_flags_add_sub_sbb_compute_signed_overflow(self):
        for size in (8, 16, 32, 64):
            mask = (1 << size) - 1
            smin = 1 << (size - 1)
            smax = smin - 1
            lo, hi = -smin, smax
            for a, b in ((0, 0), (smax, 1), (smin, smin), (smax, smin), (smin, 1), (0, smin), (mask, smax)):
                with self.subTest(op="add", size=size, a=hex(a), b=hex(b)):
                    m = self.make_machine()
                    res = m.flags_add(a, b, size)
                    exp_of = not (lo <= self.signed(a, size) + self.signed(b, size) <= hi)
                    self.assertEqual(res, (a + b) & mask)
                    self.assertIs(m.of, exp_of)
                    self.assertIs(m.cond(0, 0), exp_of)
                    self.assertIs(m.cond(1, 0), not exp_of)
                with self.subTest(op="sub", size=size, a=hex(a), b=hex(b)):
                    m = self.make_machine()
                    res = m.flags_sub(a, b, size)
                    exp_of = not (lo <= self.signed(a, size) - self.signed(b, size) <= hi)
                    self.assertEqual(res, (a - b) & mask)
                    self.assertIs(m.of, exp_of)
                    self.assertIs(m.cond(0, 0), exp_of)
                    self.assertIs(m.cond(1, 0), not exp_of)
                for cf_in in (False, True):
                    cin = 1 if cf_in else 0
                    with self.subTest(op="sbb", size=size, cf_in=cf_in, a=hex(a), b=hex(b)):
                        m = self.make_machine()
                        m.cf = cf_in
                        res = m.flags_sbb(a, b, size)
                        exp_of = not (lo <= self.signed(a, size) - self.signed(b, size) - cin <= hi)
                        self.assertEqual(res, (a - b - cin) & mask)
                        self.assertIs(m.of, exp_of)
                        self.assertIs(m.cond(0, 0), exp_of)
                        self.assertIs(m.cond(1, 0), not exp_of)


if __name__ == "__main__":
    unittest.main()

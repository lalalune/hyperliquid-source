import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_account_extcodecopy115 as target  # noqa: E402


class AdcSbbOverflowFlagTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.cf = m.zf = m.sf = m.of = False
        return m

    @staticmethod
    def signed(val, size):
        return val - (1 << size) if val >> (size - 1) else val

    def test_flags_adc_sets_signed_overflow_and_cond(self):
        for size in (8, 16, 32, 64):
            mask = (1 << size) - 1
            smin = 1 << (size - 1)
            smax = smin - 1
            lo, hi = -smin, smax
            cases = (
                (0, 0),
                (smax, 0),
                (smax, 1),
                (smin, mask),
                (smin, smin),
                (smax, smin),
                (mask, 0),
                (mask, mask),
            )
            for cf_in in (False, True):
                cin = 1 if cf_in else 0
                for a, b in cases:
                    with self.subTest(size=size, cf_in=cf_in, a=hex(a), b=hex(b)):
                        m = self.make_machine()
                        m.cf = cf_in
                        res = m.flags_adc(a, b, size)
                        sa, sb = self.signed(a, size), self.signed(b, size)
                        expected_of = not (lo <= sa + sb + cin <= hi)
                        self.assertEqual(res, (a + b + cin) & mask)
                        self.assertIs(m.of, expected_of)
                        self.assertIs(m.cond(0, 0), expected_of)
                        self.assertIs(m.cond(1, 0), not expected_of)
                        less = m.sf != expected_of
                        self.assertIs(m.cond(12, 0), less)
                        self.assertIs(m.cond(13, 0), not less)
                        self.assertIs(m.cond(14, 0), less or m.zf)
                        self.assertIs(m.cond(15, 0), not (less or m.zf))

    def test_flags_sbb_sets_signed_overflow_and_cond(self):
        for size in (8, 16, 32, 64):
            mask = (1 << size) - 1
            smin = 1 << (size - 1)
            smax = smin - 1
            lo, hi = -smin, smax
            cases = (
                (0, 0),
                (0, smin),
                (0, smax),
                (smin, 0),
                (smin, 1),
                (smin, smax),
                (smax, smin),
                (mask, smax),
                (smax, mask),
            )
            for cf_in in (False, True):
                cin = 1 if cf_in else 0
                for a, b in cases:
                    with self.subTest(size=size, cf_in=cf_in, a=hex(a), b=hex(b)):
                        m = self.make_machine()
                        m.cf = cf_in
                        res = m.flags_sbb(a, b, size)
                        sa, sb = self.signed(a, size), self.signed(b, size)
                        expected_of = not (lo <= sa - sb - cin <= hi)
                        self.assertEqual(res, (a - b - cin) & mask)
                        self.assertIs(m.of, expected_of)
                        self.assertIs(m.cond(0, 0), expected_of)
                        self.assertIs(m.cond(1, 0), not expected_of)
                        less = m.sf != expected_of
                        self.assertIs(m.cond(12, 0), less)
                        self.assertIs(m.cond(13, 0), not less)
                        self.assertIs(m.cond(14, 0), less or m.zf)
                        self.assertIs(m.cond(15, 0), not (less or m.zf))


if __name__ == "__main__":
    unittest.main()

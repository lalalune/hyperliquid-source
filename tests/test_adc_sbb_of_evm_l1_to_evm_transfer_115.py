import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_to_evm_transfer_115 as target  # noqa: E402


class AdcSbbOverflowFlagTests(unittest.TestCase):
    def machine(self, cf):
        m = target.Machine.__new__(target.Machine)
        m.cf, m.zf, m.sf, m.of, m.pf = cf, False, False, False, False
        return m

    @staticmethod
    def signed(val, size):
        return val - (1 << size) if val >> (size - 1) else val

    def check(self, op, a, b, size, cf_in):
        mask = (1 << size) - 1
        lo, hi = -(1 << (size - 1)), (1 << (size - 1)) - 1
        sa, sb = self.signed(a, size), self.signed(b, size)
        cin = 1 if cf_in else 0
        if op == "adc":
            raw, signed_res = a + b + cin, sa + sb + cin
        else:
            raw, signed_res = a - b - cin, sa - sb - cin
        m = self.machine(cf_in)
        res = getattr(m, f"flags_{op}")(a, b, size)
        expected_of = not (lo <= signed_res <= hi)
        self.assertEqual(res, raw & mask)
        self.assertIs(m.of, expected_of)
        self.assertIs(m.cond(0, 0), expected_of)       # jo
        self.assertIs(m.cond(1, 0), not expected_of)   # jno
        less = m.sf != expected_of
        self.assertIs(m.cond(12, 0), less)              # jl
        self.assertIs(m.cond(13, 0), not less)          # jge
        self.assertIs(m.cond(14, 0), less or m.zf)      # jle
        self.assertIs(m.cond(15, 0), not (less or m.zf))  # jg

    def test_adc_sbb_of_all_widths(self):
        for size in (8, 16, 32, 64):
            mask = (1 << size) - 1
            smin, smax = 1 << (size - 1), (1 << (size - 1)) - 1
            cases = [(0, 0), (smax, 0), (smax, 1), (smin, mask), (smin, smin),
                     (smax, smin), (mask, 0), (mask, mask), (0, smin), (smin, 1)]
            for op in ("adc", "sbb"):
                for cf_in in (False, True):
                    for a, b in cases:
                        with self.subTest(op=op, size=size, cf=cf_in, a=hex(a), b=hex(b)):
                            self.check(op, a, b, size, cf_in)


if __name__ == "__main__":
    unittest.main()

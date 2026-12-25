import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_cache_load115 as target  # noqa: E402


class AddSubOverflowFlagTests(unittest.TestCase):
    @staticmethod
    def signed(val, size):
        return val - (1 << size) if val >> (size - 1) else val

    def check(self, op, a, b, size):
        mask = (1 << size) - 1
        lo, hi = -(1 << (size - 1)), (1 << (size - 1)) - 1
        sa, sb = self.signed(a, size), self.signed(b, size)
        raw, signed_res = (a + b, sa + sb) if op == "add" else (a - b, sa - sb)
        m = target.Machine.__new__(target.Machine)
        m.cf, m.zf, m.sf, m.of = False, False, False, False
        res = getattr(m, f"flags_{op}")(a, b, size)
        expected_of = not (lo <= signed_res <= hi)
        self.assertEqual(res, raw & mask)
        self.assertIs(m.of, expected_of)
        self.assertIs(m.cond(0, 0), expected_of)      # jo
        self.assertIs(m.cond(1, 0), not expected_of)  # jno

    def test_add_sub_of_all_widths(self):
        for size in (8, 16, 32, 64):
            mask = (1 << size) - 1
            smin, smax = 1 << (size - 1), (1 << (size - 1)) - 1
            cases = [(0, 0), (smax, 0), (smax, 1), (smin, mask), (smin, smin),
                     (smax, smin), (mask, 0), (mask, mask), (0, smin), (smin, 1)]
            for op in ("add", "sub"):
                for a, b in cases:
                    with self.subTest(op=op, size=size, a=hex(a), b=hex(b)):
                        self.check(op, a, b, size)


if __name__ == "__main__":
    unittest.main()

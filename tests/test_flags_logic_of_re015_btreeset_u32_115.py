import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_btreeset_u32_115 as target  # noqa: E402


class FlagsLogicOverflowTests(unittest.TestCase):
    """AND/OR/XOR/TEST clear OF (and CF) per Intel SDM Vol. 2.

    Regression: flags_logic() set of=None, so jo/jno (and jl/jge via
    SF!=OF) after a logical instruction raised/read an undefined OF
    instead of OF=0. Shift call sites overwrite OF after flags_logic,
    so shift OF modelling is unchanged.
    """

    def test_logic_clears_of_and_cf(self):
        for res, size, zf, sf in [(0, 32, True, False), (5, 32, False, False),
                                  (1 << 31, 32, False, True), (0x80, 8, False, True),
                                  (3, 16, False, False), (1 << 63, 64, False, True)]:
            m = target.Machine.__new__(target.Machine)
            m.cf = m.of = True  # stale flags must be cleared, not kept
            m.flags_logic(res, size)
            self.assertIs(m.of, False)
            self.assertIs(m.cf, False)
            self.assertIs(m.zf, zf)
            self.assertIs(m.sf, sf)
            self.assertIs(m.cond(0, 0), False)  # jo not taken
            self.assertIs(m.cond(1, 0), True)   # jno taken


if __name__ == "__main__":
    unittest.main()

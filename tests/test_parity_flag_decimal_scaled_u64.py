import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of low result byte) + JP/JNP per Intel SDM.

    Regression: flags was [cf, zf, sf, of] only and COND/USES lacked
    10/11, so jp/jnp/cmovp/setp raised "condition 10 is not modelled".
    """

    CASES = [(0, 1, 2, True), (0, 1, 1, False), (0, 0xFF00, 0, True),
             (0, 0x100, 1, False), (5, 5, 2, True), (5, 5, 3, False),
             (7, 5, 2, True), (7, 5, 3, False), (6, 3, 0, True),
             (6, 1, 0, False), (4, 0xFF, 0x0F, True), (1, 0x80, 0, False)]

    def test_pf_from_alu(self):
        for kind, a, b, pf in self.CASES:
            with self.subTest(kind=kind, a=hex(a), b=hex(b)):
                m = target.Machine(None)
                m.alu(kind, a, b, 64)
                self.assertEqual(len(m.flags), 5)
                self.assertIs(m.flags[4], pf)
                self.assertIs(m.condition(10), pf)       # jp
                self.assertIs(m.condition(11), not pf)   # jnp

    def test_pf_logic_shift_and_unknown(self):
        m = target.Machine(None)
        self.assertIsNone(m.condition(10))  # PF unknown at entry
        m.logic_flags(3, 64)
        self.assertIs(m.condition(10), True)
        m.shift(4, 1, 1, 64)  # shl: result 2
        self.assertIs(m.condition(10), False)
        m.signed_multiply(0, 3, 3, 64)  # PF undefined after imul
        self.assertIsNone(m.flags[4])
        self.assertIsNone(m.condition(10))


if __name__ == "__main__":
    unittest.main()

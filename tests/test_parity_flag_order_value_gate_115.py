import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_value_gate_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF (even parity of low result byte) + JP/JNP per Intel SDM.

    Regression: flags was [cf, zf, sf, of] only and COND lacked 10/11,
    so jp/jnp/cmovp/setp raised "condition 10 is not modelled".
    """

    def machine(self):
        return target.Machine(None, 0, 0)

    def test_pf_from_defining_ops(self):
        cases = [("add", 1, 2, True), ("add", 1, 1, False),
                 ("add", 0xFF00, 0, True), ("add", 0x100, 1, False),
                 ("sub", 5, 2, True), ("sub", 5, 3, False)]
        for op, a, b, pf in cases:
            with self.subTest(op=op, a=hex(a), b=hex(b)):
                m = self.machine()
                getattr(m, op)(target.const(a), target.const(b), 64)
                self.assertEqual(len(m.flags), 5)
                self.assertIs(m.flags[4], pf)
                self.assertIs(m.condition(10), pf)
                self.assertIs(m.condition(11), not pf)

    def test_pf_logic_test_shift_and_undefined(self):
        m = self.machine()
        m.logic("xor", target.const(3), target.const(0), 64)
        self.assertIs(m.condition(10), True)
        m.test(target.const(0xFF), target.const(0x0F), 64)
        self.assertIs(m.condition(10), True)
        m.shift(target.const(1), 4, 1, 64)  # shl: result 2
        self.assertIs(m.condition(10), False)
        m.flags = [False, None, None, False, None]  # PF undefined (mul)
        self.assertIsNone(m.condition(10))
        self.assertIsNone(m.condition(11))


if __name__ == "__main__":
    unittest.main()

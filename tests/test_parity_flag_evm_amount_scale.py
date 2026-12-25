import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF modelling in the standalone x86-64 emulator.

    Regression: the Machine tracked cf/zf/sf/of only, so jp/jnp,
    cmovp/cmovnp and setp/setnp were unmodelled mnemonics and no
    arithmetic result ever set PF.
    """

    def machine(self):
        m = target.Machine([], None, {})
        m.pc = 0x1000
        return m

    def test_arith_sets_pf_and_jp_jnp_dispatch(self):
        m = self.machine()
        m.setreg(0, 1)
        m.i_add((("r", 0, 8), ("i", 1)))  # 1+1=2: odd parity, PF=0
        self.assertFalse(m.pf)
        self.assertFalse(target.Machine.CC["p"](m))
        self.assertTrue(target.Machine.CC["np"](m))
        m.i_add((("r", 0, 8), ("i", 1)))  # 2+1=3: even parity, PF=1
        self.assertTrue(m.pf)
        m.jcc("p", (("t", 0x2000),))
        self.assertEqual(m.pc, 0x2000)

    def test_xor_self_sets_pf_and_mul_clears_it(self):
        m = self.machine()
        m.setreg(0, 7)
        m.i_xor((("r", 0, 8), ("r", 0, 8)))
        self.assertTrue(m.pf)
        m.setreg(0, 3)
        m.i_mul((("r", 0, 8),))
        self.assertIsNone(m.pf)


if __name__ == "__main__":
    unittest.main()

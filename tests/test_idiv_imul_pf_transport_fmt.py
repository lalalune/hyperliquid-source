import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as eng  # noqa: E402
import transport_fmt_template_115 as mod  # noqa: E402


def machine():
    m = mod.Machine([], None, {})
    m.pc = 0
    m.setreg(eng.RCX, 7)
    m.pf = True  # parity left over from an earlier modeled instruction
    return m


class IdivImulPfTests(unittest.TestCase):
    def test_idiv_poisons_pf(self):
        # IDIV leaves PF undefined; the handler poisoned cf/of/zf/sf but
        # not pf, so a later setp/jp read the stale parity instead of
        # refusing. Base Machine.i_div poisons pf.
        m = machine()
        m.setreg(eng.RAX, 100)
        m.setreg(eng.RDX, 0)
        m.i_idiv((("r", eng.RCX, 8),))
        self.assertIsNone(m.pf)
        with self.assertRaises(eng.Unmodelled):
            m.flag("pf")

    def test_imul1_poisons_pf(self):
        # One-operand IMUL likewise leaves PF undefined (CF/OF defined);
        # base Machine.i_imul poisons pf, this handler did not.
        m = machine()
        m.setreg(eng.RAX, 3)
        m.i_imul1((("r", eng.RCX, 8),))
        self.assertIsNone(m.pf)
        self.assertFalse(m.cf)
        with self.assertRaises(eng.Unmodelled):
            m.flag("pf")


if __name__ == "__main__":
    unittest.main()

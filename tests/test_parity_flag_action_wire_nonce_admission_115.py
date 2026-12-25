import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: mul/imul/div handlers set CF/OF only and left a
    stale PF in place even though PF is undefined after those
    instructions, so a following jp/jnp silently branched on the
    pre-multiply parity."""

    def test_imul_invalidates_pf(self):
        m = target.Machine.__new__(target.Machine)
        m.regs = [3, 1] + [0] * 14
        m.cf = m.zf = m.sf = m.of = False
        m.pf = True
        row = types.SimpleNamespace(op="imul2", width=8, a=("r", 0),
                                    b=("r", 1), next=0, target=0, va=0, cc=0)
        m.step(row)
        self.assertIsNone(m.pf)
        with self.assertRaises(target.Halt):
            m.condition(10)  # jp must refuse an undefined PF
        m.set_logic(3, 1)  # a defining op restores a real PF
        self.assertTrue(m.condition(10))

if __name__ == "__main__":
    unittest.main()

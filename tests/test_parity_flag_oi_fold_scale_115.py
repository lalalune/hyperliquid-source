import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_fold_scale_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: IMUL (multiply) left a stale PF in place even
    though PF is undefined after IMUL, so a following jp/jnp
    silently branched on the pre-IMUL parity."""

    def test_imul_invalidates_pf(self):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.pf = True
        m.multiply(("r", 0), 8, 3, 1)
        self.assertIsNone(m.pf)
        with self.assertRaises(target.Halt):
            m.condition(10)  # jp must refuse an undefined PF
        m.set_logic(3, 1)  # a defining op restores a real PF
        self.assertTrue(m.condition(10))

if __name__ == "__main__":
    unittest.main()

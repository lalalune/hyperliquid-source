import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_ratio115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: IMUL (signed_product) left a stale PF in place
    even though PF is undefined after IMUL, so a following jp/jnp
    silently branched on the pre-IMUL parity."""

    def test_imul_invalidates_pf(self):
        m = target.Machine.__new__(target.Machine)
        m.pf = True
        self.assertEqual(m.signed_product(3, 1, 8), 3)
        self.assertIsNone(m.pf)
        with self.assertRaises(target.Halt):
            m.condition(11)  # jnp must refuse an undefined PF
        m.set_logic(3, 1)  # a defining op restores a real PF
        self.assertTrue(m.condition(10))

if __name__ == "__main__":
    unittest.main()

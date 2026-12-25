import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: set_logic/add_sub never set PF, so jp/jnp
    (condition 10/11) read the stale initial PF=False."""

    def test_logic_and_arith_set_pf(self):
        m = target.Machine.__new__(target.Machine)
        m.pf = False
        m.set_logic(3, 1)  # 0b11: even parity
        self.assertTrue(m.pf)
        self.assertTrue(m.condition(10))  # jp
        self.assertEqual(m.add_sub(1, 1, 0, 1, False), 2)  # odd parity
        self.assertFalse(m.pf)
        self.assertTrue(m.condition(11))  # jnp
        self.assertEqual(m.add_sub(3, 0, 0, 1, True), 3)
        self.assertTrue(m.pf)

if __name__ == "__main__":
    unittest.main()

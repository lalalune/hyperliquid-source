import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_router_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: the interpreter modelled CF/ZF only, so PF was
    never set and jp/jnp (0x7a/0x7b) were unmodelled branches."""

    def test_add_cmp_set_pf(self):
        m = target.Emu.__new__(target.Emu)
        m.cf = m.zf = m.pf = False
        m.addflags(1, 2, 1)  # 3: even parity
        self.assertTrue(m.pf)
        m.addflags(1, 1, 1)  # 2: odd parity
        self.assertFalse(m.pf)
        m.cmpflags(3, 0, 1)  # 3: even parity
        self.assertTrue(m.pf)
        m.cmpflags(2, 0, 1)
        self.assertFalse(m.pf)

if __name__ == "__main__":
    unittest.main()

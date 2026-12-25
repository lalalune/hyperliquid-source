import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_account_load115 as m1  # noqa: E402
import re11_state_map_ops115 as m2  # noqa: E402


class TestRe11AccountStatePfParity(unittest.TestCase):
    def test_flags_add_sub_update_pf_and_cond_jp_jnp(self):
        for mod in (m1, m2):
            m = mod.Mach.__new__(mod.Mach)
            m.zf = m.sf = m.cf = m.pf = False
            m.of = False
            # 1 + 2 = 3 (0b11 -> even parity -> PF=True)
            m.flags_add(1, 2, 64)
            self.assertTrue(m.pf, mod.__name__)
            self.assertTrue(m.cond(10, 0x1000), mod.__name__)   # jp
            self.assertFalse(m.cond(11, 0x1000), mod.__name__)  # jnp
            # 3 - 2 = 1 (0b01 -> odd parity -> PF=False)
            m.flags_sub(3, 2, 64)
            self.assertFalse(m.pf, mod.__name__)
            self.assertFalse(m.cond(10, 0x1000), mod.__name__)
            self.assertTrue(m.cond(11, 0x1000), mod.__name__)


if __name__ == "__main__":
    unittest.main()

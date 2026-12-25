import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """Regression: set_logic/add_sub marked PF unsupported even
    though x86 defines it (even parity of the low byte), so a
    jp/jnp after any arithmetic/logic op halted. Rescue of
    closed-unmerged #22061, now with pinned manifests updated."""

    def test_logic_and_arith_define_pf(self):
        m = target.Machine.__new__(target.Machine)
        m.unsupported_flags = {"pf", "af"}
        m.pf = False
        m.set_logic(3, 1)  # 0b11: even parity
        self.assertTrue(m.pf)
        self.assertNotIn("pf", m.unsupported_flags)
        self.assertTrue(m.condition(10))  # jp no longer refuses
        self.assertEqual(m.add_sub(1, 1, 0, 1, False), 2)  # odd parity
        self.assertFalse(m.pf)
        self.assertTrue(m.condition(11))  # jnp

if __name__ == "__main__":
    unittest.main()

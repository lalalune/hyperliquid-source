import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_gate_checks_115 as target  # noqa: E402


class ParityFlagTests(unittest.TestCase):
    """PF slot in the shared [cf, zf, sf, of, pf] flags list.

    Regression: this subclass's overrides rewrote flags as a
    4-element list, dropping PF (and, once the shared evaluator
    models PF, making condition(10) index past the list).
    """

    def machine(self, hooks=None):
        m = target.Machine(types.SimpleNamespace(data=bytes(64)), hooks or {})
        m.flags = [False, False, False, False, True]  # PF=1 preset
        return m

    def test_call_clears_all_five_flags(self):
        m = self.machine({0x1000: lambda machine: None})
        m.call(0x1000, 0)
        self.assertEqual(m.flags, [None, None, None, None, None])

    def test_rol_preserves_pf_and_sal_defines_it(self):
        m = self.machine()
        m.shift(0, 0x8000_0000_0000_0001, 1, 64)  # rol
        self.assertEqual(len(m.flags), 5)
        self.assertIs(m.flags[4], True)  # rotates do not touch PF
        m.shift(6, 1, 1, 64)  # sal: result 2, odd parity
        self.assertIs(m.flags[4], False)


if __name__ == "__main__":
    unittest.main()

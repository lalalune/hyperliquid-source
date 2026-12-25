import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_value_lookups_115 as target  # noqa: E402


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

    def test_shld_defines_pf(self):
        m = self.machine()
        m.image = types.SimpleNamespace(data=bytes([0xC0, 0, 0, 1]) + bytes(60))
        m.set_reg(0, 3)   # destination and fill are both rax (modrm 0xC0)
        insn = types.SimpleNamespace(modrm=0, off=0, size=4, rex=0, va=0)
        # modrm 0xC0: mod=3, reg=0 (fill=rax), rm=0 (dest=rax); count=1
        m.two_byte(insn, (0x0F, 0xA4), 64, 0, 0)  # shld rax, rax, 1 -> 6
        self.assertEqual(len(m.flags), 5)
        self.assertIs(m.flags[4], True)  # result 6: even parity


if __name__ == "__main__":
    unittest.main()

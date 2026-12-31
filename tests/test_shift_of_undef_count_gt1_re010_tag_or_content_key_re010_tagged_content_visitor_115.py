import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_tag_or_content_key_115 as a  # noqa: E402
import re010_tagged_content_visitor_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked rotate/shift count of 1
    (Intel SDM). For count > 1 it is undefined and must be
    poisoned to None, and OF-reading conditions (cc 0/1/12/13/
    14/15, table indexed by cc >> 1) must halt instead of
    consuming None through the s != o comparison. Count-1 OF
    definitions and count-0 flag preservation are unchanged."""

    def machine(self, mod):
        m = object.__new__(mod.Machine)
        m.r = [0] * 16
        m.flags = dict(z=0, c=0, s=0, o=1, p=0)
        return m

    def step(self, mod, m, op, count):
        ins = mod.Insn()
        ins.op, ins.w, ins.a, ins.b, ins.va = op, 64, ("r", 0), count, 0x1000
        m.step(ins, 0x1000)

    def check(self, mod, op):
        m = self.machine(mod); m.r[0] = 1 << 62
        self.step(mod, m, op, 2)
        self.assertIsNone(m.flags["o"])
        for cc in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Fault):
                m.cond(cc)
        self.assertIn(m.cond(2), (True, False))
        m = self.machine(mod); m.r[0] = 1 << 62
        self.step(mod, m, op, 1)
        self.assertEqual(m.flags["o"], 1)
        self.assertIs(m.cond(0), True)
        m = self.machine(mod); m.r[0] = 5
        self.step(mod, m, op, 0)
        self.assertEqual(m.flags["o"], 1)
        self.assertEqual(m.r[0], 5)

    def test_rol_tool(self):
        self.check(a, "rol")

    def test_shl_tool(self):
        self.check(b, "shl")


if __name__ == "__main__":
    unittest.main()

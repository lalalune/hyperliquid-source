import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_identifier_115 as a  # noqa: E402
import re010_action_msgpack_number_identifier_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked rotate count of 1 (Intel
    SDM); for count > 1 it is undefined and must be poisoned to
    None, with OF-reading conditions (cc 0/1/12/13/14/15, table
    indexed by cc >> 1) halting instead of consuming a stale
    value. Count-1 definitions and count-0 preservation are
    unchanged."""

    def machine(self, mod):
        m = object.__new__(mod.Machine)
        m.r = [0] * 16
        m.flags = dict(z=0, c=0, s=0, o=1, p=0)
        return m

    def rol(self, mod, m, count):
        ins = mod.Insn()
        ins.op, ins.w, ins.a, ins.b = "rol", 64, ("r", 0), count
        m.step(ins, 0x1000)

    def check(self, mod):
        m = self.machine(mod)
        m.r[0] = 1 << 62
        self.rol(mod, m, 2)
        self.assertIsNone(m.flags["o"])
        for cc in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Fault):
                m.cond(cc)
        # non-OF condition still readable
        self.assertIn(m.cond(2), (True, False))
        # count 1: OF defined (rol 1<<62 -> MSB set, CF clear)
        m = self.machine(mod); m.r[0] = 1 << 62
        self.rol(mod, m, 1)
        self.assertEqual(m.flags["o"], 1)
        self.assertIs(m.cond(0), True)
        # count 0: flags preserved
        m = self.machine(mod); m.r[0] = 5
        self.rol(mod, m, 0)
        self.assertEqual(m.flags["o"], 1)
        self.assertEqual(m.r[0], 5)

    def test_first_tool(self):
        self.check(a)

    def test_second_tool(self):
        self.check(b)


if __name__ == "__main__":
    unittest.main()

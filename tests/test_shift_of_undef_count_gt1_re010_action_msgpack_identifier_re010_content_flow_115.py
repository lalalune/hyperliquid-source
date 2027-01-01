import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_action_msgpack_identifier_115 as a  # noqa: E402
import re010_content_flow_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked rotate/shift count of 1
    (Intel SDM); for count > 1 it is undefined and must be
    poisoned to None, with OF-reading conditions (cc 0/1/12/13/
    14/15, table indexed by cc >> 1) halting instead of
    consuming a stale value or None through the s != o
    comparison. Count-1 definitions (including masked 65 -> 1)
    and count-0 preservation (including masked 64 -> 0) are
    unchanged."""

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
        # count 2: OF undefined -> poisoned, OF readers halt
        m = self.machine(mod); m.r[0] = 1 << 62
        self.step(mod, m, op, 2)
        self.assertIsNone(m.flags["o"])
        for cc in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Fault):
                m.cond(cc)
        self.assertIn(m.cond(2), (True, False))  # non-OF readable
        # count 1 and masked 65 -> 1: OF defined
        for count in (1, 65):
            m = self.machine(mod); m.r[0] = 1 << 62
            self.step(mod, m, op, count)
            self.assertEqual(m.flags["o"], 1)
            self.assertIs(m.cond(0), True)
        # count 0 and masked 64 -> 0: flags and value preserved
        for count in (0, 64):
            m = self.machine(mod); m.r[0] = 5
            self.step(mod, m, op, count)
            self.assertEqual(m.flags["o"], 1)
            self.assertEqual(m.r[0], 5)

    def test_a_rol(self):
        self.check(a, "rol")

    def test_b_rol(self):
        self.check(b, "rol")

    def test_b_shl(self):
        self.check(b, "shl")


if __name__ == "__main__":
    unittest.main()

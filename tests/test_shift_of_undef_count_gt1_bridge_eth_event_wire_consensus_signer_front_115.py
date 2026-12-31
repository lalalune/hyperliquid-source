import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115 as a  # noqa: E402
import consensus_signer_front_115 as b  # noqa: E402


class ShiftOfUndefCountGt1Tests(unittest.TestCase):
    """OF is defined only for a masked shift/rotate count of 1
    (Intel SDM); for count > 1 it is undefined and must be poisoned
    to None, with OF-reading conditions (cc 0/1/12/13/14/15, table
    indexed by code >> 1) halting instead of consuming a stale or
    invented value. Count-1 definitions and count-0 preservation
    are unchanged."""

    def check(self, mod):
        m = mod.Machine(None)
        m.regs[0] = 1 << 62
        m.of = True
        m.step(mod.Insn(0x1000, 3, "shl", ("r", 0), ("i", 2), width=8))
        self.assertIsNone(m.of)
        for cc in (0, 1, 12, 13, 14, 15):
            with self.assertRaises(mod.Halt):
                m.condition(cc)
        # non-OF condition still readable
        self.assertIn(m.condition(2), (True, False))
        # count 1: OF defined (shl 1<<62 -> MSB set, CF clear)
        m = mod.Machine(None); m.regs[0] = 1 << 62
        m.step(mod.Insn(0x1000, 3, "shl", ("r", 0), ("i", 1), width=8))
        self.assertIs(m.of, True)
        self.assertIs(m.condition(0), True)
        # count 0: flags preserved
        m = mod.Machine(None); m.regs[0] = 5; m.of = True
        m.step(mod.Insn(0x1000, 3, "shl", ("r", 0), ("i", 0), width=8))
        self.assertIs(m.of, True)
        self.assertEqual(m.regs[0], 5)

    def test_first_tool(self):
        self.check(a)

    def test_second_tool(self):
        self.check(b)


if __name__ == "__main__":
    unittest.main()

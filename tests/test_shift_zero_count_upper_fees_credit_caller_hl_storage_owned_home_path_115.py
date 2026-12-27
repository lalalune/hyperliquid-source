#!/usr/bin/env python3
"""Zero-count shift r32 in fees-credit caller + hl-storage home path (#115).

The fees-credit caller body 0x3c10000 uses a 32-bit shift
(c1 e7 03 shl edi,3 at 0x3c1023b); the owned-db home-path verifier
body 0x1696870 does too (c1 ee 12 shr esi,18 at 0x1696a71). A shift
whose masked count is zero leaves the destination untouched,
including bits 63:32 of a 32-bit register. Both interpreters rewrote
the destination unconditionally, so a zero-count shift r32
zero-extended it.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fees_credit_caller_115 as fees  # noqa: E402
import hl_storage_owned_home_path_115 as home  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000


class _Image:
    def relative(self):
        return {}


def run(mod, op, count, width=4):
    machine = mod.Machine(_Image())
    machine.regs[1] = DEST
    machine.cf = True
    machine.step(mod.Insn(ENTRY, 3, op, ("r", 1), ("i", count),
                          width=width))
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_both(self):
        for mod in (fees, home):
            for op in ("shl", "shr", "sar"):
                for count in (0, 32, 64):
                    m = run(mod, op, count)
                    self.assertEqual(m.regs[1], DEST, (mod.__name__, op, count))
                    self.assertTrue(m.cf, (mod.__name__, op, count))

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for mod in (fees, home):
            m = run(mod, "shl", 8)
            self.assertEqual(m.regs[1], 0x22334400, mod.__name__)
            m = run(mod, "shr", 8)
            self.assertEqual(m.regs[1], 0x00112233, mod.__name__)
            m = run(mod, "sar", 8)
            self.assertEqual(m.regs[1], 0x00112233, mod.__name__)

    def test_widths_16_and_64_both(self):
        for mod in (fees, home):
            m = run(mod, "shl", 0, width=2)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, "shl", 4, width=2)
            self.assertEqual(m.regs[1],
                             (DEST & ~0xFFFF) | 0x3440, mod.__name__)
            m = run(mod, "shl", 64, width=8)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, "shl", 8, width=8)
            self.assertEqual(m.regs[1], 0xBBCCDD1122334400, mod.__name__)


if __name__ == "__main__":
    unittest.main()

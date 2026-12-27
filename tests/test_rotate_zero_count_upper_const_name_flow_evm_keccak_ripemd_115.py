#!/usr/bin/env python3
"""Zero-count rotate r32 in const-name flow + EVM keccak/ripemd (#115).

The Unicode trim body 0x1778840 uses a 32-bit rotate (d1 c1 rol
ecx,1 at 0x1778d7a); the RIPEMD-160 body 0x5c3ce60 does too
(c1 c0 0b rol eax,11 at 0x5c3cea9). A rotate whose masked count is
zero leaves the destination untouched, including bits 63:32 of a
32-bit register. Both interpreters rewrote the destination
unconditionally, so a zero-count rotate r32 zero-extended it.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import const_name_flow_115 as const  # noqa: E402
import evm_keccak_ripemd_115 as evm  # noqa: E402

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


class RotateZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_both(self):
        for mod in (const, evm):
            for op in ("rol", "ror"):
                for count in (0, 32, 64):
                    m = run(mod, op, count)
                    self.assertEqual(m.regs[1], DEST, (mod.__name__, op, count))
                    self.assertTrue(m.cf, (mod.__name__, op, count))
        for op in ("rcl", "rcr"):
            m = run(const, op, 32)
            self.assertEqual(m.regs[1], DEST, op)
            self.assertTrue(m.cf, op)

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for mod in (const, evm):
            m = run(mod, "rol", 8)
            self.assertEqual(m.regs[1], 0x22334411, mod.__name__)
            m = run(mod, "ror", 8)
            self.assertEqual(m.regs[1], 0x44112233, mod.__name__)

    def test_widths_16_and_64_both(self):
        for mod in (const, evm):
            m = run(mod, "rol", 0, width=2)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, "rol", 4, width=2)
            self.assertEqual(m.regs[1],
                             (DEST & ~0xFFFF) | 0x3443, mod.__name__)
            m = run(mod, "rol", 64, width=8)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, "rol", 8, width=8)
            self.assertEqual(m.regs[1], 0xBBCCDD11223344AA, mod.__name__)


if __name__ == "__main__":
    unittest.main()

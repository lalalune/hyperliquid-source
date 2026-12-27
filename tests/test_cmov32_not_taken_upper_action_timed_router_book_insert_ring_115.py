#!/usr/bin/env python3
"""Not-taken CMOV r32 in timed router + book insert ring (#115).

The timed-router body 0x55f99b0 uses a 32-bit cmov (0f 43 c8
cmovae ecx,eax at 0x55fa747); the book insert level body 0x518e690
does too (41 0f 4f c9 cmovg ecx,r9d at 0x518e77f). A not-taken
CMOVcc leaves the destination untouched, including bits 63:32 of a
32-bit register. Both interpreters rewrote the destination
unconditionally, so a not-taken cmov r32 zero-extended it.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_timed_router_115 as timed  # noqa: E402
import book_insert_ring_115 as insert  # noqa: E402

DEST = 0xAABBCCDD11223344
SRC = 0x55667788
ENTRY = 0x100000
MODULES = (timed, insert)
# cc: 3 = cmovae (not CF), 15 = cmovg (not ZF and SF == OF)


class _Image:
    def relative(self):
        return {}


def run(mod, cc, width=4, cf=False, zf=False, sf=False, of=False):
    machine = mod.Machine(_Image())
    machine.regs[1] = DEST
    machine.regs[0] = SRC
    machine.cf, machine.zf, machine.sf, machine.of = cf, zf, sf, of
    machine.step(mod.Insn(ENTRY, 3, "cmov", ("r", 1), ("r", 0),
                          width=width, cc=cc))
    return machine


class Cmov32NotTakenUpper(unittest.TestCase):
    def test_not_taken_r32_preserves_destination_both(self):
        for mod in MODULES:
            m = run(mod, 3, cf=True)  # cmovae not taken
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, 15, zf=True)  # cmovg not taken
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, 15, sf=True, of=False)  # cmovg not taken
            self.assertEqual(m.regs[1], DEST, mod.__name__)

    def test_taken_r32_still_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, 3, cf=False)
            self.assertEqual(m.regs[1], SRC, mod.__name__)
            m = run(mod, 15)
            self.assertEqual(m.regs[1], SRC, mod.__name__)

    def test_widths_16_and_64_both(self):
        for mod in MODULES:
            m = run(mod, 3, width=2, cf=True)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, 3, width=2)
            self.assertEqual(m.regs[1],
                             (DEST & ~0xFFFF) | (SRC & 0xFFFF),
                             mod.__name__)
            m = run(mod, 3, width=8, cf=True)
            self.assertEqual(m.regs[1], DEST, mod.__name__)
            m = run(mod, 3, width=8)
            self.assertEqual(m.regs[1], SRC, mod.__name__)


if __name__ == "__main__":
    unittest.main()

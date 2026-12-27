#!/usr/bin/env python3
"""Zero-count shifts/rotates in book insert ring + fees credit caller (#115).

The book owner body 0x5911890 uses 32-bit shifts (c1 e1 05 shl ecx,5
at 0x59118ee); the fee-credit caller body 0x3c10000 does too
(41 c1 e0 03 shl r8d,3 at 0x3c1008e). A masked count of 0 makes
SHL/SHR/SAR/ROL/ROR/SHLD/SHRD a no-op: the destination, including
bits 63:32 of a 32-bit register, and the flags are unchanged. Both
interpreters rewrote the destination unconditionally, so e.g.
shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import book_insert_ring_115 as book  # noqa: E402
import fees_credit_caller_115 as fees  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000
MODULES = (book, fees)


class _Image:
    def relative(self):
        return {}


def run(mod, op, count, rcx=0, target=None):
    machine = mod.Machine(_Image())
    machine.regs[0] = DEST
    machine.regs[1] = rcx
    machine.regs[2] = 0x55667788
    machine.cf = machine.zf = machine.sf = True
    machine.step(mod.Insn(ENTRY, 3, op, ("r", 0), count, width=4,
                          target=target))
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        for mod in MODULES:
            for op, count in (("shl", ("i", 0)), ("shr", ("i", 32)),
                              ("sar", ("i", 0))):
                m = run(mod, op, count)
                self.assertEqual(m.regs[0], DEST, (mod.__name__, op))
                self.assertTrue(m.cf and m.zf and m.sf, (mod.__name__, op))

    def test_zero_count_rotate_preserves_fees(self):
        for op, count in (("rol", ("i", 0)), ("ror", ("i", 32))):
            m = run(fees, op, count)
            self.assertEqual(m.regs[0], DEST, op)
            self.assertTrue(m.cf and m.zf and m.sf, op)

    def test_zero_count_via_cl_masked_both(self):
        for mod in MODULES:
            m = run(mod, "shl", ("r", 1), rcx=32)
            self.assertEqual(m.regs[0], DEST, mod.__name__)

    def test_zero_count_shld_shrd_preserve_both(self):
        for mod in MODULES:
            for op in ("shld", "shrd"):
                m = run(mod, op, ("r", 2), target=0)
                self.assertEqual(m.regs[0], DEST, (mod.__name__, op))
                m = run(mod, op, ("r", 2), rcx=32)
                self.assertEqual(m.regs[0], DEST, (mod.__name__, op))

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, "shl", ("i", 1))
            self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF,
                             mod.__name__)
            m = run(mod, "shld", ("r", 2), target=4)
            self.assertEqual(m.regs[0], 0x12233445, mod.__name__)
        m = run(fees, "rol", ("i", 1))
        low = DEST & 0xFFFFFFFF
        self.assertEqual(m.regs[0], ((low << 1) | (low >> 31)) & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()

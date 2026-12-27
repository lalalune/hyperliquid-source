#!/usr/bin/env python3
"""Zero-count shifts/rotates in consensus signer front + funding rate (#115).

The signer front body 0x57e8970 uses shifts (48 c1 e8 20 shr rax,32
at 0x57e9203, d3 e3 shl ebx,cl at 0x57e9214); the funding rate body
0x44d8590 uses them too (48 c1 e2 05 shl rdx,5 at 0x44d8675,
41 c1 e0 03 shl r8d,3 at 0x44d8bca). A masked count of 0 makes
SHL/SHR/SAR/ROL/ROR a no-op: the destination, including bits 63:32
of a 32-bit register, and the flags are unchanged. Both
interpreters rewrote the destination unconditionally, so e.g.
shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import consensus_signer_front_115 as signer  # noqa: E402
import funding_rate115 as funding  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000
MODULES = (signer, funding)


def run(mod, op, count, rcx=0):
    machine = mod.Machine(None)
    machine.regs[0] = DEST
    machine.regs[1] = rcx
    machine.cf = machine.zf = machine.sf = True
    machine.step(mod.Insn(ENTRY, 3, op, ("r", 0), count, width=4))
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        for mod in MODULES:
            for op, count in (("shl", ("i", 0)), ("shr", ("i", 32)),
                              ("sar", ("i", 0)), ("rol", ("i", 0)),
                              ("ror", ("i", 32))):
                m = run(mod, op, count)
                self.assertEqual(m.regs[0], DEST, (mod.__name__, op))
                self.assertTrue(m.cf and m.zf and m.sf, (mod.__name__, op))

    def test_zero_count_via_cl_masked_both(self):
        for mod in MODULES:
            m = run(mod, "shl", ("r", 1), rcx=32)
            self.assertEqual(m.regs[0], DEST, mod.__name__)

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, "shl", ("i", 1))
            self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF, mod.__name__)
            m = run(mod, "rol", ("i", 1))
            low = DEST & 0xFFFFFFFF
            self.assertEqual(m.regs[0], ((low << 1) | (low >> 31)) & 0xFFFFFFFF,
                             mod.__name__)


if __name__ == "__main__":
    unittest.main()

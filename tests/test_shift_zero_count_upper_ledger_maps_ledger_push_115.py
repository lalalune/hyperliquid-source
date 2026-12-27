#!/usr/bin/env python3
"""Zero-count shifts/rotates in ledger maps + ledger push (#115).

The ledger-maps SipHash key hasher 0x4717440 uses shifts/rotates
(48 c1 e7 38 shl rdi,0x38 at 0x47174be, 48 c1 c2 0d rol rdx,13 at
0x47174e0); the ledger-push routine 0x3ec8b70 uses them too
(48 c1 e9 39 shr rcx,0x39 at 0x3ec8cba, 48 c1 e0 03 shl rax,3 at
0x3ec8cda). A masked count of 0 makes SHL/SHR/SAR/ROL a no-op: the
destination, including bits 63:32 of a 32-bit register, and the
flags are unchanged. Both interpreters rewrote the destination
unconditionally, so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as maps  # noqa: E402
import ledger_push_115 as push  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000
MODULES = (maps, push)


def run(mod, op, count, rcx=0):
    insns = [
        mod.Insn(ENTRY, 3, op, (("r", 0, 32), count), 32, b"\xc1\xe0\x00"),
        mod.Insn(ENTRY + 3, 1, "ret", (), 64, b"\xc3"),
    ]
    machine = mod.Machine(None, insns)
    machine.regs[0] = DEST
    machine.regs[1] = rcx
    machine.cf = machine.zf = machine.sf = True
    machine.run(ENTRY)
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        for mod in MODULES:
            for op, count in (("shl", ("i", 0)), ("shr", ("i", 32)),
                              ("sar", ("i", 0)), ("rol", ("i", 0))):
                m = run(mod, op, count)
                self.assertEqual(m.regs[0], DEST, (mod.__name__, op))
                self.assertTrue(m.cf and m.zf and m.sf, (mod.__name__, op))

    def test_zero_count_via_cl_masked_both(self):
        for mod in MODULES:
            # shl eax, cl with cl=32 masks to a zero count.
            m = run(mod, "shl", ("r", 1, 8), rcx=32)
            self.assertEqual(m.regs[0], DEST, mod.__name__)

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for mod in MODULES:
            m = run(mod, "shl", ("i", 1))
            self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF, mod.__name__)
            m = run(mod, "rol", ("i", 1))
            self.assertEqual(m.regs[0], ((DEST & 0xFFFFFFFF) << 1 |
                                         ((DEST & 0xFFFFFFFF) >> 31)) & 0xFFFFFFFF,
                             mod.__name__)


if __name__ == "__main__":
    unittest.main()

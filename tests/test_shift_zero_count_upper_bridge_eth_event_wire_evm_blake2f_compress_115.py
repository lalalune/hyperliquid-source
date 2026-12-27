#!/usr/bin/env python3
"""Zero-count shifts/rotates in bridge EthEvent wire + EVM BLAKE2F (#115).

The bridge flat serializer body 0x290ce10 uses shifts (48 c1 e1 06
shl rcx,6 at 0x290f7ee); the BLAKE2F run body 0x5c16650 uses them
too (c1 e5 08 shl ebp,8 at 0x5c16aa8) and the compression body
0x5c38870 uses rotates (49 c1 c4 20 rol r12,32 at 0x5c38a58). A
masked count of 0 makes SHL/SHR/SAR/ROL/ROR a no-op: the
destination, including bits 63:32 of a 32-bit register, and the
flags are unchanged. Both interpreters rewrote the destination
unconditionally, so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bridge_eth_event_wire_115 as bridge  # noqa: E402
import evm_blake2f_compress115 as blake  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000
MODULES = (bridge, blake)


class _Image:
    def relative(self):
        return {}


def run(mod, op, count, rcx=0):
    machine = mod.Machine(_Image())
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

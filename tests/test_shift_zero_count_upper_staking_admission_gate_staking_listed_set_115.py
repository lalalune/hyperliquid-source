#!/usr/bin/env python3
"""Zero-count shifts/rotates in staking admission gate / listed set (#115).

Shifts occur in the named bodies of both tools
(staking_admission_gate115 gate 0x2bdb230: 48 c1 e1 04 shl rcx,4 at
0x2bdcc84; staking_listed_set115 insert 0x148aae0: 48 c1 e1 02
shl rcx,2 at 0x148ab2e).  A masked count of 0 makes
SHL/SHR/SAR/ROL/ROR (and SHLD/SHRD) a no-op: the destination,
including bits 63:32 of a 32-bit register, and the flags are
unchanged.  Both interpreters rewrote the destination
unconditionally, so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_admission_gate115 as admission  # noqa: E402
import staking_listed_set115 as listed  # noqa: E402

MODULES = (admission, listed)
DEST = 0xAABBCCDD11223344


def run(module, code, rcx=0):
    machine = module.Machine(None)
    machine.regs[module.RAX] = DEST
    machine.regs[module.RCX] = rcx
    machine.cf = machine.zf = machine.sf = True
    row = module.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        for module in MODULES:
            for code in ("c1e000", "c1e820", "c1f800", "c1c000", "c1c800"):
                m = run(module, bytes.fromhex(code))  # shl/shr/sar/rol/ror eax,0 (shr imm 32)
                self.assertEqual(m.regs[module.RAX], DEST, (module.__name__, code))
                self.assertTrue(m.cf and m.zf and m.sf, (module.__name__, code))

    def test_zero_count_via_cl_masked_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("d3e0"), rcx=32)  # shl eax, cl ; cl=32 masks to 0
            self.assertEqual(m.regs[module.RAX], DEST, module.__name__)

    def test_zero_count_shld_shrd_r32_both(self):
        for module in MODULES:
            for code, rcx in (("0fa4c800", 0x55667788), ("0fadc8", 0)):  # shld eax,ecx,0 / shrd eax,ecx,cl=0
                m = run(module, bytes.fromhex(code), rcx=rcx)
                self.assertEqual(m.regs[module.RAX], DEST, (module.__name__, code))

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("c1e001"))  # shl eax,1
            self.assertEqual(m.regs[module.RAX], (DEST << 1) & 0xFFFFFFFF, module.__name__)
            m = run(module, bytes.fromhex("0fa4c804"), rcx=0x55667788)  # shld eax,ecx,4
            self.assertEqual(m.regs[module.RAX] >> 32, 0, module.__name__)


if __name__ == "__main__":
    unittest.main()

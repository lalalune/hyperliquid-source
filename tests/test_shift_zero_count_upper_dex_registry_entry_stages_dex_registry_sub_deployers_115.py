#!/usr/bin/env python3
"""Zero-count shifts/rotates in dex-registry entry-stages / sub-deployers (#115).

Both tools run the pinned unsigned-integer writer 0x25e9f10, which uses
66 c1 c2 08 rol dx,8 at 0x25e9f78 and 48 c1 e9 20 shr rcx,32 at
0x25e9faa. A masked count of 0 makes SHL/SHR/SAR/ROL/ROR a no-op: the
destination, including bits 63:32 of a 32-bit register, and the flags
are unchanged. Both interpreters rewrote the destination
unconditionally, so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import dex_registry_entry_stages_115 as stages  # noqa: E402
import dex_registry_sub_deployers_115 as deployers  # noqa: E402

MODULES = (stages, deployers)
DEST = 0xAABBCCDD11223344
ENTRY = 0x100000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - ENTRY
        return self.code[off:off + n].ljust(n, b"\x90")


def run(module, code, rcx=0):
    machine = module.Machine(FakeImage(code + b"\xc3"), set(), {}, {}, set())
    machine.regs[0] = DEST
    machine.regs[1] = rcx
    machine.cf = machine.zf = machine.sf = True
    machine.run(ENTRY)
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        for module in MODULES:
            for code in ("c1e000", "c1e820", "c1c000"):  # shl eax,0 / shr eax,32 / rol eax,0
                m = run(module, bytes.fromhex(code))
                self.assertEqual(m.regs[0], DEST, (module.__name__, code))
                self.assertTrue(m.cf and m.zf and m.sf, (module.__name__, code))

    def test_zero_count_sar_ror_entry_stages(self):
        for code in ("c1f800", "c1c800"):  # sar eax,0 / ror eax,0
            m = run(stages, bytes.fromhex(code))
            self.assertEqual(m.regs[0], DEST, code)
            self.assertTrue(m.cf and m.zf and m.sf, code)

    def test_zero_count_via_cl_masked_entry_stages(self):
        m = run(stages, bytes.fromhex("d3e0"), rcx=32)  # shl eax, cl ; cl=32 masks to 0
        self.assertEqual(m.regs[0], DEST)

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("c1e001"))  # shl eax,1
            self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF, module.__name__)


if __name__ == "__main__":
    unittest.main()

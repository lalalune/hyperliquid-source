#!/usr/bin/env python3
"""Zero-count shifts/rotates in book-insert-ring / mid-market-order-builder (#115).

Shifts occur in the named bodies of both tools (book_insert_ring_115
owner 0x5911890: c1 e1 05 shl ecx,5 at 0x59118ee;
mid_market_order_builder_115 builder 0x58f4c70: 41 c1 fa 0d sar r10d,13
at 0x58f4e91). A masked count of 0 makes SHL/SHR/SAR/ROL/ROR/RCL/RCR
(and SHLD/SHRD) a no-op: the destination, including bits 63:32 of a
32-bit register, and the flags are unchanged. Both interpreters rewrote
the destination unconditionally, so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import book_insert_ring_115 as book  # noqa: E402
import mid_market_order_builder_115 as mid  # noqa: E402

MODULES = (book, mid)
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
            for code in ("c1e000", "c1e820", "c1f800"):  # shl eax,0 / shr eax,32 / sar eax,0
                m = run(module, bytes.fromhex(code))
                self.assertEqual(m.regs[module.RAX], DEST, (module.__name__, code))
                self.assertTrue(m.cf and m.zf and m.sf, (module.__name__, code))

    def test_zero_count_rotate_r32_preserves_destination_mid(self):
        for code in ("c1c000", "c1c800", "c1d000", "c1d800"):  # rol/ror/rcl/rcr eax,0
            m = run(mid, bytes.fromhex(code))
            self.assertEqual(m.regs[mid.RAX], DEST, code)
            self.assertTrue(m.cf and m.zf and m.sf, code)

    def test_zero_count_via_cl_masked_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("d3e0"), rcx=32)  # shl eax, cl ; cl=32 masks to 0
            self.assertEqual(m.regs[module.RAX], DEST, module.__name__)

    def test_zero_count_shld_shrd_r32_both(self):
        for module in MODULES:
            for code in ("0fa4c800", "0facc800"):  # shld/shrd eax,ecx,0
                m = run(module, bytes.fromhex(code), rcx=0x55667788)
                self.assertEqual(m.regs[module.RAX], DEST, (module.__name__, code))

    def test_nonzero_count_r32_still_zero_extends_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("c1e001"))  # shl eax,1
            self.assertEqual(m.regs[module.RAX], (DEST << 1) & 0xFFFFFFFF, module.__name__)
            m = run(module, bytes.fromhex("0fa4c804"), rcx=0x55667788)  # shld eax,ecx,4
            self.assertEqual(m.regs[module.RAX] >> 32, 0, module.__name__)


if __name__ == "__main__":
    unittest.main()

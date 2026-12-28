#!/usr/bin/env python3
"""Zero-count shifts/rotates in vote-weight writer + BOLE index writer (#115).

The vote-weight writer runs the unsigned-integer writer 0x25e9f10
(66 c1 c2 08 rol dx,8 at 0x25e9f78, 48 c1 e9 20 shr rcx,32 at
0x25e9faa); the BOLE index writer 0x36a0200 decodes rol/shl/shr/sar
(and shld/shrd) and its calendar division uses shr. A masked count of
0 makes SHL/SHR/SAR/ROL (and SHLD/SHRD) a no-op: the destination,
including bits 63:32 of a 32-bit register, and the flags are
unchanged. Both interpreters rewrote the destination unconditionally,
so e.g. shl eax,0 zero-extended RAX.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import action_wire_vote_weight_writer_115 as vote  # noqa: E402
import bole_index_writer_115 as bole  # noqa: E402

DEST = 0xAABBCCDD11223344
ENTRY = 0x100000


class VoteImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        off = va - ENTRY
        return self.code[off:off + n].ljust(n, b"\x90")


class BoleImage:
    def __init__(self, code):
        self.blob = code.ljust(64, b"\x90")

    def offset(self, va):
        if not ENTRY <= va < ENTRY + len(self.blob):
            raise bole.EvidenceError("outside fake image")
        return va - ENTRY


def run_vote(code):
    machine = vote.Machine(VoteImage(code + b"\xc3"), {})
    machine.regs[0] = DEST
    machine.cf = machine.zf = machine.sf = True
    machine.run(ENTRY)
    return machine


def run_bole(code, rcx=0):
    machine = bole.Machine(BoleImage(code + b"\xc3"))
    machine.cf = machine.zf = machine.sf = True
    machine.run(ENTRY, {0: DEST, 1: rcx, 2: DEST})
    return machine


class ShiftZeroCountUpper(unittest.TestCase):
    def test_zero_count_r32_preserves_destination_and_flags_both(self):
        # shl eax,0 / shr eax,32 / rol eax,0
        for code in ("c1e000", "c1e820", "c1c000"):
            m = run_vote(bytes.fromhex(code))
            self.assertEqual(m.regs[0], DEST, ("vote", code))
            self.assertTrue(m.cf and m.zf and m.sf, ("vote", code))
            m = run_bole(bytes.fromhex(code))
            self.assertEqual(m.regs[0], DEST, ("bole", code))
            self.assertTrue(m.cf and m.zf and m.sf, ("bole", code))

    def test_zero_count_sar_and_shld_shrd_bole(self):
        # sar eax,0 / shld eax,edx,0 / shrd eax,edx,32
        for code in ("c1f800", "0fa4d000", "0facd020"):
            m = run_bole(bytes.fromhex(code))
            self.assertEqual(m.regs[0], DEST, code)
            self.assertTrue(m.cf and m.zf and m.sf, code)

    def test_zero_count_via_cl_masked_bole(self):
        m = run_bole(bytes.fromhex("d3e0"), rcx=32)  # shl eax, cl ; cl=32 masks to 0
        self.assertEqual(m.regs[0], DEST)

    def test_nonzero_count_r32_still_zero_extends_both(self):
        m = run_vote(bytes.fromhex("c1e001"))  # shl eax,1
        self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF)
        m = run_bole(bytes.fromhex("c1e001"))
        self.assertEqual(m.regs[0], (DEST << 1) & 0xFFFFFFFF)


if __name__ == "__main__":
    unittest.main()

import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# {evex} vpmulhrsw xmm1, xmm2, xmm3 (objdump-verified, EVEX.W=0)
CASE = [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0xCB]
# EVEX.W=1 executes natively with identical results
CASE_W1 = [0x62, 0xF2, 0xED, 0x08, 0x0B, 0xCB]
# vpmulhrsw xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x0B, 0xDC]
# vpmulhrsw xmm1, xmm2, [rcx] / [rcx+16] / [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0x09]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0x49, 0xFF]
# vpmulhrsw xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB2, 0x6D, 0x08, 0x0B, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): word lanes
# src1 16384,-16384,32767,-32768,1000,-1000,1,-1
# src2 16384,16384,32767,-32768,30000,30000,-32768,32767
# dest ((a*b>>14)+1)>>1 truncated: 8192,-8192,32766,
# -32768 (the -32768*-32768 edge),916,-916,-1,-1.
SRC1 = 0xFFFF0001FC1803E880007FFFC0004000
SRC2 = 0x7FFF80007530753080007FFF40004000
EXPECT = 0xFFFFFFFFFC6C039480007FFEE0002000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmulhrsw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhrsw", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhrsw", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.op, row.b),
                                 ("vpmulhrsw", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # EVEX.b memory (both native #UD, no
                # broadcast form), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked, unmodelled),
                # EVEX.V'=0 (src1 xmm18), EVEX.R'=0 (dest
                # xmm17), EVEX.X=0 with mod=3 (src2
                # xmm19), pp none/F3/F2 and mismatched
                # m-mmmm 0F/0F3A/00 (native #UD), opcode
                # 0A (native #UD) and 0C (different
                # instruction), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # and legacy SSSE3 forms (valid, separate
                # variants)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x0B, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x0B, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x0A, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x0B, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x0B, 0xCB],
                            [0x66, 0x0F, 0x38, 0x0B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                m = run(mod, CASE_W1, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT)
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                # dest aliasing src1 (native-verified) and src2
                m = run(mod, [0x62, 0xF2, 0x75, 0x08, 0x0B, 0xCB],
                        {1: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0xDB],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()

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


# {evex} vpmullw/vpmulhw xmm1, xmm2, xmm3 (objdump-verified)
CASE_L = [0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xCB]
CASE_H = [0x62, 0xF1, 0x6D, 0x08, 0xE5, 0xCB]
# EVEX.W=1 is ignored for both (native, same result)
CASE_L_W1 = [0x62, 0xF1, 0xED, 0x08, 0xD5, 0xCB]
CASE_H_W1 = [0x62, 0xF1, 0xED, 0x08, 0xE5, 0xCB]
# vpmullw/vpmulhw xmm11, xmm10, xmm12 (high registers)
HIGH_L = [0x62, 0x51, 0x2D, 0x08, 0xD5, 0xDC]
HIGH_H = [0x62, 0x51, 0x2D, 0x08, 0xE5, 0xDC]
# vpmullw xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16)
MEM_L = [0x62, 0xF1, 0x6D, 0x08, 0xD5, 0x09]
MEM_L16 = [0x62, 0xF1, 0x6D, 0x08, 0xD5, 0x49, 0x01]
# vpmulhw xmm1, xmm2, [rcx-16]
MEM_H16 = [0x62, 0xF1, 0x6D, 0x08, 0xE5, 0x49, 0xFF]
# vpmullw xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_L = [0x62, 0xB1, 0x6D, 0x08, 0xD5, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): signed word lanes
# incl. negatives and extremes, packed LE.
# src1 32767,-32768,0,-1,1000,-1000,20000,-20000
# src2 2,2,-1,32767,1000,1000,-20000,3
# low  0xfffe,0x0000,0x0000,0x8001,0x4240,0xbdc0,0x7c00,0x15a0
# high 0x0000,0xffff,0x0000,0xffff,0x000f,0xfff0,0xe828,0xffff
SRC1 = 0xB1E04E20FC1803E8FFFF000080007FFF
SRC2 = 0x3B1E003E803E87FFFFFFF00020002
EXPECT_L = 0x15A07C00BDC04240800100000000FFFE
EXPECT_H = 0xFFFFE828FFF0000FFFFF0000FFFF0000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_L)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmullw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_H)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmulhw", ("x", 1), ("x", 3), 2))
                # EVEX.W=1 accepted for both, same instruction (native)
                for raw, op in ((CASE_L_W1, "vpmullw"), (CASE_H_W1, "vpmulhw")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 1), ("x", 3), 2))
                for raw, op in ((HIGH_L, "vpmullw"), (HIGH_H, "vpmulhw")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_L)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM_L16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_H16)
                self.assertEqual((row.op, row.b),
                                 ("vpmulhw", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_L)
                self.assertEqual((row.op, row.b),
                                 ("vpmullw", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory (native #UD in EVEX.128), z with
                # aaa=0 (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), pp none/F2/F3 and
                # m-mmmm 0F38/0F3A/00 (native #UD),
                # opcode E4 (vpmulhuw) and D4 (different
                # instruction), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # forms (valid AVX, separate variants)
                for raw in ([0x62, 0xF1, 0x6D, 0x28, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x48, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x68, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x18, 0xD5, 0x09],
                            [0x62, 0xF1, 0x6D, 0x18, 0xE5, 0x09],
                            [0x62, 0xF1, 0x6D, 0x88, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x09, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x89, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x00, 0xD5, 0xCB],
                            [0x62, 0xE1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xB1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0xE5, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0xE5, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xE4, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0xD4, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xCB],
                            [0xC5, 0xE9, 0xD5, 0xCB],
                            [0xC5, 0xE9, 0xE5, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmullw"):
                m = run(mod, CASE_L, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_L)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                m = run(mod, CASE_L_W1, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_L)
            with self.subTest(mod=mod.__name__, op="vpmulhw"):
                m = run(mod, CASE_H, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_H)
                m = run(mod, CASE_H_W1, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_H)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_L, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_L)
                m = run(mod, HIGH_H, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_H)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_L16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_L)
                m = run(mod, MEM_H16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_H)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_L, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_L)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmullw xmm2, xmm2, xmm3; vpmulhw xmm1(=src1 slot), xmm2, xmm3
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0xD5, 0xD3],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[2], EXPECT_L)
                m = run(mod, CASE_H, {1: SRC1, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_H)


if __name__ == "__main__":
    unittest.main()

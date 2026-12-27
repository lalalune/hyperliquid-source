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


# {evex} vpshufb xmm1, xmm2, xmm3 (objdump-verified), W=0 and W=1
CASE = [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB]
CASE_W1 = [0x62, 0xF2, 0xED, 0x08, 0x00, 0xCB]
# vpshufb xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x00, 0xDC]
# vpshufb xmm1, xmm2, [rcx] / [rcx+16] (disp8 scaled by 16) / [rcx-16]
MEM = [0x62, 0xF2, 0x6D, 0x08, 0x00, 0x09]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0x00, 0x49, 0x01]
MEM_N16 = [0x62, 0xF2, 0x6D, 0x08, 0x00, 0x49, 0xFF]
# vpshufb xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB = [0x62, 0xB2, 0x6D, 0x08, 0x00, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): src1 bytes
# 0,1,...,15 and index bytes 15,14,0x80,0,0x8f,1,0x7f,2,
# 3,0xff,4,5,6,7,8,9 give 0f,0e,00,00,00,01,0f,02,03,
# 00,04,05,06,07,08,09 (high-bit index zeroes the byte,
# 0x7f selects src1 byte 15).  W=1 gave the same result.
SRC1 = 0x0F0E0D0C0B0A09080706050403020100
IDX = 0x090807060504FF03027F018F00800E0F
EXPECT = 0x0908070605040003020F010000000E0F


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshufb", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshufb", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshufb", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2, 6))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_N16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.op, row.b),
                                 ("vpshufb", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # memory (native #UD, no broadcast), z
                # with aaa=0 (native #UD), writemask aaa=1
                # and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), pp none/F3/F2 and
                # m-mmmm 0F/0F3A (native #UD), opcode 01
                # (native #UD), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (native-valid, unmodelled)
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x00, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x00, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x00, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x00, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x01, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x00, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x00, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: 0, 2: SRC1, 3: IDX})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], IDX)
                # EVEX.W=1 executes identically natively
                m = run(mod, CASE_W1, {1: 0, 2: SRC1, 3: IDX})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, HIGH, {11: 0, 10: SRC1, 12: IDX})
                self.assertEqual(m.xmm[11], EXPECT)
                # identity index and all-zeroing index
                m = run(mod, CASE, {1: 0, 2: SRC1, 3: SRC1})
                self.assertEqual(m.xmm[1], SRC1)
                m = run(mod, CASE, {1: 0xFF, 2: SRC1,
                                    3: 0x80808080808080808080808080808080})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: IDX})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_N16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: IDX})
                self.assertEqual(m.xmm[1], EXPECT)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: IDX})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpshufb xmm2, xmm2, xmm3 (dest = src1)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xD3],
                        {2: SRC1, 3: IDX})
                self.assertEqual(m.xmm[2], EXPECT)
                # vpshufb xmm3, xmm2, xmm3 (dest = index src)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x00, 0xDB],
                        {2: SRC1, 3: IDX})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()

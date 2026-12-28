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


# {evex} valignd/valignq xmm1, xmm2, xmm3, imm8 (objdump-verified)
CASE_D = [0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0x01]
CASE_Q = [0x62, 0xF3, 0xED, 0x08, 0x03, 0xCB, 0x01]
# valignd/valignq xmm11, xmm10, xmm12 (high registers)
HIGH_D = [0x62, 0x53, 0x2D, 0x08, 0x03, 0xDC, 0x02]
HIGH_Q = [0x62, 0x53, 0xAD, 0x08, 0x03, 0xDC, 0x01]
# valignd xmm1, xmm2, [rcx], 3 / [rcx+16], 1 (disp8 scaled by 16)
MEM_D = [0x62, 0xF3, 0x6D, 0x08, 0x03, 0x09, 0x03]
MEM_D16 = [0x62, 0xF3, 0x6D, 0x08, 0x03, 0x49, 0x01, 0x01]
# valignq xmm1, xmm2, [rcx-16], 1
MEM_Q16 = [0x62, 0xF3, 0xED, 0x08, 0x03, 0x49, 0xFF, 0x01]
# valignq xmm1, xmm2, [rcx+r8], 1 (EVEX.X SIB index extension)
SIB_Q = [0x62, 0xB3, 0xED, 0x08, 0x03, 0x0C, 0x01, 0x01]

# Native vectors (AVX512F/VL execution): src1 dwords
# A0,A1,A2,A3 and src2 dwords B0,B1,B2,B3 (each lane the
# repeated byte, packed LE).  valignd imm8=1 gives
# B1,B2,B3,A0; valignq imm8=1 gives B2,B3,A0,A1; imm8=0
# (and dword imm8=4, qword imm8=2) gives src2, and the
# high imm8 bits are ignored (dword imm8=5 = imm8=1,
# qword imm8=3 = imm8=1).
SRC1 = 0xA3A3A3A3A2A2A2A2A1A1A1A1A0A0A0A0
SRC2 = 0xB3B3B3B3B2B2B2B2B1B1B1B1B0B0B0B0
EXPECT_D1 = 0xA0A0A0A0B3B3B3B3B2B2B2B2B1B1B1B1
EXPECT_Q1 = 0xA1A1A1A1A0A0A0A0B3B3B3B3B2B2B2B2


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # cc packs src1 (low 4 bits) and imm8 (cc >> 4)
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("valignd", ("x", 1), ("x", 3), 2 | 1 << 4, 7, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("valignq", ("x", 1), ("x", 3), 2 | 1 << 4))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("valignd", ("x", 11), ("x", 12), 10 | 2 << 4))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("valignq", ("x", 11), ("x", 12), 10 | 1 << 4))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2 | 3 << 4, 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b),
                                 ("valignq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b),
                                 ("valignq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and dword/qword broadcast
                # memory (native-valid, unmodelled), z
                # with aaa=0 (native #UD), writemask aaa=1
                # and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), pp none/F3/F2 and
                # m-mmmm 0F/0F38 (native #UD), opcode 04
                # (native #UD), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (native #UD)
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x48, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x68, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x18, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x18, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x18, 0x03, 0x09, 0x01],
                            [0x62, 0xF3, 0xED, 0x18, 0x03, 0x09, 0x01],
                            [0x62, 0xF3, 0x6D, 0x88, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x09, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0xED, 0x89, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x00, 0x03, 0xCB, 0x01],
                            [0x62, 0xE3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xB3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6C, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6E, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6F, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF1, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF2, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x62, 0xF3, 0x6D, 0x08, 0x04, 0xCB, 0x01],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x03, 0xCB, 0x01],
                            [0xC4, 0xE3, 0x6D, 0x03, 0xCB, 0x01]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="valignd"):
                m = run(mod, CASE_D, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D1)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                # imm8=0 and imm8=4 give src2; imm8=5 = imm8=1
                for imm, expect in ((0, SRC2), (4, SRC2), (5, EXPECT_D1)):
                    m = run(mod, CASE_D[:-1] + [imm], {1: 0, 2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="valignq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_Q1)
                # imm8=0 and imm8=2 give src2; imm8=3 = imm8=1
                for imm, expect in ((0, SRC2), (2, SRC2), (3, EXPECT_Q1)):
                    m = run(mod, CASE_Q[:-1] + [imm], {1: 0, 2: SRC1, 3: SRC2})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="high"):
                # valignd imm8=2 and valignq imm8=1 both
                # give B2,B3,A0,A1
                m = run(mod, HIGH_D, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_Q1)
                m = run(mod, HIGH_Q, {11: 0, 10: SRC1, 12: SRC2})
                self.assertEqual(m.xmm[11], EXPECT_Q1)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: 0, 2: SRC1}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_D1)
                m = run(mod, MEM_Q16, {1: 0, 2: SRC1}, {1: 0x1010},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_Q1)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_Q, {1: 0, 2: SRC1}, {1: 0x1000, 8: 16},
                        {0x1010: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_Q1)
            with self.subTest(mod=mod.__name__, op="alias"):
                # valignd xmm2, xmm2, xmm3, 1 (dest = src1)
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x03, 0xD3, 0x01],
                        {2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[2], EXPECT_D1)
                # valignq xmm1(=src1 value), xmm2, xmm3, 1
                m = run(mod, CASE_Q, {1: SRC1, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT_Q1)


if __name__ == "__main__":
    unittest.main()

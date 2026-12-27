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


# {evex} vpternlogd/vpternlogq xmm1, xmm2, xmm3, imm8 (objdump-verified)
CASE_D = [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96]
CASE_Q = [0x62, 0xF3, 0xED, 0x08, 0x25, 0xCB, 0x96]
# vpternlogd/vpternlogq xmm11, xmm10, xmm12, 0xE8 (high registers)
HIGH_D = [0x62, 0x53, 0x2D, 0x08, 0x25, 0xDC, 0xE8]
HIGH_Q = [0x62, 0x53, 0xAD, 0x08, 0x25, 0xDC, 0xE8]
# vpternlogd xmm1, xmm2, [rcx], 0x96 / [rcx+16], 0x96 (disp8 x16)
MEM_D = [0x62, 0xF3, 0x6D, 0x08, 0x25, 0x09, 0x96]
MEM_D16 = [0x62, 0xF3, 0x6D, 0x08, 0x25, 0x49, 0x01, 0x96]
# vpternlogq xmm1, xmm2, [rcx-16], 0x96
MEM_Q16 = [0x62, 0xF3, 0xED, 0x08, 0x25, 0x49, 0xFF, 0x96]
# vpternlogq xmm1, xmm2, [rcx+r8], 0x96 (EVEX.X SIB index extension)
SIB_Q = [0x62, 0xB3, 0xED, 0x08, 0x25, 0x0C, 0x01, 0x96]

# Native vectors (AVX512F/VL execution): dest (third
# source) A, src1 B, src2 C.  imm8=0x96 is the xor of
# the three sources, 0xE8 the bitwise majority, 0x00
# gives zero and 0xFF all ones.
A = 0xFF00FF00FF00FF000F0F0F0F0F0F0F0F
B = 0xF0F0F0F0F0F0F0F03333333333333333
C = 0xAAAAAAAA55555555123456789ABCDEF0
EXPECT_96 = 0xA55AA55A5AA55AA52E086A44A680E2CC
EXPECT_E8 = 0xFAA0FAA0F550F5501337173B1B3F1F33


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # cc packs src1 (low 4 bits) and imm8 (cc >> 4)
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpternlogd", ("x", 1), ("x", 3), 2 | 0x96 << 4, 7, 16))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpternlogq", ("x", 1), ("x", 3), 2 | 0x96 << 4))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpternlogd", ("x", 11), ("x", 12), 10 | 0xE8 << 4))
                row = dec(mod, HIGH_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpternlogq", ("x", 11), ("x", 12), 10 | 0xE8 << 4))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2 | 0x96 << 4, 7))
                row = dec(mod, MEM_D16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 8))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b),
                                 ("vpternlogq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_Q)
                self.assertEqual((row.op, row.b),
                                 ("vpternlogq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and dword/qword broadcast
                # memory (native-valid, unmodelled), z
                # with aaa=0 (native #UD), writemask aaa=1
                # and z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), pp none/F3/F2 and
                # m-mmmm 0F/0F38 (native #UD), opcode 24
                # (native #UD), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (native #UD)
                for raw in ([0x62, 0xF3, 0x6D, 0x28, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x48, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x68, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x18, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x18, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x18, 0x25, 0x09, 0x96],
                            [0x62, 0xF3, 0xED, 0x18, 0x25, 0x09, 0x96],
                            [0x62, 0xF3, 0x6D, 0x88, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x09, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0xED, 0x89, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x00, 0x25, 0xCB, 0x96],
                            [0x62, 0xE3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xB3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6C, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6E, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6F, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF1, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF2, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x62, 0xF3, 0x6D, 0x08, 0x24, 0xCB, 0x96],
                            [0x66, 0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0x48, 0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                            [0xC4, 0xE3, 0x6D, 0x25, 0xCB, 0x96]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpternlogd"):
                m = run(mod, CASE_D, {1: A, 2: B, 3: C})
                self.assertEqual(m.xmm[1], EXPECT_96)
                self.assertEqual(m.xmm[2], B)
                self.assertEqual(m.xmm[3], C)
                for imm, expect in ((0xE8, EXPECT_E8), (0x00, 0),
                                    (0xFF, (1 << 128) - 1)):
                    m = run(mod, CASE_D[:-1] + [imm], {1: A, 2: B, 3: C})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="vpternlogq"):
                m = run(mod, CASE_Q, {1: A, 2: B, 3: C})
                self.assertEqual(m.xmm[1], EXPECT_96)
                m = run(mod, CASE_Q[:-1] + [0xE8], {1: A, 2: B, 3: C})
                self.assertEqual(m.xmm[1], EXPECT_E8)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_D, {11: A, 10: B, 12: C})
                self.assertEqual(m.xmm[11], EXPECT_E8)
                m = run(mod, HIGH_Q, {11: A, 10: B, 12: C})
                self.assertEqual(m.xmm[11], EXPECT_E8)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_D16, {1: A, 2: B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: C})
                self.assertEqual(m.xmm[1], EXPECT_96)
                m = run(mod, MEM_Q16, {1: A, 2: B}, {1: 0x1010},
                        {0x1000: C})
                self.assertEqual(m.xmm[1], EXPECT_96)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_Q, {1: A, 2: B}, {1: 0x1000, 8: 16},
                        {0x1010: C})
                self.assertEqual(m.xmm[1], EXPECT_96)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpternlogd xmm2, xmm2, xmm3, 0x96: dest
                # is third source and aliases src1, so
                # result = A xor A xor C = C
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xD3, 0x96],
                        {2: A, 3: C})
                self.assertEqual(m.xmm[2], C)
                # dest aliases src2: A xor B xor A = B
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x25, 0xCB, 0x96],
                        {1: A, 2: B, 3: A})
                self.assertEqual(m.xmm[1], B)


if __name__ == "__main__":
    unittest.main()

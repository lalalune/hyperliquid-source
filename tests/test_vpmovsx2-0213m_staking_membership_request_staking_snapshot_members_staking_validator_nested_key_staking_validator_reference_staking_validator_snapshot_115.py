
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


# {evex} vpmovsxwd/vpmovsxdq xmm1, xmm3 (objdump-verified)
CASE_WD = [0x62, 0xF2, 0x7D, 0x08, 0x23, 0xCB]
CASE_DQ = [0x62, 0xF2, 0x7D, 0x08, 0x25, 0xCB]
# EVEX.W=1 is ignored for vpmovsxwd (native, identical
# result) but native #UD for vpmovsxdq
CASE_WD_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x23, 0xCB]
CASE_DQ_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x25, 0xCB]
# vpmovsxwd/vpmovsxdq xmm11, xmm12 (high registers)
HIGH_WD = [0x62, 0x52, 0x7D, 0x08, 0x23, 0xDC]
HIGH_DQ = [0x62, 0x52, 0x7D, 0x08, 0x25, 0xDC]
# vpmovsxwd xmm1, [rcx] / [rcx+8] (mem64, disp8 scaled by 8) / [rcx-8]
MEM_WD = [0x62, 0xF2, 0x7D, 0x08, 0x23, 0x09]
MEM_WD8 = [0x62, 0xF2, 0x7D, 0x08, 0x23, 0x49, 0x01]
MEM_WD_M8 = [0x62, 0xF2, 0x7D, 0x08, 0x23, 0x49, 0xFF]
# vpmovsxdq xmm1, [rcx+16] (mem64, disp8=2 scaled by 8)
MEM_DQ16 = [0x62, 0xF2, 0x7D, 0x08, 0x25, 0x49, 0x02]
# vpmovsxwd xmm1, [rcx+r8] (EVEX.X SIB index extension)
SIB_WD = [0x62, 0xB2, 0x7D, 0x08, 0x23, 0x0C, 0x01]

# Native vectors (AVX512BW/VL execution): source words
# 7fff 8000 0001 ffff (low to high), garbage above the
# 8 bytes read.
SRC = 0x1122334455667788FFFF000180007FFF
# 4 words sign-extended to dwords 00007fff ffff8000 00000001 ffffffff
EXPECT_WD = 0xFFFFFFFF00000001FFFF800000007FFF
# 2 dwords (80007fff ffff0001) sign-extended to qwords
# ffffffff80007fff ffffffffffff0001
EXPECT_DQ = 0xFFFFFFFFFFFF0001FFFFFFFF80007FFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_WD)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmovsxwd", ("x", 1), ("x", 3), None, 6, 8))
                row = dec(mod, CASE_DQ)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vpmovsxdq", ("x", 1), ("x", 3), None, 8))
                # EVEX.W=1 accepted for vpmovsxwd only (native)
                row = dec(mod, CASE_WD_W1)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmovsxwd", ("x", 1), ("x", 3), None))
                for raw, op in ((HIGH_WD, "vpmovsxwd"), (HIGH_DQ, "vpmovsxdq")):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 12), None))
                row = dec(mod, MEM_WD)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), None))
                row = dec(mod, MEM_WD8)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                row = dec(mod, MEM_WD_M8)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, MEM_DQ16)
                self.assertEqual((row.op, row.b),
                                 ("vpmovsxdq", ("m", 1, None, 1, 16, False)))
                row = dec(mod, SIB_WD)
                self.assertEqual((row.op, row.b),
                                 ("vpmovsxwd", ("m", 1, 8, 1, 0, False)))
                # EVEX.W=1 with vpmovsxdq (native #UD),
                # EVEX.vvvv != 1111 and EVEX.V'=0 (native
                # #UD, no first source), L'L=01/10
                # (ymm/zmm, native-valid) and L'L=11
                # (native #UD), EVEX.b register and memory
                # (native #UD, no broadcast form), z with
                # aaa=0 (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked, unmodelled),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src xmm19+), pp none/F3 (native
                # #UD) and pp F2 (vpmovsdw/vpmovsqd,
                # different instructions), m-mmmm 0F and
                # 0F3A (native #UD), opcode 24 (vpmovsxwq),
                # 33 (vpmovzxwd) and 35 (vpmovzxdq), legacy
                # 66 prefix or REX before EVEX (native
                # #UD), and the VEX forms (valid AVX,
                # separate variants)
                for raw in (CASE_DQ_W1,
                            [0x62, 0xF2, 0x6D, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x00, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x48, 0x25, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x68, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x23, 0x09],
                            [0x62, 0xF2, 0x7D, 0x18, 0x25, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x09, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x89, 0x25, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x08, 0x23, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x25, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x23, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x25, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x23, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x23, 0xCB, 0x00],
                            [0x62, 0xF2, 0x7D, 0x08, 0x24, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x33, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x08, 0x35, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x23, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x23, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x23, 0xCB],
                            [0xC4, 0xE2, 0x79, 0x25, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovsxwd"):
                m = run(mod, CASE_WD, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
                self.assertEqual(m.xmm[3], SRC)
                m = run(mod, CASE_WD_W1, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_WD)
            with self.subTest(mod=mod.__name__, op="vpmovsxdq"):
                m = run(mod, CASE_DQ, {1: 0, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_WD, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_WD)
                m = run(mod, HIGH_DQ, {11: 0, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT_DQ)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+8] disp8=1 scaled by 8, mem64 (native);
                # bytes above the 8 read are garbage
                m = run(mod, MEM_WD8, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1008: 0xA5A5A5A5A5A5A5A5FFFF000180007FFF})
                self.assertEqual(m.xmm[1], EXPECT_WD)
                # [rcx+16] disp8=2 scaled by 8, mem64 (native)
                m = run(mod, MEM_DQ16, {1: 0}, {1: 0x1000},
                        {0x1010: 0xA5A5A5A5A5A5A5A5FFFF000180007FFF})
                self.assertEqual(m.xmm[1], EXPECT_DQ)
                # [rcx+r8] SIB with r8=16 (native form)
                m = run(mod, SIB_WD, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: 0xA5A5A5A5A5A5A5A5FFFF000180007FFF})
                self.assertEqual(m.xmm[1], EXPECT_WD)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovsxwd xmm3, xmm3 (dest aliases source)
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x23, 0xDB], {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT_WD)


if __name__ == "__main__":
    unittest.main()

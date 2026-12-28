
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


# {evex} vpsraw/vpsrad/vpsraq xmm1, xmm2, 3 (objdump-verified);
# dest is EVEX.vvvv, ModRM reg is /4, imm8 follows the operand
CASE_W = [0x62, 0xF1, 0x75, 0x08, 0x71, 0xE2, 0x03]
CASE_D = [0x62, 0xF1, 0x75, 0x08, 0x72, 0xE2, 0x03]
CASE_Q = [0x62, 0xF1, 0xF5, 0x08, 0x72, 0xE2, 0x03]
# EVEX.W=1, EVEX.R=0 and EVEX.R'=0 are ignored for vpsraw (native)
CASE_W_W1 = [0x62, 0xF1, 0xF5, 0x08, 0x71, 0xE2, 0x03]
CASE_W_R0 = [0x62, 0x71, 0x75, 0x08, 0x71, 0xE2, 0x03]
CASE_W_RP0 = [0x62, 0xE1, 0x75, 0x08, 0x71, 0xE2, 0x03]
# vpsraw/vpsrad/vpsraq xmm11, xmm10, 15/31/63 (high registers)
HIGH_W = [0x62, 0xD1, 0x25, 0x08, 0x71, 0xE2, 0x0F]
HIGH_D = [0x62, 0xD1, 0x25, 0x08, 0x72, 0xE2, 0x1F]
HIGH_Q = [0x62, 0xD1, 0xA5, 0x08, 0x72, 0xE2, 0x3F]
# vpsrad xmm1, [rcx], 3 / vpsraw xmm1, [rcx+16], 3 (disp8 x16)
MEM_D = [0x62, 0xF1, 0x75, 0x08, 0x72, 0x21, 0x03]
MEM_W16 = [0x62, 0xF1, 0x75, 0x08, 0x71, 0x61, 0x01, 0x03]
# vpsraq xmm1, [rcx-16], 63
MEM_Q16 = [0x62, 0xF1, 0xF5, 0x08, 0x72, 0x61, 0xFF, 0x3F]
# vpsraw xmm1, [rcx+r8], 0 (EVEX.X SIB index extension)
SIB_W = [0x62, 0xB1, 0x75, 0x08, 0x71, 0x24, 0x01, 0x00]

# Native vectors (AVX512BW/F/VL execution), packed LE.
# words 8001 FFFF 1234 8000 00FF AAAA 5555 0001 >>3, >>15, >>16
SRC_W = 0x00015555AAAA00FF80001234FFFF8001
EXPECT_W3 = 0x00000aaaf555001ff0000246fffff000
EXPECT_W15 = 0x00000000ffff0000ffff0000ffffffff
# dwords 80000001 FFFFFFFF 12345678 0000FFFF >>3, >>31, >>32
SRC_D = 0x0000FFFF12345678FFFFFFFF80000001
EXPECT_D3 = 0x00001fff02468acffffffffff0000000
EXPECT_D31 = 0x0000000000000000ffffffffffffffff
# qwords 8000000000000001 FFFFFFFFFFFFFFFF >>3, >>63, >>64
SRC_Q = 0xFFFFFFFFFFFFFFFF8000000000000001
EXPECT_Q3 = 0xfffffffffffffffff000000000000000
EXPECT_Q63 = 0xffffffffffffffffffffffffffffffff


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_W)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsraw", ("x", 1), ("x", 2), 3, 7, 16))
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsrad", ("x", 1), ("x", 2), 3))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsraq", ("x", 1), ("x", 2), 3))
                for raw in (CASE_W_W1, CASE_W_R0, CASE_W_RP0):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     ("vpsraw", ("x", 1), ("x", 2), 3))
                for raw, op, imm in ((HIGH_W, "vpsraw", 15),
                                     (HIGH_D, "vpsrad", 31),
                                     (HIGH_Q, "vpsraq", 63)):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 11), ("x", 10), imm))
                row = dec(mod, MEM_D)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 3, 7))
                row = dec(mod, MEM_W16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 1, None, 1, 16, False), 3, 8))
                row = dec(mod, MEM_Q16)
                self.assertEqual((row.op, row.b, row.cc),
                                 ("vpsraq", ("m", 1, None, 1, -16, False), 63))
                row = dec(mod, SIB_W)
                self.assertEqual((row.op, row.b, row.cc, row.size),
                                 ("vpsraw", ("m", 1, 8, 1, 0, False), 0, 8))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register and
                # word memory (native #UD), dword/qword
                # broadcast memory (native-valid,
                # unmodelled), z with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1 (native-valid
                # masked, unmodelled), EVEX.V'=0 (dest
                # xmm17+), EVEX.X=0 with mod=3 (src
                # xmm18+), pp none/F2/F3, m-mmmm 0F38/0F3A,
                # dword W=1 and qword W=0 (native #UD),
                # ModRM reg /0 and /3 (native #UD), /2
                # (vpsrlw) and /6 (vpsllw, different
                # instructions), legacy 66 prefix or REX
                # before EVEX (native #UD), and the VEX
                # form (valid AVX, separate variant)
                for raw in ([0x62, 0xF1, 0x75, 0x28, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x48, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x68, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x18, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x18, 0x71, 0x21, 0x03],
                            [0x62, 0xF1, 0x75, 0x18, 0x72, 0x21, 0x03],
                            [0x62, 0xF1, 0xF5, 0x18, 0x72, 0x21, 0x03],
                            [0x62, 0xF1, 0x75, 0x88, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x09, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x89, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x00, 0x71, 0xE2, 0x03],
                            [0x62, 0xA1, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x74, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x76, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0x77, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF2, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF3, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0x62, 0xF1, 0xF5, 0x08, 0x73, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x08, 0x73, 0xE2, 0x03],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xC2, 0x03],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xDA, 0x03],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xD2, 0x03],
                            [0x62, 0xF1, 0x75, 0x08, 0x71, 0xF2, 0x03],
                            [0x66, 0x62, 0xF1, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0x48, 0x62, 0xF1, 0x75, 0x08, 0x71, 0xE2, 0x03],
                            [0xC5, 0xF1, 0x71, 0xE2, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpsraw"):
                m = run(mod, CASE_W, {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                self.assertEqual(m.xmm[2], SRC_W)
                for raw in (CASE_W_W1, CASE_W_R0, CASE_W_RP0):
                    m = run(mod, raw, {1: 0, 2: SRC_W})
                    self.assertEqual(m.xmm[1], EXPECT_W3)
                # count edges: 15, 16 and 255 (sign fill, unmasked)
                m = run(mod, CASE_W[:-1] + [15], {1: 0, 2: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W15)
                for imm in (16, 255):
                    m = run(mod, CASE_W[:-1] + [imm], {1: 0, 2: SRC_W})
                    self.assertEqual(m.xmm[1], EXPECT_W15)
            with self.subTest(mod=mod.__name__, op="vpsrad"):
                m = run(mod, CASE_D, {1: 0, 2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                m = run(mod, CASE_D[:-1] + [31], {1: 0, 2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D31)
                m = run(mod, CASE_D[:-1] + [32], {1: 0, 2: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D31)
            with self.subTest(mod=mod.__name__, op="vpsraq"):
                m = run(mod, CASE_Q, {1: 0, 2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q3)
                m = run(mod, CASE_Q[:-1] + [63], {1: 0, 2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q63)
                m = run(mod, CASE_Q[:-1] + [64], {1: 0, 2: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q63)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_W, {11: 0, 10: SRC_W})
                self.assertEqual(m.xmm[11], EXPECT_W15)
                m = run(mod, HIGH_D, {11: 0, 10: SRC_D})
                self.assertEqual(m.xmm[11], EXPECT_D31)
                m = run(mod, HIGH_Q, {11: 0, 10: SRC_Q})
                self.assertEqual(m.xmm[11], EXPECT_Q63)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_D, {1: 0}, {1: 0x1000}, {0x1000: SRC_D})
                self.assertEqual(m.xmm[1], EXPECT_D3)
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM_W16, {1: 0}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: SRC_W})
                self.assertEqual(m.xmm[1], EXPECT_W3)
                m = run(mod, MEM_Q16, {1: 0}, {1: 0x1010},
                        {0x1000: SRC_Q})
                self.assertEqual(m.xmm[1], EXPECT_Q63)
                # [rcx+r8] SIB with r8=16, count 0 (native form)
                m = run(mod, SIB_W, {1: 0}, {1: 0x1000, 8: 16},
                        {0x1010: SRC_W})
                self.assertEqual(m.xmm[1], SRC_W)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpsraw xmm2, xmm2, 3 (dest aliases src)
                m = run(mod, [0x62, 0xF1, 0x6D, 0x08, 0x71, 0xE2, 0x03],
                        {2: SRC_W})
                self.assertEqual(m.xmm[2], EXPECT_W3)


if __name__ == "__main__":
    unittest.main()

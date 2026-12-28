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


# vcvttps2udq xmm1, xmm2 (objdump-verified EVEX
# form; EVEX.128.66.0F 78 /r W=0)
CASE = [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA]
# vcvttps2udq xmm11, xmm12 (high registers)
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x78, 0xDC]
# vcvttps2udq xmm1, [rcx] / [rcx+16] / [rcx-16]
# (mem128, disp8 scaled by 16)
MEM = [0x62, 0xF1, 0x7C, 0x08, 0x78, 0x09]
MEM16 = [0x62, 0xF1, 0x7C, 0x08, 0x78, 0x49, 0x01]
MEM_16 = [0x62, 0xF1, 0x7C, 0x08, 0x78, 0x49, 0xFF]
# vcvttps2udq xmm1, [rcx+r8] (EVEX.X SIB index)
SIB = [0x62, 0xB1, 0x7C, 0x08, 0x78, 0x0C, 0x01]

# Native vectors: single-precision floats
# truncated to unsigned dwords; indefinite
# is 0xFFFFFFFF.
# [2.9, 3.9, -0.9, 2147483648.0] -> [2, 3, 0, 0x80000000]
SRC = 0x4F000000BF6666664079999A4039999A
EXPECT = 0x80000000000000000000000300000002
# [-1.0, qNaN, inf, -inf] -> indefinite all lanes
SRC2 = 0xFF8000007F8000007FC00001BF800000
EXPECT2 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF
# [4294967040.0, 4294967296.0, -1.9, sNaN]
# -> [0xFFFFFF00, indefinite, indefinite, indefinite]
SRC3 = 0x7F800001BFF333334F8000004F7FFFFF
EXPECT3 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00
# [0.0, -0.0, 1.999, 16777216.0] -> [0, 0, 1, 0x01000000]
SRC4 = 0x4B8000003FFFDF3B8000000000000000
EXPECT4 = 0x01000000000000010000000000000000
# [2.5, 3.5, -2.5, 100.9] -> [2, 3, indefinite, 100]
SRC5 = 0x42C9CCCDC02000004060000040200000
EXPECT5 = 0x00000064FFFFFFFF0000000300000002
EXPECT_ZERO = 0


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vcvttps2udq", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvttps2udq", ("x", 11), ("x", 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm,
                # native-valid) and L'L=11
                # (native #UD), EVEX.b
                # register and memory
                # (native-valid SAE /
                # mem32 broadcast variants),
                # z with aaa=0 (native #UD),
                # writemask aaa=1 and
                # z+aaa=1 (native-valid
                # masked), EVEX.vvvv != 1111,
                # EVEX.U=0, EVEX.V'=0 (native
                # #UD), EVEX.W=1 (packed-
                # double sibling), other pp
                # (scalar converts), m-mmmm
                # 0F38/0F3A/00 (native #UD),
                # opcode 79 (rounding
                # sibling), EVEX.R'=0
                # (dest xmm17+), EVEX.X=0
                # with mod=3 (source
                # xmm18+), reserved EVEX
                # bits and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x28, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x78, 0x09],
                            [0x62, 0xF1, 0x7C, 0x88, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x09, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x89, 0x78, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x78, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x78, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x78, 0xCA],
                            [0x62, 0xF5, 0x7C, 0x08, 0x78, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x78, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: (1 << 128) - 1, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, CASE, {2: SRC2})
                self.assertEqual(m.xmm[1], EXPECT2)
                m = run(mod, CASE, {2: SRC3})
                self.assertEqual(m.xmm[1], EXPECT3)
                m = run(mod, CASE, {2: SRC4})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, CASE, {2: SRC5})
                self.assertEqual(m.xmm[1], EXPECT5)
                m = run(mod, CASE, {2: 0})
                self.assertEqual(m.xmm[1], EXPECT_ZERO)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {}, {1: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {}, {1: 0x1010},
                        {0x1000: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM, {}, {1: 0x1000},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vcvttps2udq xmm2, xmm2
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x78, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)


if __name__ == "__main__":
    unittest.main()

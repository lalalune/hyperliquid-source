import pathlib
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


# vpmovusdb xmm1, xmm2 / vpmovsdb xmm1, xmm2 (EVEX.128, dest is r/m)
CASE_US = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1]
CASE_S = [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1]
# vpmovusdb xmm11, xmm10 (high registers)
HIGH = [0x62, 0x52, 0x7E, 0x08, 0x11, 0xD3]
# vpmovusdb dword [rcx], xmm2 and [rcx+4] (disp8 scaled by 4)
MEM = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x11]
MEM4 = [0x62, 0xF2, 0x7E, 0x08, 0x11, 0x51, 0x01]
# vpmovusdb dword [rcx+r8], xmm2 (EVEX.X SIB index extension)
SIB = [0x62, 0xB2, 0x7E, 0x08, 0x11, 0x14, 0x01]

def dwords(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))

def bytes4(values):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(values))

# Native vectors: unsigned saturation clamps the unsigned dword
# to at most 255, so negative bit patterns saturate to 255;
# signed saturation clamps to -128..127
SRC_US = dwords([0, 1, 255, 256])
EXPECT_US = bytes4([0, 1, 255, 255])
SRC_US_NEG = dwords([-5, 1000, 254, -2147483648])
EXPECT_US_NEG = bytes4([255, 255, 254, 255])
SRC_S = dwords([-1000, -128, 127, 1000])
EXPECT_S = bytes4([-128, -128, 127, 127])
SRC_S_EDGE = dwords([-129, -1, 0, 128])
EXPECT_S_EDGE = bytes4([-128, -1, 0, 127])
ALL_ONES = (1 << 128) - 1


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_US)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vpmovusdb", ("x", 1), ("x", 2), 6, 4))
                row = dec(mod, CASE_S)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsdb", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 10)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("m", 1, None, 1, 0, False), ("x", 2)))
                row = dec(mod, MEM4)
                self.assertEqual((row.a, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, SIB)
                self.assertEqual(row.a, ("m", 1, 8, 1, 0, False))
                # L'L=01/10, pp none/66/F2, m-mmmm 0F3A,
                # EVEX.W=1, EVEX.vvvv != 1111, EVEX.V'=0,
                # z with aaa=0, writemask aaa=1 (unsupported),
                # EVEX.b (no broadcast for this store form),
                # EVEX.R'=0 (source xmm16+), EVEX.X=0 with
                # mod=3 (dest xmm16+), other opcode, legacy
                # prefix or REX before EVEX, and the VEX form
                for raw in ([0x62, 0xF2, 0x7E, 0x28, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x08, 0x11, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x00, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x09, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x11, 0x11],
                            [0x62, 0xE2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x01, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x08, 0x11, 0xD1],
                            [0xC4, 0xE2, 0x7E, 0x11, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="unsigned"):
                # dest preset all-ones: upper bits must zero
                m = run(mod, CASE_US, {1: ALL_ONES, 2: SRC_US})
                self.assertEqual(m.xmm[1], EXPECT_US)
                self.assertEqual(m.xmm[2], SRC_US)
                m = run(mod, CASE_US, {2: SRC_US_NEG})
                self.assertEqual(m.xmm[1], EXPECT_US_NEG)
            with self.subTest(mod=mod.__name__, op="signed"):
                m = run(mod, CASE_S, {1: ALL_ONES, 2: SRC_S})
                self.assertEqual(m.xmm[1], EXPECT_S)
                m = run(mod, CASE_S, {2: SRC_S_EDGE})
                self.assertEqual(m.xmm[1], EXPECT_S_EDGE)
            with self.subTest(mod=mod.__name__, op="mem"):
                filler = sum(0xAA << (8 * i) for i in range(16))
                m = run(mod, MEM, {2: SRC_US}, {1: 0x1000},
                        {0x1000: filler})
                self.assertEqual(m.memory.read(0x1000, 4), EXPECT_US)
                self.assertEqual(m.memory.bytes_at(0x1004, 4),
                                 b"\xaa\xaa\xaa\xaa")
                m = run(mod, MEM4, {2: SRC_US_NEG}, {1: 0x1000},
                        {0x1000: filler})
                self.assertEqual(m.memory.read(0x1004, 4),
                                 EXPECT_US_NEG)
                self.assertEqual(m.memory.bytes_at(0x1000, 4),
                                 b"\xaa\xaa\xaa\xaa")
            with self.subTest(mod=mod.__name__, op="high-and-alias"):
                m = run(mod, HIGH, {10: SRC_US})
                self.assertEqual(m.xmm[11], EXPECT_US)
                # vpmovusdb xmm1, xmm1: dest aliases source
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x11, 0xC9],
                        {1: SRC_US_NEG})
                self.assertEqual(m.xmm[1], EXPECT_US_NEG)
                # vpmovsdb xmm1, xmm1
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x21, 0xC9],
                        {1: SRC_S})
                self.assertEqual(m.xmm[1], EXPECT_S)


if __name__ == "__main__":
    unittest.main()

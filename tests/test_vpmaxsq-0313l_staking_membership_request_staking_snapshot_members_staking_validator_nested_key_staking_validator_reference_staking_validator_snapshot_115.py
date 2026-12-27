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


# vpmaxsq/vpminsq xmm1, xmm2, xmm3 (objdump-verified)
CASE_MAX = [0x62, 0xF2, 0xED, 0x08, 0x3D, 0xCB]
CASE_MIN = [0x62, 0xF2, 0xED, 0x08, 0x39, 0xCB]
# vpmaxsq/vpminsq xmm11, xmm10, xmm12 (high registers)
HIGH_MAX = [0x62, 0x52, 0xAD, 0x08, 0x3D, 0xDC]
HIGH_MIN = [0x62, 0x52, 0xAD, 0x08, 0x39, 0xDC]
# vpmaxsq xmm1, xmm2, [rcx] / [rcx+16] (disp8 x16)
MEM_MAX = [0x62, 0xF2, 0xED, 0x08, 0x3D, 0x09]
MEM_MAX16 = [0x62, 0xF2, 0xED, 0x08, 0x3D, 0x49, 0x01]
# vpminsq xmm1, xmm2, [rcx-16]
MEM_MIN16 = [0x62, 0xF2, 0xED, 0x08, 0x39, 0x49, 0xFF]
# vpmaxsq xmm1, xmm2, [rcx+r8] (EVEX.X SIB index extension)
SIB_MAX = [0x62, 0xB2, 0xED, 0x08, 0x3D, 0x0C, 0x01]

# Native vectors (AVX512F/VL execution): src1 B qword
# lanes (-1, 5), src2 C lanes (1, -5), low lane first.
B = 0x0000000000000005FFFFFFFFFFFFFFFF
C = 0xFFFFFFFFFFFFFFFB0000000000000001
EXPECT_MAX = 0x00000000000000050000000000000001
EXPECT_MIN = 0xFFFFFFFFFFFFFFFBFFFFFFFFFFFFFFFF
# src1 lanes (INT64_MIN, INT64_MAX) vs src2 zero
B2 = 0x7FFFFFFFFFFFFFFF8000000000000000
EXPECT_MAX2 = 0x7FFFFFFFFFFFFFFF0000000000000000
EXPECT_MIN2 = 0x00000000000000008000000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_MAX)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpmaxsq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, CASE_MIN)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpminsq", ("x", 1), ("x", 3), 2))
                row = dec(mod, HIGH_MAX)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpmaxsq", ("x", 11), ("x", 12), 10))
                row = dec(mod, HIGH_MIN)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpminsq", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM_MAX)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2, 6))
                row = dec(mod, MEM_MAX16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_MIN16)
                self.assertEqual((row.op, row.b),
                                 ("vpminsq", ("m", 1, None, 1, -16, False)))
                row = dec(mod, SIB_MAX)
                self.assertEqual((row.op, row.b),
                                 ("vpmaxsq", ("m", 1, 8, 1, 0, False)))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # (native #UD) and qword broadcast memory
                # (native-valid, unmodelled), z with
                # aaa=0 (native #UD), writemask aaa=1 and
                # z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (src1 xmm18+),
                # EVEX.R'=0 (dest xmm17+), EVEX.X=0 with
                # mod=3 (src2 xmm19+), EVEX.W=0
                # (vpmaxsd/vpminsd, native-valid), pp
                # none/F3/F2 (native #UD for pp none),
                # m-mmmm 0F/0F3A (native #UD for 0F),
                # other opcodes 3F/3B (vpmaxuq/vpminuq)
                # and FF (native #UD), legacy 66 prefix
                # or REX before EVEX (native #UD), and
                # the VEX form (native-valid dword form)
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x39, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x39, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x3D, 0x09],
                            [0x62, 0xF2, 0xED, 0x18, 0x39, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x39, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x3D, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x3D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x39, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x3D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x3F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x3B, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0xFF, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x3D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x3D, 0xCB],
                            [0xC4, 0xE2, 0xE9, 0x3D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmaxsq"):
                m = run(mod, CASE_MAX, {2: B, 3: C})
                self.assertEqual(m.xmm[1], EXPECT_MAX)
                self.assertEqual(m.xmm[2], B)
                self.assertEqual(m.xmm[3], C)
                m = run(mod, CASE_MAX, {2: B2, 3: 0})
                self.assertEqual(m.xmm[1], EXPECT_MAX2)
            with self.subTest(mod=mod.__name__, op="vpminsq"):
                m = run(mod, CASE_MIN, {2: B, 3: C})
                self.assertEqual(m.xmm[1], EXPECT_MIN)
                m = run(mod, CASE_MIN, {2: B2, 3: 0})
                self.assertEqual(m.xmm[1], EXPECT_MIN2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH_MAX, {10: B, 12: C})
                self.assertEqual(m.xmm[11], EXPECT_MAX)
                m = run(mod, HIGH_MIN, {10: B, 12: C})
                self.assertEqual(m.xmm[11], EXPECT_MIN)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM_MAX16, {2: B}, {1: 0x1000},
                        {0x1000: 0x55555555555555555555555555555555,
                         0x1010: C})
                self.assertEqual(m.xmm[1], EXPECT_MAX)
                m = run(mod, MEM_MIN16, {2: B}, {1: 0x1010},
                        {0x1000: C})
                self.assertEqual(m.xmm[1], EXPECT_MIN)
                m = run(mod, SIB_MAX, {2: B}, {1: 0x1000, 8: 16},
                        {0x1010: C})
                self.assertEqual(m.xmm[1], EXPECT_MAX)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest aliases src1 / src2
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x3D, 0xD3],
                        {2: B, 3: C})
                self.assertEqual(m.xmm[2], EXPECT_MAX)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x39, 0xC9],
                        {1: C, 2: B})
                self.assertEqual(m.xmm[1], EXPECT_MIN)


if __name__ == "__main__":
    unittest.main()

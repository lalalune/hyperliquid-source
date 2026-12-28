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


# vcvtss2sd xmm1, xmm2, xmm3 unmasked EVEX
# (EVEX.NDS.LIG.F3.0F.W0 5A /r, native-verified;
# aaa=0, vvvv = first source xmm2)
CASE = [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0xCB]
# vcvtss2sd xmm11, xmm12, xmm13 unmasked (high)
HIGH = [0x62, 0x51, 0x1E, 0x08, 0x5A, 0xDD]
# vcvtss2sd xmm1, xmm2, [rcx] / [rcx+4] /
# [rcx-4] / [rcx+8] unmasked (mem32, disp8 x4)
MEM = [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0x09]
MEM4 = [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0x49, 0x01]
MEM_4 = [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0x49, 0xFF]
MEM8 = [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0x49, 0x02]
# vcvtss2sd xmm1, xmm2, [rcx+r8] unmasked (SIB)
SIB = [0x62, 0xB1, 0x6E, 0x08, 0x5A, 0x0C, 0x01]

# Native vectors: first source xmm2 low qword
# ignored, high qword 0x1122334455667788 copied
# to dest bits 127:64; second source low single
# 1.5 (0x3fc00000) widens to double 1.5 in dest
# bits 63:0; old dest not preserved.  Masked
# native probes (aaa != 0, rejected here) showed
# writemask bit 0 selects the low double while
# the high qword is copied regardless.
SRC1 = 0x1122334455667788bbbbbbbbaaaaaaaa
SRC2 = 0x9abcdef012345678deadbeef3fc00000
EXPECT = 0x11223344556677883ff8000000000000
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
ALT = 0x08080808080808080909090909090909
# [rcx] over ALT reads single 0x09090909
EXPECT_ALT = 0x11223344556677883921212120000000
# (second-source single bits, expected dest)
# native pairs: subnormals, infinities,
# qNaN/sNaN (quieted, payload shifted), -0,
# max finite, min normal, +0, -2.25
SPECIALS = (
    (0x00000001, 0x112233445566778836a0000000000000),
    (0x007fffff, 0x1122334455667788380fffffc0000000),
    (0x7f800000, 0x11223344556677887ff0000000000000),
    (0xff800000, 0x1122334455667788fff0000000000000),
    (0x7fc00001, 0x11223344556677887ff8000020000000),
    (0x7f800001, 0x11223344556677887ff8000020000000),
    (0x80000000, 0x11223344556677888000000000000000),
    (0x7f7fffff, 0x112233445566778847efffffe0000000),
    (0x00800000, 0x11223344556677883810000000000000),
    (0x00000000, 0x11223344556677880000000000000000),
    (0xc0100000, 0x1122334455667788c002000000000000),
)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtss2sd", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtss2sd", ("x", 11), ("x", 13), 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 4, False), 7))
                row = dec(mod, MEM_4)
                self.assertEqual(row.b, ("m", 1, None, 1, -4, False))
                row = dec(mod, MEM8)
                self.assertEqual(row.b, ("m", 1, None, 1, 8, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (native-valid, L ignored)
                # and L'L=11 (native #UD), EVEX.b
                # register (native-valid) and memory
                # (native #UD), z with aaa=0 (native
                # #UD), writemask aaa=1 merging and
                # z+aaa=1 zeroing (native-valid
                # masked), EVEX.V'=0, EVEX.R'=0,
                # EVEX.X=0 with mod=3 (xmm16-31),
                # EVEX.W=1 and pp 00/66/F2 (native
                # #UD), m-mmmm 0F38/00/0F3A (native
                # #UD), reserved EVEX bits incl.
                # EVEX.U=0, VEX form (native-valid,
                # separate variant), and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x6E, 0x28, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x48, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x68, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x18, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x18, 0x5A, 0x09],
                            [0x62, 0xF1, 0x6E, 0x88, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x09, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x89, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x00, 0x5A, 0xCB],
                            [0x62, 0xE1, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xB1, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6C, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF0, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF3, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF5, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6A, 0x08, 0x5A, 0xCB],
                            [0xC5, 0xEA, 0x5A, 0xCB],
                            [0x66, 0x62, 0xF1, 0x6E, 0x08, 0x5A, 0xCB],
                            [0x48, 0x62, 0xF1, 0x6E, 0x08, 0x5A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC1)
                self.assertEqual(m.xmm[3], SRC2)
                # flags preserved (preset all, re-step)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECT)
                for bits, want in SPECIALS:
                    m = run(mod, CASE, {1: DEST, 2: SRC1, 3: bits})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC1, 13: SRC2})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT})
                self.assertEqual(m.xmm[1], EXPECT_ALT)
                m = run(mod, MEM4, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT, 0x1004: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_4, {1: DEST, 2: SRC1}, {1: 0x1004},
                        {0x1000: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM8, {1: DEST, 2: SRC1}, {1: 0x1000},
                        {0x1000: ALT, 0x1008: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source (vvvv = xmm1)
                m = run(mod, [0x62, 0xF1, 0x76, 0x08, 0x5A, 0xCB],
                        {1: SRC1, 3: SRC2})
                self.assertEqual(m.xmm[1], EXPECT)
                # dest = second source
                m = run(mod, [0x62, 0xF1, 0x6E, 0x08, 0x5A, 0xC9],
                        {1: SRC2, 2: SRC1})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()

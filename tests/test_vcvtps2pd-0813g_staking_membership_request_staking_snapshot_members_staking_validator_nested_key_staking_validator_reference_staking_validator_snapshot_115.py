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


# vcvtps2pd xmm1, xmm2 unmasked (EVEX.128.0F.W0
# 5A /r, native-verified; aaa=0, vvvv=1111
# reserved, pp=none)
CASE = [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA]
# vcvtps2pd xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7C, 0x08, 0x5A, 0xDC]
# vcvtps2pd xmm1, [rcx] / [rcx+16] / [rcx-16]
# unmasked (disp8 scaled by 8)
MEM = [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0x09]
MEM16 = [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0x49, 0x02]
MEM_16 = [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0x49, 0xFE]
# vcvtps2pd xmm1, [rcx+r8] unmasked (SIB)
SIB = [0x62, 0xB1, 0x7C, 0x08, 0x5A, 0x0C, 0x01]

# Native vectors: source low dwords 1.5f and
# -2.25f (upper 64 bits ignored) widen exactly
# to the doubles 1.5 and -2.25; old dest fully
# overwritten.  Specials native-verified: +inf
# and -0 keep sign, sNaN 0x7f800001 quiets to
# 0x7ff8000020000000 (payload shifted), negative
# qNaN 0xffc12345 -> 0xfff82468a0000000,
# denormal-min 0x00000001 -> 0x36a0000000000000
# and max float 0x7f7fffff ->
# 0x47efffffe0000000.
SRC = 0x2222222211111111c01000003fc00000
EXPECT = 0xc0020000000000003ff8000000000000
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
ALT = 0x08080808080808080909090909090909


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vcvtps2pd", ("x", 1), ("x", 2), None, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vcvtps2pd", ("x", 11), ("x", 12), None))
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
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register and memory (native-valid
                # but not the plain form), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 merging and z+aaa=1 zeroing
                # (native-valid masked), EVEX.V'=0
                # and EVEX.vvvv != 1111 (native
                # #UD), EVEX.R'=0 (dest xmm17),
                # EVEX.X=0 with mod=3 (source
                # xmm18), EVEX.W=1 with pp=none
                # (native #UD), EVEX.W=1 with pp=66
                # (vcvtpd2ps), pp=66/F2 (native
                # #UD), pp=F3 (vcvtss2sd), m-mmmm
                # 0F38/00/0F3A (native #UD), opcode
                # 5B (vcvtdq2ps), reserved EVEX
                # bits incl. EVEX.U=0, and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x7C, 0x28, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x48, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x68, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x18, 0x5A, 0x09],
                            [0x62, 0xF1, 0x7C, 0x88, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x09, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x89, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x00, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x74, 0x08, 0x5A, 0xCA],
                            [0x62, 0xE1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xB1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFC, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0xFD, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF0, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF3, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCA],
                            [0x62, 0xF5, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x62, 0xF1, 0x78, 0x08, 0x5A, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: DEST}, {1: 0x1000},
                        {0x1000: ALT, 0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: DEST}, {1: 0x1010},
                        {0x1000: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="specials"):
                # +inf, -0
                m = run(mod, CASE, {1: DEST,
                                    2: 0x800000007f800000})
                self.assertEqual(m.xmm[1],
                                 0x80000000000000007ff0000000000000)
                # sNaN quieted with payload, negative
                # qNaN payload preserved
                m = run(mod, CASE, {1: DEST,
                                    2: 0xffc123457f800001})
                self.assertEqual(m.xmm[1],
                                 0xfff82468a00000007ff8000020000000)
                # denormal-min and max float widen
                # exactly
                m = run(mod, CASE, {1: DEST,
                                    2: 0x7f7fffff00000001})
                self.assertEqual(m.xmm[1],
                                 0x47efffffe000000036a0000000000000)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x5A, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()

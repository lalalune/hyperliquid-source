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


# vcvtudq2pd xmm1, xmm2 unmasked EVEX.128
# (EVEX.128.F3.0F.W0 7A /r, native-verified;
# pp=F3, W=0, vvvv=1111 reserved, aaa=0)
CASE = [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCA]
# vcvtudq2pd xmm11, xmm12 unmasked (high)
HIGH = [0x62, 0x51, 0x7E, 0x08, 0x7A, 0xDC]
# vcvtudq2pd xmm1, [rcx] / [rcx+8] / [rcx-8]
# unmasked (mem64, disp8 scaled by 8)
MEM = [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0x09]
MEM8 = [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0x49, 0x01]
MEM_8 = [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0x49, 0xFF]
# vcvtudq2pd xmm1, [rcx+r8] unmasked (SIB)
SIB = [0x62, 0xB1, 0x7E, 0x08, 0x7A, 0x0C, 0x01]

# Native vectors: the two unsigned dwords in
# the low 64 bits of the source convert to
# double precision exactly (3 -> 3.0,
# 0xFFFFFFFF -> 4294967295.0); the source
# high 64 bits are ignored and the old dest
# is fully overwritten.
SRC = 0x1122334455667788ffffffff00000003
EXPECT = 0x41efffffffe000004008000000000000
DEST = 0xe7e6e5e4e3e2e1e0d7d6d5d4d3d2d1d0
ALT = 0x00000008000000080000000900000009
EXPECT_ALT = 0x40220000000000004022000000000000
EXPECT_7_1 = 0x3ff0000000000000401c000000000000
# (source low 64 bits, expected dest) native
# pairs: zero/one, values inexact in single
# but exact in double, and the unsigned
# 32-bit boundary
SPECIALS = (
    (0x0000000100000000, 0x3ff00000000000000000000000000000),
    (0x3b9aca0701000001, 0x41cdcd65038000004170000010000000),
    (0xffffffff80000000, 0x41efffffffe0000041e0000000000000),
    (0x0000000700000003, 0x401c0000000000004008000000000000),
)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vcvtudq2pd", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvtudq2pd", ("x", 11), ("x", 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 8, False), 7))
                row = dec(mod, MEM_8)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm forms,
                # native-valid) and L'L=11
                # (native #UD), EVEX.b register
                # and memory broadcast
                # (native-valid), z with aaa=0
                # (native #UD), writemask aaa != 0
                # with or without z
                # (native-valid), EVEX.V'=0
                # (native #UD), EVEX.R'=0 /
                # EVEX.X=0 register source
                # (xmm16-31, native-valid),
                # EVEX.W=1 and pp 66/F2
                # (native-valid siblings), pp=00,
                # vvvv != 1111, EVEX.U=0, m-mmmm
                # other than 0F, reserved EVEX
                # bits (native #UD), another
                # opcode, and a legacy 66 prefix
                # or REX before EVEX (native #UD)
                for raw in ([0x62, 0xF1, 0x7E, 0x28, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x48, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x68, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x18, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x18, 0x7A, 0x09],
                            [0x62, 0xF1, 0x7E, 0x88, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x09, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x89, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x00, 0x7A, 0xCA],
                            [0x62, 0xE1, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x62, 0xB1, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0xFE, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7C, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x06, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7A, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF0, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF3, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x62, 0xF1, 0x7E, 0x08, 0x7B, 0xCA],
                            [0x62, 0xF5, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x66, 0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCA],
                            [0x48, 0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                # flags preserved (preset all, re-step)
                m.cf = m.zf = m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASE))
                self.assertTrue(m.cf and m.zf and m.sf and
                                m.of and m.pf and m.af)
                self.assertEqual(m.xmm[1], EXPECT)
                for value, want in SPECIALS:
                    m = run(mod, CASE, {1: DEST, 2: value})
                    self.assertEqual(m.xmm[1], want)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 12: SRC})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM, {1: DEST}, {1: 0x1000},
                        {0x1000: ALT})
                self.assertEqual(m.xmm[1], EXPECT_ALT)
                m = run(mod, MEM8, {1: DEST}, {1: 0x1000},
                        {0x1000: ALT, 0x1008: 0x0000000100000007})
                self.assertEqual(m.xmm[1], EXPECT_7_1)
                m = run(mod, MEM_8, {1: DEST}, {1: 0x1008},
                        {0x1000: 0x0000000100000007})
                self.assertEqual(m.xmm[1], EXPECT_7_1)
                m = run(mod, SIB, {1: DEST}, {1: 0x1000, 8: 0},
                        {0x1000: ALT})
                self.assertEqual(m.xmm[1], EXPECT_ALT)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT)


if __name__ == "__main__":
    unittest.main()

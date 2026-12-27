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


# vplzcntd xmm1, xmm2 (objdump-verified EVEX
# form; EVEX.128.F3.0F38 44 /r W=0)
CASE = [0x62, 0xF2, 0x7D, 0x08, 0x44, 0xCA]
# vplzcntd xmm11, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x44, 0xDC]
# vplzcntd xmm1, [rcx] / [rcx+16] / [rcx-16]
# (mem128, disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x7D, 0x08, 0x44, 0x09]
MEM16 = [0x62, 0xF2, 0x7D, 0x08, 0x44, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x7D, 0x08, 0x44, 0x49, 0xFF]
# vplzcntd xmm1, [rcx+r8] (EVEX.X SIB index)
SIB = [0x62, 0xB2, 0x7D, 0x08, 0x44, 0x0C, 0x01]

# Native vectors: per-dword leading-zero counts,
# zero dword counts 32.
# dwords 00f00000,80000000,00000001,00000000
# (low to high) -> 8, 0, 31, 32
SRC = (0x00000000 << 96) | (0x00000001 << 64) | (0x80000000 << 32) | 0x00F00000
EXPECT = (32 << 96) | (31 << 64) | (0 << 32) | 8
# dwords 00000001,7fffffff,ffffffff,00010000
# -> 31, 1, 0, 15
SRC2 = (0x00010000 << 96) | (0xFFFFFFFF << 64) | (0x7FFFFFFF << 32) | 0x00000001
EXPECT2 = (15 << 96) | (0 << 64) | (1 << 32) | 31
# all zero -> 32 in every lane
EXPECT_ZERO = (32 << 96) | (32 << 64) | (32 << 32) | 32


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vplzcntd", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vplzcntd", ("x", 11), ("x", 12)))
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
                # register (native #UD) and
                # EVEX.b memory (native
                # dword broadcast), z with
                # aaa=0 (native #UD),
                # writemask aaa=1 and
                # z+aaa=1 (native-valid
                # masked, unmodelled),
                # EVEX.vvvv != 1111,
                # EVEX.U=0, EVEX.V'=0,
                # pp=66/F2/none, m-mmmm
                # 0F/00 (native #UD),
                # m-mmmm 0F3A, EVEX.W=1
                # (vplzcntq), opcode C4
                # (vpconflictd), EVEX.R'=0
                # (dest xmm17+), EVEX.X=0
                # with mod=3 (source
                # xmm18+), reserved EVEX
                # bits and a legacy 66
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x68, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x44, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x89, 0x44, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x79, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x44, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x44, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0xC4, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x44, 0xCA],
                            [0x62, 0xF6, 0x7D, 0x08, 0x44, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x44, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x44, 0xCA]):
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
                # vplzcntd xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x44, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)


if __name__ == "__main__":
    unittest.main()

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


# vpermt2w xmm1, xmm2, xmm3 (objdump-verified;
# EVEX.128.66.0F38.W1 7D /r; dest xmm1 holds the
# first table, xmm2 is the index, xmm3 the second
# table)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB]
# vpermt2w xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x7D, 0xDC]
# vpermt2w xmm1, xmm2, [rcx] / [rcx+16] / [rcx-16]
# (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0xED, 0x08, 0x7D, 0x49, 0xFF]
# vpermt2w xmm1, xmm2, [rcx+r8] (EVEX.X SIB index
# extension)
SIB = [0x62, 0xB2, 0xED, 0x08, 0x7D, 0x0C, 0x01]

# Vectors: index word low 3 bits select the lane,
# bit 3 selects the second table; higher index
# bits are ignored.  Word tables 1111..8888 /
# 9999,aaaa,bbbb,cccc,dddd,eeee,ffff,1110; index
# lanes 0,7,8,15,ffff,fff8,3,800b select 1111,
# 8888,9999,1110,1110,9999,4444,cccc
# (native-verified, register and mem128 forms)
IDX = 0x800B0003FFF8FFFF000F000800070000
TAB1 = 0x88887777666655554444333322221111
TAB2 = 0x1110FFFFEEEEDDDDCCCCBBBBAAAA9999
EXPECT = 0xCCCC4444999911101110999988881111


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermt2w", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermt2w", ("x", 11), ("x", 12), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 1, None, 1, 0, False), 2))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm, native-valid) and
                # L'L=11 (native #UD), EVEX.b register
                # and memory (native #UD; no word
                # broadcast), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked, unmodelled),
                # EVEX.V'=0 (index xmm18+), EVEX.R'=0
                # (dest xmm17+), EVEX.X=0 with mod=3
                # (second table xmm19+), EVEX.W=0
                # (vpermt2b, another instruction), pp
                # none/F3/F2, m-mmmm 0F/0F3A/00 (native
                # #UD), opcodes 7E (vpermt2q, another
                # instruction) and 7C (native #UD),
                # reserved EVEX bits (P1 bit2=0, P0
                # bits) and a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x7D, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x7D, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x7C, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x7D, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: TAB1, 2: IDX, 3: TAB2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], IDX)
                self.assertEqual(m.xmm[3], TAB2)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: TAB1, 10: IDX, 12: TAB2})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # [rcx+16] disp8=1 scaled by 16 (native)
                m = run(mod, MEM16, {1: TAB1, 2: IDX}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: TAB2})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: TAB1, 2: IDX}, {1: 0x1010},
                        {0x1000: TAB2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpermt2w xmm2, xmm2, xmm3 (dest/first
                # table = index) and vpermt2w xmm3,
                # xmm2, xmm3 (dest/first table =
                # second table); all inputs read
                # before dest is written
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xD3],
                        {2: TAB1, 3: TAB2})
                self.assertEqual(m.xmm[2],
                                 0x99998888777766665555444433332222)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xDB],
                        {2: IDX, 3: TAB2})
                self.assertEqual(m.xmm[3],
                                 0xCCCCCCCC999911101110999911109999)


if __name__ == "__main__":
    unittest.main()

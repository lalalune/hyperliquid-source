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


# vpshrdvw xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.128.66.0F38.W1 72 /r)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x72, 0xCB]
# vpshrdvw xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x72, 0xDC]
# vpshrdvw xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x72, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x72, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0xED, 0x08, 0x72, 0x49, 0xFF]
# vpshrdvw xmm1, xmm2, [rcx+r8] (SIB index)
SIB = [0x62, 0xB2, 0xED, 0x08, 0x72, 0x0C, 0x01]

# Vectors (native-verified via intrinsic and
# EVEX byte execution): dest word lanes
# beef/1234/5555/aaaa/8001/00ff/f0f0/0f0f
# shifted right by counts 4/0/15/1/1/0/15/8
# (count words fff4/1230/00ff/ab11/0001/
# 0010/000f/0008, low 4 bits only, so the
# 0010 count masks to 0), high bits filled
# from fill lanes abcd/8001/ffff/0f0f/1234/
# ff00/3333/cccc.
DEST = 0x0F0FF0F000FF8001AAAA55551234BEEF
FILL = 0xCCCC3333FF0012340F0FFFFF8001ABCD
COUNT = 0x0008000F00100001AB1100FF1230FFF4
EXPECT = 0xCC0F666700FF4000D555FFFE1234DBEE


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpshrdvw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpshrdvw", ("x", 11), ("x", 12), 10))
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
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register and memory (both native
                # #UD; no broadcast form), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid
                # masked), EVEX.V'=0, EVEX.R'=0,
                # EVEX.X=0 with mod=3 (xmm16-31),
                # EVEX.W=0 (native #UD), pp
                # none/F3/F2, m-mmmm 0F/0F3A/00
                # (0F3A is vpshrdw imm8), opcode 70
                # with W=1 (vpshldvw) and W=0
                # (native #UD), opcode 71 with
                # W=0/W=1 (vpshldvd/vpshldvq),
                # opcode 72 with W=0 (native #UD),
                # opcode 73
                # with W=0 (vpshrdvd), reserved
                # EVEX bits, and legacy 66 prefix
                # or REX before EVEX
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x72, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x72, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x72, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x72, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x71, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x71, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x70, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x70, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x73, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xFA, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x72, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x72, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x72, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: DEST, 2: FILL, 3: COUNT})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], FILL)
                self.assertEqual(m.xmm[3], COUNT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: DEST, 10: FILL, 12: COUNT})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: DEST, 2: FILL}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: COUNT})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: DEST, 2: FILL}, {1: 0x1010},
                        {0x1000: COUNT})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="countmask"):
                # counts 16/17/255/0xffe8/32/33/
                # 15/1 mask to 0/1/15/8/0/1/15/1
                # (native-verified masking)
                m = run(mod, CASE,
                        {1: 0x12341234123412341234123412341234,
                         2: (1 << 128) - 1,
                         3: 0x0001000F00210020FFE800FF00110010})
                self.assertEqual(m.xmm[1],
                                 0x891AFFFE891A1234FF12FFFE891A1234)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = fill source, dest = count
                # source, fill = count source;
                # inputs read before dest written
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x72, 0xD3],
                        {2: DEST, 3: COUNT})
                self.assertEqual(m.xmm[2],
                                 0xF0FE1E100FFC0005555AAAA1234FBEE)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x72, 0xDB],
                        {2: FILL, 3: DEST})
                self.assertEqual(m.xmm[3],
                                 0x9998F0F0FE004000C3EAFAAA1123579B)
                m = run(mod, [0x62, 0xF2, 0xE5, 0x08, 0x72, 0xCB],
                        {1: DEST, 3: FILL})
                self.assertEqual(m.xmm[1],
                                 0xCCC07E1E00FF48001E1FFFFE891A5E6D)


if __name__ == "__main__":
    unittest.main()


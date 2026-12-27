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


# vpshrdw xmm1, xmm2, xmm3, 4 (objdump-verified
# EVEX form; EVEX.128.66.0F3A.W1 72 /r ib)
CASE = [0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04]
# vpshrdw xmm11, xmm10, xmm12, 15 (high registers)
HIGH = [0x62, 0x53, 0xAD, 0x08, 0x72, 0xDC, 0x0F]
# vpshrdw xmm1, xmm2, [rcx], 0 / [rcx+16], 4 /
# [rcx-16], 4 (disp8 scaled by 16)
MEM = [0x62, 0xF3, 0xED, 0x08, 0x72, 0x09, 0x00]
MEM16 = [0x62, 0xF3, 0xED, 0x08, 0x72, 0x49, 0x01, 0x04]
MEM_16 = [0x62, 0xF3, 0xED, 0x08, 0x72, 0x49, 0xFF, 0x04]
# vpshrdw xmm1, xmm2, [rcx+r8], 1 (SIB index)
SIB = [0x62, 0xB3, 0xED, 0x08, 0x72, 0x0C, 0x01, 0x01]

# Vectors (native-verified via intrinsic
# _mm_shrdi_epi16 and EVEX byte execution):
# source word lanes
# beef/1234/5555/aaaa/8001/00ff/f0f0/0f0f
# shifted right by imm8, high bits filled
# from fill lanes abcd/8001/ffff/0f0f/1234/
# ff00/3333/cccc.  imm8=4 gives
# dbee/1123/f555/faaa/4800/000f/3f0f/c0f0,
# imm8=15 gives
# 579b/0002/fffe/1e1f/2469/fe00/6667/9998,
# imm8=0 and imm8=16 (masked to 0) leave the
# source unchanged, imm8=255 masks to 15.
SOURCE = 0x0F0FF0F000FF8001AAAA55551234BEEF
FILL = 0xCCCC3333FF0012340F0FFFFF8001ABCD
EXPECT4 = 0xC0F03F0F000F4800FAAAF5551123DBEE
EXPECT15 = 0x99986667FE0024691E1FFFFE0002579B


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.target, row.size, row.width),
                                 ("vpshrdw", ("x", 1), ("x", 3), 2,
                                  4, 7, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.target),
                                 ("vpshrdw", ("x", 11), ("x", 12),
                                  10, 15))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc, row.target),
                                 (("x", 1), ("m", 1, None, 1, 0, False),
                                  2, 0))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.target, row.size),
                                 (("m", 1, None, 1, 16, False), 4, 8))
                row = dec(mod, MEM_16)
                self.assertEqual(row.b, ("m", 1, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.target),
                                 (("m", 1, 8, 1, 0, False), 1))
                # L'L=01/10 (ymm/zmm, native-valid)
                # and L'L=11 (native #UD), EVEX.b
                # register and memory (both native
                # #UD; no broadcast form), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid
                # masked), EVEX.V'=0, EVEX.R'=0,
                # EVEX.X=0 with mod=3 (xmm16-31),
                # EVEX.W=0 (native #UD), pp
                # none/F3/F2 (native #UD), m-mmmm
                # 0F (vprolq), 0F38 (vpshrdvw
                # variable form), 00 (native #UD),
                # opcode 70 with W=1 (vpshldw) and
                # W=0 (native #UD), opcode 71 with
                # W=0/W=1 (vpshldd/vpshldq), opcode
                # 73 with W=0/W=1 (vpshrdd/vpshrdq),
                # reserved EVEX bits, and legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x28, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x48, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x68, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x18, 0x72, 0x09, 0x04],
                            [0x62, 0xF3, 0xED, 0x88, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x09, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x89, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x00, 0x72, 0xCB, 0x04],
                            [0x62, 0xE3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xB3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEC, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEE, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xEF, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF1, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF2, 0xED, 0x08, 0x72, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x70, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x71, 0xCB, 0x04],
                            [0x62, 0xF3, 0x6D, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF3, 0xED, 0x08, 0x73, 0xCB, 0x04],
                            [0x62, 0xF7, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xFB, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x62, 0xF3, 0xE9, 0x08, 0x72, 0xCB, 0x04],
                            [0x66, 0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04],
                            [0x48, 0x62, 0xF3, 0xED, 0x08, 0x72, 0xCB, 0x04]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SOURCE, 3: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                self.assertEqual(m.xmm[2], SOURCE)
                self.assertEqual(m.xmm[3], FILL)
            with self.subTest(mod=mod.__name__, op="high15"):
                m = run(mod, HIGH, {10: SOURCE, 12: FILL})
                self.assertEqual(m.xmm[11], EXPECT15)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SOURCE}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, MEM_16, {2: SOURCE}, {1: 0x1010},
                        {0x1000: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, MEM, {2: SOURCE}, {1: 0x1000},
                        {0x1000: FILL})
                self.assertEqual(m.xmm[1], SOURCE)
            with self.subTest(mod=mod.__name__, op="imm-mask"):
                # imm8 0/16 leave source unchanged,
                # imm8 255 masks to 15, imm8 17 to 1
                # (native-verified masking)
                for imm, expect in ((0, SOURCE), (16, SOURCE),
                                    (255, EXPECT15)):
                    raw = CASE[:-1] + [imm]
                    m = run(mod, raw, {2: SOURCE, 3: FILL})
                    self.assertEqual(m.xmm[1], expect)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source, dest = fill source,
                # source = fill source; inputs read
                # before dest written
                m = run(mod, [0x62, 0xF3, 0xF5, 0x08, 0x72, 0xCB, 0x04],
                        {1: SOURCE, 3: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0xED, 0x08, 0x72, 0xC9, 0x04],
                        {2: SOURCE, 1: FILL})
                self.assertEqual(m.xmm[1], EXPECT4)
                m = run(mod, [0x62, 0xF3, 0xE5, 0x08, 0x72, 0xCB, 0x04],
                        {3: FILL})
                self.assertEqual(m.xmm[1],
                                 0xCCCC33330FF04123F0F0FFFF1800DABC)


if __name__ == "__main__":
    unittest.main()


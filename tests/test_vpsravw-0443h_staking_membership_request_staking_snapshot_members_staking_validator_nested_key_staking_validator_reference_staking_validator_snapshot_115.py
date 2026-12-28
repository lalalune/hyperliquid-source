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


# vpsravw xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.128.66.0F38 11 /r, EVEX.W=1)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x11, 0xCB]
# vpsravw xmm11, xmm12, xmm13 (high registers)
HIGH = [0x62, 0x52, 0x9D, 0x08, 0x11, 0xDD]
# vpsravw xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x11, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x11, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0xED, 0x08, 0x11, 0x49, 0xFF]
# vpsravw xmm1, xmm2, [rcx+r8] (SIB index)
SIB = [0x62, 0xB2, 0xED, 0x08, 0x11, 0x0C, 0x01]

# Vectors (native-verified): value word lanes
# -32768,32767,-256,256,-1,0,16384,-16384 with
# count lanes 0,1,4,15,16,17,255,0x8000 (counts
# over 15 capped at 15) give lanes 0x8000,0x3fff,
# 0xfff0,0,0xffff,0,0,0xffff.
SRC = 0xC00040000000FFFF0100FF007FFF8000
OTHER = 0x800000FF00110010000F000400010000
EXPECT = 0xFFFF00000000FFFF0000FFF03FFF8000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpsravw", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpsravw", ("x", 11), ("x", 13), 12))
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
                # #UD, no broadcast form), z with
                # aaa=0 (native #UD), writemask aaa=1
                # and z+aaa=1 (native-valid masked),
                # EVEX.V'=0, EVEX.R'=0, EVEX.X=0 with
                # mod=3 (xmm16-31), EVEX.W=0, pp
                # none/F3/F2, m-mmmm 0F/0F3A/00
                # (native #UD), opcodes 10/12
                # (siblings vpsrlvw/vpsllvw,
                # native-valid) and 13 (native
                # #UD), reserved EVEX bits, and
                # legacy 66 prefix or REX before
                # EVEX (no VEX form exists)
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x11, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x11, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x11, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x11, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x10, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x12, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x13, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x11, 0xCB],
                            [0x62, 0xFA, 0xED, 0x08, 0x11, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x11, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x11, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], OTHER)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC, 13: OTHER})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {2: SRC}, {1: 0x1010},
                        {0x1000: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = value source, dest =
                # count source, both sources
                # same register; inputs read
                # before dest is written
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x11, 0xD3],
                        {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[2], EXPECT)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x11, 0xDB],
                        {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[3], EXPECT)
                m = run(mod, [0x62, 0xF2, 0xE5, 0x08, 0x11, 0xCB],
                        {3: SRC})
                self.assertEqual(m.xmm[1],
                                 0xFFFF00000000FFFF0000FFFF0000FFFF)


if __name__ == "__main__":
    unittest.main()

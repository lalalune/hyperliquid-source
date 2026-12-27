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


# vpermilps xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.128.66.0F38.W0 0C /r; xmm2 is
# the source, xmm3 the control)
CASE = [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xCB]
# vpermilps xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x0C, 0xDC]
# vpermilps xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0x09]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0x49, 0xFF]
# vpermilps xmm1, xmm2, [rcx+r8] (EVEX.X SIB
# index extension)
SIB = [0x62, 0xB2, 0x6D, 0x08, 0x0C, 0x0C, 0x01]

# Vectors: control dword low 2 bits select the
# source dword lane; higher control bits are
# ignored.  Source dwords 11111111,22222222,
# 33333333,44444444; control lanes 0,3,fffffffd,6
# select 11111111,44444444,22222222,33333333
# (native-verified, register and mem128 forms)
SRC = 0x44444444333333332222222211111111
CTRL = 0x00000006FFFFFFFD0000000300000000
EXPECT = 0x33333333222222224444444411111111


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpermilps", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpermilps", ("x", 11), ("x", 12), 10))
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
                # register (native #UD) and memory
                # (native dword broadcast), z with
                # aaa=0 (native #UD), writemask
                # aaa=1 and z+aaa=1 (native-valid
                # masked, unmodelled), EVEX.V'=0
                # (source xmm18+), EVEX.R'=0 (dest
                # xmm17+), EVEX.X=0 with mod=3
                # (control xmm19+), EVEX.W=1
                # (native #UD), pp none/F3/F2,
                # m-mmmm 0F/0F3A/00 (native #UD),
                # opcode 0D/W=1 (vpermilpd, another
                # instruction) and 0B (another
                # instruction), reserved EVEX bits
                # (P1 bit2=0, P0 bits) and a legacy
                # 66 prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x0C, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x0C, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x0D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x0B, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x0C, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SRC, 3: CTRL})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], CTRL)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {10: SRC, 12: CTRL})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: CTRL})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {2: SRC}, {1: 0x1010},
                        {0x1000: CTRL})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = source, dest = control,
                # and source = control; inputs are
                # read before dest is written
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xD3],
                        {2: SRC, 3: CTRL})
                self.assertEqual(m.xmm[2], EXPECT)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x0C, 0xDB],
                        {2: SRC, 3: CTRL})
                self.assertEqual(m.xmm[3], EXPECT)
                m = run(mod, [0x62, 0xF2, 0x65, 0x08, 0x0C, 0xCB],
                        {3: CTRL})
                self.assertEqual(m.xmm[1],
                                 0xFFFFFFFD000000030000000600000000)


if __name__ == "__main__":
    unittest.main()

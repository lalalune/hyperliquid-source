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


# vpblendmq xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.128.66.0F38 64 /r, W=1,
# unmasked aaa=0)
CASE = [0x62, 0xF2, 0xED, 0x08, 0x64, 0xCB]
# vpblendmq xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0xAD, 0x08, 0x64, 0xDC]
# vpblendmq xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0xED, 0x08, 0x64, 0x09]
MEM16 = [0x62, 0xF2, 0xED, 0x08, 0x64, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0xED, 0x08, 0x64, 0x49, 0xFF]
# vpblendmq xmm1, xmm2, [rcx+r8] (EVEX.X SIB
# index extension)
SIB = [0x62, 0xB2, 0xED, 0x08, 0x64, 0x0C, 0x01]

# Vectors (native-verified): with aaa=0 the
# blend selector is all-ones, so dest takes
# every qword lane of the second source (OTHER)
# and no lane of the first source (SRC).
SRC = int.from_bytes(struct.pack(
    "<2Q", 0xA000000000000000, 0xA111111111111111), "little")
OTHER = int.from_bytes(struct.pack(
    "<2Q", 0xB000000000000000, 0xB111111111111111), "little")
EXPECT = OTHER


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpblendmq", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpblendmq", ("x", 11), ("x", 12), 10))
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
                # register (native #UD) and
                # memory (m64 broadcast,
                # native-valid unmodelled), z
                # with aaa=0
                # (native #UD), selector aaa=1 and
                # z+aaa=1 (native-valid masked,
                # unmodelled), EVEX.V'=0 (first
                # source xmm18+), EVEX.R'=0 (dest
                # xmm17+), EVEX.X=0 with mod=3
                # (second source xmm19+), W=0
                # (vpblendmd), pp none/F3/F2,
                # m-mmmm 0F (native-valid
                # separate form), 0F3A/00
                # (native #UD), opcode 65
                # (vblendmpd), 66 (vpblendmw)
                # and 67 (native #UD),
                # reserved EVEX bits (P1 bit2=0, P0
                # bits), a legacy 66 prefix or REX
                # before EVEX, and a VEX form
                for raw in ([0x62, 0xF2, 0xED, 0x28, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x68, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x64, 0x09],
                            [0x62, 0xF2, 0xED, 0x88, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x89, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x64, 0xCB],
                            [0x62, 0xE2, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xB2, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x08, 0x64, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF3, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF0, 0xED, 0x08, 0x64, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x65, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x66, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x67, 0xCB],
                            [0x62, 0xF2, 0xE9, 0x08, 0x64, 0xCB],
                            [0x62, 0xF6, 0xED, 0x08, 0x64, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x08, 0x64, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x64, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x64, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], OTHER)
                # first source contributes no lane
                # and a zero second source zeroes
                # dest (native-verified)
                m = run(mod, CASE, {2: 0, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, CASE, {2: SRC, 3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {10: SRC, 12: OTHER})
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
                # dest = first source (vvvv) and
                # dest = second source (r/m)
                m = run(mod, [0x62, 0xF2, 0xF5, 0x08, 0x64, 0xCB],
                        {1: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, [0x62, 0xF2, 0xED, 0x08, 0x64, 0xC9],
                        {1: OTHER, 2: SRC})
                self.assertEqual(m.xmm[1], OTHER)


if __name__ == "__main__":
    unittest.main()

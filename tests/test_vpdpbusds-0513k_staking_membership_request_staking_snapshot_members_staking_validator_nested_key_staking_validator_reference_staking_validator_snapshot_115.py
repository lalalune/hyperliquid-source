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


# vpdpbusds xmm1, xmm2, xmm3 (objdump-verified
# EVEX form; EVEX.NDS.128.66.0F38.W0 51 /r)
CASE = [0x62, 0xF2, 0x6D, 0x08, 0x51, 0xCB]
# vpdpbusds xmm11, xmm10, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x2D, 0x08, 0x51, 0xDC]
# vpdpbusds xmm1, xmm2, [rcx] / [rcx+16] /
# [rcx-16] (disp8 scaled by 16)
MEM = [0x62, 0xF2, 0x6D, 0x08, 0x51, 0x09]
MEM16 = [0x62, 0xF2, 0x6D, 0x08, 0x51, 0x49, 0x01]
MEM_16 = [0x62, 0xF2, 0x6D, 0x08, 0x51, 0x49, 0xFF]
# vpdpbusds xmm1, xmm2, [rcx+r8] (SIB index)
SIB = [0x62, 0xB2, 0x6D, 0x08, 0x51, 0x0C, 0x01]

# Vectors (native-verified via intrinsic and
# EVEX byte execution): per dword lane the
# accumulator gains sum of unsigned first-source
# bytes times signed second-source bytes,
# saturating; lane2 saturates at 0x7fffffff.
ACC = 0x2A7FFFFFFFFFFFFC1800000064
SRC = 0x50505050A8000FF04030201
OTHER = 0x90909097F7F7F7F03FE64FFFD02FF0A
EXPECT = 0x2A7FFFFFFFFFFFFA3700000066


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.size, row.width),
                                 ("vpdpbusds", ("x", 1), ("x", 3), 2, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vpdpbusds", ("x", 11), ("x", 12), 10))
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
                # (native-valid m32 broadcast,
                # unmodelled), z with aaa=0 (native
                # #UD), writemask aaa=1 and z+aaa=1
                # (native-valid masked), EVEX.V'=0,
                # EVEX.R'=0, EVEX.X=0 with mod=3
                # (xmm16-31), EVEX.W=1 (native #UD),
                # pp none/F3/F2, m-mmmm 0F/0F3A/00,
                # opcode 50 (wrapping vpdpbusd)
                # and 4F (vrsqrt14ss), reserved
                # EVEX bits, legacy 66 prefix or
                # REX before EVEX, and the VEX
                # (AVX-VNNI) form
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x48, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x68, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x51, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x89, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x51, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x51, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF0, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x50, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4F, 0xCB],
                            [0x62, 0xF6, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xFA, 0x6D, 0x08, 0x51, 0xCB],
                            [0x62, 0xF2, 0x69, 0x08, 0x51, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x51, 0xCB],
                            [0x48, 0x62, 0xF2, 0x6D, 0x08, 0x51, 0xCB],
                            [0xC4, 0xE2, 0x6D, 0x51, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {1: ACC, 2: SRC, 3: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], SRC)
                self.assertEqual(m.xmm[3], OTHER)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {11: ACC, 10: SRC, 12: OTHER})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM16, {1: ACC, 2: SRC}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1010: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_16, {1: ACC, 2: SRC}, {1: 0x1010},
                        {0x1000: OTHER})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # dest = first source (acc/src1
                # both ACC), dest = second source
                # (acc/other both ACC), both
                # sources same register; inputs
                # read before dest is written
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x51, 0xD3],
                        {2: ACC, 3: OTHER})
                self.assertEqual(m.xmm[2],
                                 0x1A47FFFFFFF00005F6F0000044C)
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x51, 0xDB],
                        {2: SRC, 3: ACC})
                self.assertEqual(m.xmm[3],
                                 0x2A7FFFFFFF00001376000000C8)
                m = run(mod, [0x62, 0xF2, 0x65, 0x08, 0x51, 0xCB],
                        {1: ACC, 3: OTHER})
                self.assertEqual(m.xmm[1],
                                 0x16E7FFFFFFF00002036FFFFFCD6)


if __name__ == "__main__":
    unittest.main()

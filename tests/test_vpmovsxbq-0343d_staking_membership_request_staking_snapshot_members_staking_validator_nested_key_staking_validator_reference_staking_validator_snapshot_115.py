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


# vpmovsxbq xmm1, xmm2 (objdump-verified EVEX
# form; EVEX.128.66.0F38 22 /r)
CASE = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0xCA]
# EVEX.W=1: ignored natively, identical result
CASE_W1 = [0x62, 0xF2, 0xFD, 0x08, 0x22, 0xCA]
# vpmovsxbq xmm11, xmm12 (high registers)
HIGH = [0x62, 0x52, 0x7D, 0x08, 0x22, 0xDC]
# vpmovsxbq xmm1, [rcx] / [rcx+2] / [rcx-2]
# (mem16, disp8 scaled by 2)
MEM = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0x09]
MEM2 = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0x49, 0x01]
MEM_2 = [0x62, 0xF2, 0x7D, 0x08, 0x22, 0x49, 0xFF]
# vpmovsxbq xmm1, [rcx+r8] (EVEX.X SIB index)
SIB = [0x62, 0xB2, 0x7D, 0x08, 0x22, 0x0C, 0x01]

# Native vectors: low 2 source bytes sign-extend
# to qword lanes, upper source bytes ignored.
# bytes 80,7f (junk above) -> -128, 127
SRC = 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEE7F80
EXPECT = 0x7FFFFFFFFFFFFFFF80
# bytes ff,01 -> -1, 1
SRC2 = 0x9A9A9A9A9A9A9A9A9A9A9A9A9A9A01FF
EXPECT2 = 0x1FFFFFFFFFFFFFFFF


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vpmovsxbq", ("x", 1), ("x", 2), 6, 16))
                row = dec(mod, CASE_W1)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsxbq", ("x", 1), ("x", 2)))
                row = dec(mod, HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vpmovsxbq", ("x", 11), ("x", 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("x", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM2)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 2, False), 7))
                row = dec(mod, MEM_2)
                self.assertEqual(row.b, ("m", 1, None, 1, -2, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                # L'L=01/10 (ymm/zmm dest,
                # native-valid) and L'L=11
                # (native #UD), EVEX.b register
                # and memory (native #UD), z
                # with aaa=0 (native #UD),
                # writemask aaa=1 and z+aaa=1
                # (native-valid masked,
                # unmodelled), EVEX.vvvv != 1111,
                # EVEX.U=0, EVEX.V'=0 (native
                # #UD), EVEX.R'=0 (dest xmm17+),
                # EVEX.X=0 with mod=3 (source
                # xmm18+), pp F2/F3/none (F3 is
                # vpmovsqb), m-mmmm 0F/0F3A/00,
                # opcodes 21 (vpmovsxbd) and 32
                # (vpmovzxbq), reserved EVEX bits
                # and a legacy 66 prefix or REX
                # before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x28, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x48, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x68, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x22, 0x09],
                            [0x62, 0xF2, 0x7D, 0x88, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x09, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x89, 0x22, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x79, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x00, 0x22, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x22, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x08, 0x22, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x21, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x08, 0x32, 0xCA],
                            [0x62, 0xF6, 0x7D, 0x08, 0x22, 0xCA],
                            [0x66, 0x62, 0xF2, 0x7D, 0x08, 0x22, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x08, 0x22, 0xCA]):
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
                m = run(mod, CASE_W1, {2: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM2, {}, {1: 0x1000},
                        {0x1000: 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE,
                         0x1002: 0x7F80})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM_2, {}, {1: 0x1002},
                        {0x1000: 0x7F80})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, MEM, {}, {1: 0x1000},
                        {0x1000: 0x01FF})
                self.assertEqual(m.xmm[1], EXPECT2)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vpmovsxbq xmm2, xmm2
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x22, 0xD2],
                        {2: SRC})
                self.assertEqual(m.xmm[2], EXPECT)


if __name__ == "__main__":
    unittest.main()

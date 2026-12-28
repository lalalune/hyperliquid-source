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


# vcvttss2si ecx, xmm2 (objdump-verified two-byte
# VEX form; VEX.LIG.F3.0F 2C /r, 32-bit dest)
CASE = [0xC5, 0xFA, 0x2C, 0xCA]
# vcvttss2si rcx, xmm2 (three-byte VEX.W=1)
CASE64 = [0xC4, 0xE1, 0xFA, 0x2C, 0xCA]
# vcvttss2si r11d/r11, xmm12 (high registers)
HIGH = [0xC4, 0x41, 0x7A, 0x2C, 0xDC]
HIGH64 = [0xC4, 0x41, 0xFA, 0x2C, 0xDC]
# vcvttss2si ecx, [rcx] / [rcx+8] / [rcx-8]
# (mem32, unscaled disp8)
MEM = [0xC5, 0xFA, 0x2C, 0x09]
MEM8 = [0xC5, 0xFA, 0x2C, 0x49, 0x08]
MEM_8 = [0xC5, 0xFA, 0x2C, 0x49, 0xF8]
# vcvttss2si ecx, [rcx+r8] (VEX.X SIB index) and
# ecx, [r8] (VEX.B extended base)
SIB = [0xC4, 0xA1, 0x7A, 0x2C, 0x0C, 0x01]
BASER8 = [0xC4, 0xC1, 0x7A, 0x2C, 0x08]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


# Native vectors: low-32-bit float converted to a
# signed integer, truncation toward zero; upper
# source bits are a NaN pattern and must be ignored.
GARBAGE = (0x7FF8000000000001 << 64) | 0xFFFFFFFF00000000
SRC = GARBAGE | f32(2.5)          # -> 2 (truncation)
SRC2 = GARBAGE | f32(3.5)         # -> 3 (truncation)
SRC3 = GARBAGE | f32(-2.5)        # -> -2 (truncation)
SRC_NAN = GARBAGE | f32(float("nan"))  # -> indefinite
SRC_BIG = GARBAGE | f32(1e19)     # -> indefinite
# 2147483648.0 is out of 32-bit range
SRC_EDGE32 = GARBAGE | f32(2147483648.0)
# largest float below 2^31
SRC_MAX32 = GARBAGE | f32(2147483520.0)
# largest float below 2^63, and 2^63 itself
SRC_EDGE64 = GARBAGE | 0x5EFFFFFF
SRC_2_63 = GARBAGE | 0x5F000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b,
                                  row.size, row.width),
                                 ("vcvttss2si", ("r", 1), ("x", 2), 4, 4))
                row = dec(mod, CASE64)
                self.assertEqual((row.a, row.b, row.size, row.width),
                                 (("r", 1), ("x", 2), 5, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 11), ("x", 12), 4))
                row = dec(mod, HIGH64)
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 11), ("x", 12), 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("r", 1), ("m", 1, None, 1, 0, False)))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 8, False), 5))
                row = dec(mod, MEM_8)
                self.assertEqual(row.b, ("m", 1, None, 1, -8, False))
                row = dec(mod, SIB)
                self.assertEqual(row.b, ("m", 1, 8, 1, 0, False))
                row = dec(mod, BASER8)
                self.assertEqual(row.b, ("m", 8, None, 1, 0, False))
                # VEX.L=1 (native-valid, L
                # ignored), VEX.vvvv != 1111,
                # pp=66/none (native #UD),
                # pp=F2 (vcvttsd2si), opcode
                # 2D (vcvtss2si), m-mmmm
                # 0F38/0F3A/00 (native #UD),
                # EVEX form, and a legacy
                # F2/66/F3 prefix or REX
                # before VEX (native #UD)
                for raw in ([0xC5, 0xFE, 0x2C, 0xCA],
                            [0xC4, 0xE1, 0x7E, 0x2C, 0xCA],
                            [0xC5, 0xF2, 0x2C, 0xCA],
                            [0xC5, 0x82, 0x2C, 0xCA],
                            [0xC5, 0xF9, 0x2C, 0xCA],
                            [0xC5, 0xF8, 0x2C, 0xCA],
                            [0xC5, 0xFB, 0x2C, 0xCA],
                            [0xC5, 0xFA, 0x2D, 0xCA],
                            [0xC4, 0xE2, 0x7A, 0x2C, 0xCA],
                            [0xC4, 0xE3, 0x7A, 0x2C, 0xCA],
                            [0xC4, 0xE0, 0x7A, 0x2C, 0xCA],
                            [0x62, 0xF1, 0xFA, 0x08, 0x2C, 0xCA],
                            [0xF2, 0xC5, 0xFA, 0x2C, 0xCA],
                            [0x66, 0xC5, 0xFA, 0x2C, 0xCA],
                            [0xF3, 0xC5, 0xFA, 0x2C, 0xCA],
                            [0x48, 0xC5, 0xFA, 0x2C, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASE, {2: SRC}, {1: (1 << 64) - 1})
                self.assertEqual(m.regs[1], 2)
                self.assertEqual(m.xmm[2], SRC)
                m = run(mod, CASE, {2: SRC2}, {1: (1 << 64) - 1})
                self.assertEqual(m.regs[1], 3)
                # 32-bit dest zero-extends
                m = run(mod, CASE, {2: SRC3}, {1: (1 << 64) - 1})
                self.assertEqual(m.regs[1], 0xFFFFFFFE)
                m = run(mod, CASE, {2: SRC_NAN}, {1: (1 << 64) - 1})
                self.assertEqual(m.regs[1], 0x80000000)
                m = run(mod, CASE, {2: SRC_BIG})
                self.assertEqual(m.regs[1], 0x80000000)
                m = run(mod, CASE, {2: SRC_EDGE32})
                self.assertEqual(m.regs[1], 0x80000000)
                m = run(mod, CASE64, {2: SRC3}, {1: (1 << 64) - 1})
                self.assertEqual(m.regs[1], (1 << 64) - 2)
                m = run(mod, CASE64, {2: SRC_EDGE32})
                self.assertEqual(m.regs[1], 0x80000000)
                m = run(mod, CASE64, {2: SRC_EDGE64})
                self.assertEqual(m.regs[1], 0x7FFFFF8000000000)
                m = run(mod, CASE, {2: SRC_MAX32})
                self.assertEqual(m.regs[1], 0x7FFFFF80)
                m = run(mod, CASE64, {2: SRC_2_63})
                self.assertEqual(m.regs[1], 0x8000000000000000)
                m = run(mod, CASE64, {2: SRC_NAN})
                self.assertEqual(m.regs[1], 0x8000000000000000)
            with self.subTest(mod=mod.__name__, op="high"):
                m = run(mod, HIGH, {12: SRC2}, {11: (1 << 64) - 1})
                self.assertEqual(m.regs[11], 3)
                m = run(mod, HIGH64, {12: SRC3})
                self.assertEqual(m.regs[11], (1 << 64) - 2)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, MEM8, {}, {1: 0x1000},
                        {0x1000: (1 << 128) - 1, 0x1008: f32(2.5)})
                self.assertEqual(m.regs[1], 2)
                m = run(mod, MEM_8, {}, {1: 0x1008},
                        {0x1000: f32(3.5)})
                self.assertEqual(m.regs[1], 3)
                m = run(mod, MEM, {}, {1: 0x1000},
                        {0x1000: f32(-2.5)})
                self.assertEqual(m.regs[1], 0xFFFFFFFE)
                m = run(mod, SIB, {}, {1: 0x1000, 8: 8},
                        {0x1008: f32(2.5)})
                self.assertEqual(m.regs[1], 2)
                m = run(mod, BASER8, {}, {8: 0x1000},
                        {0x1000: f32(3.5)})
                self.assertEqual(m.regs[1], 3)


if __name__ == "__main__":
    unittest.main()

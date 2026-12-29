import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re8_quorum_count115  # noqa: E402
import ripemd160_precompile_115  # noqa: E402
import risk_position_update115  # noqa: E402
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402

MODS = (re8_quorum_count115, ripemd160_precompile_115, risk_position_update115, staking_admission_gate115, staking_listed_set115,)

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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0xFFFF] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vcvtusi2ss xmm1, xmm2, eax (aaa=0 only, register source)
def base():
    return [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8]


HIGH = [0x62, 0x51, 0x1E, 0x08, 0x7B, 0xDB]  # xmm11, xmm12, r11d
R8D = [0x62, 0xD1, 0x6E, 0x08, 0x7B, 0xC8]  # xmm1, xmm2, r8d
SRC0 = [0x62, 0xF1, 0x7E, 0x08, 0x7B, 0xC8]  # xmm1, xmm0, eax
ALIAS = [0x62, 0xF1, 0x76, 0x08, 0x7B, 0xC8]  # xmm1, xmm1, eax


def pack_floats(values):
    result = 0
    for lane, value in enumerate(values):
        bits = struct.unpack("<I", struct.pack("<f", value))[0]
        result |= bits << (32 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtusi2ss", ("x", 1), ("r", 0), 2, 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("r", 11), 12))
                row = dec(mod, R8D)
                self.assertEqual(row.b, ("r", 8))
                row = dec(mod, SRC0)
                self.assertEqual(row.cc, 0)
                for raw in ([0x62, 0xF1, 0x6E, 0x0A, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x8A, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x0F, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x88, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x28, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x48, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x68, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x18, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x00, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6D, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6C, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0xEE, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF0, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF2, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF3, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF5, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xE1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xB1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0x08],
                            [0x62, 0xF1, 0x6E, 0x08, 0x7B, 0x49, 0x02],
                            [0x66, 0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8],
                            [0x48, 0x62, 0xF1, 0x6E, 0x08, 0x7B, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: merge source
        # [2, 100, 101, 102], old dest
        # [1, -4, 5, -6]; unsigned eax
        # 0/1/3/0xFFFFFFFF/0x80000000
        # and RNE ties above 2**24 give
        # the low dwords below, bits
        # 127:32 from the merge source,
        # only the low 32 GPR bits read.
        old = pack_floats([1.0, -4.0, 5.0, -6.0])
        s1 = pack_floats([2.0, 100.0, 101.0, 102.0])
        upper = pack_floats([0.0, 100.0, 101.0, 102.0])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, bits in ((0, 0), (1, 0x3F800000),
                                    (3, 0x40400000),
                                    (0xFFFFFFFF, 0x4F800000),
                                    (0x80000000, 0x4F000000),
                                    (16777217, 0x4B800000),
                                    (16777219, 0x4B800002),
                                    (16777221, 0x4B800002),
                                    (123456789, 0x4CEB79A3)):
                    m = run(mod, base(), {1: old, 2: s1},
                            regs={0: value})
                    self.assertEqual(m.xmm[1], upper | bits, value)
                m = run(mod, base(), {1: old, 2: s1},
                        regs={0: 0xDEADBEEF00000003})
                self.assertEqual(m.xmm[1], upper | 0x40400000)
                m = run(mod, R8D, {1: old, 2: s1}, regs={8: 777})
                self.assertEqual(m.xmm[1], upper | 0x44424000)
                m = run(mod, HIGH, {11: old, 12: s1},
                        regs={11: 0xFFFFFFFF})
                self.assertEqual(m.xmm[11], upper | 0x4F800000)
                m = run(mod, ALIAS, {1: pack_floats([2.0, -7.0, 8.0, -9.0])},
                        regs={0: 5})
                self.assertEqual(m.xmm[1],
                                 pack_floats([5.0, -7.0, 8.0, -9.0]))


if __name__ == "__main__":
    unittest.main()

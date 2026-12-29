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


# vcvtsi2ss xmm1, xmm2, eax (aaa=0 only)
def base():
    return [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xC8]


HIGH = [0x62, 0x51, 0x2E, 0x08, 0x2A, 0xCB]  # xmm9, xmm10, r11d
MEM = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x08]  # xmm1, xmm2, [rax]
MEM_D8 = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x48, 0x04]  # [rax+16]
SIB = [0x62, 0xF1, 0x6E, 0x08, 0x2A, 0x4C, 0x88, 0x04]  # [rax+rcx*4+16]
ALIAS = [0x62, 0xF1, 0x76, 0x08, 0x2A, 0xC8]  # xmm1, xmm1, eax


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
                                 ("vcvtsi2ss", ("x", 1), ("r", 0), 2, 6, 4))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("r", 11), 10))
                row = dec(mod, MEM_D8)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, 1, 4, 16, False), 8))
                for raw in ([0x62, 0xF1, 0x6E, 0x0A, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x8A, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x88, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x28, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x48, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x68, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x18, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6E, 0x18, 0x2A, 0x08],
                            [0x62, 0xF1, 0x6E, 0x00, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6D, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6C, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEE, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF0, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF2, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF3, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF5, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x62, 0xE1, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x66, 0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xC8],
                            [0x48, 0x62, 0xF1, 0x6E, 0x08, 0x2A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: first source
        # [2, 100, 101, 102], old dest
        # [1, -4, 5, -6]; eax=-7 gives
        # low -7.0 (bits c0e00000), RNE
        # ties 16777217/16777219 give
        # 4b800000/4b800002, INT_MAX
        # 4f000000, INT_MIN cf000000,
        # bits 127:32 from first source.
        old = pack_floats([1.0, -4.0, 5.0, -6.0])
        s1 = pack_floats([2.0, 100.0, 101.0, 102.0])
        upper = pack_floats([0.0, 100.0, 101.0, 102.0])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, bits in ((-7, 0xC0E00000), (0, 0),
                                    (16777217, 0x4B800000),
                                    (16777219, 0x4B800002),
                                    (2147483647, 0x4F000000),
                                    (-2147483648, 0xCF000000)):
                    m = run(mod, base(), {1: old, 2: s1},
                            regs={0: value & 0xFFFFFFFF})
                    self.assertEqual(m.xmm[1], upper | bits, value)
                m = run(mod, MEM, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1000: (-7) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[1], upper | 0xC0E00000)
                m = run(mod, MEM_D8, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1010: 1000003})
                self.assertEqual(m.xmm[1], upper | 0x49742430)
                m = run(mod, SIB, {1: old, 2: s1},
                        regs={0: 0x1000, 1: 1},
                        mem={0x1014: (-7) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[1], upper | 0xC0E00000)
                m = run(mod, HIGH, {9: old, 10: s1},
                        regs={11: (-7) & 0xFFFFFFFF})
                self.assertEqual(m.xmm[9], upper | 0xC0E00000)
                m = run(mod, ALIAS, {1: pack_floats([2.0, -7.0, 8.0, -9.0])},
                        regs={0: 5})
                self.assertEqual(m.xmm[1],
                                 pack_floats([5.0, -7.0, 8.0, -9.0]))


if __name__ == "__main__":
    unittest.main()

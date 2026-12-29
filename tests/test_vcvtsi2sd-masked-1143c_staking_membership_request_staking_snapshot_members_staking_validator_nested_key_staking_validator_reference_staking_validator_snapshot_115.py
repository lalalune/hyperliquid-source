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


# vcvtsi2sd xmm1, xmm2, rax (aaa=0; no writemask form exists)
BASE = [0x62, 0xF1, 0xEF, 0x08, 0x2A, 0xC8]
HIGH = [0x62, 0x51, 0xAF, 0x08, 0x2A, 0xCB]  # xmm9, xmm10, r11
ALIAS = [0x62, 0xF1, 0xF7, 0x08, 0x2A, 0xC8]  # xmm1, xmm1, rax
MEM = [0x62, 0xF1, 0xEF, 0x08, 0x2A, 0x48, 0x02]  # [rax+16], disp8*8
SIB = [0x62, 0xF1, 0xEF, 0x08, 0x2A, 0x4C, 0x88, 0x02]  # [rax+rcx*4+16]
RIP = [0x62, 0xF1, 0xEF, 0x08, 0x2A, 0x0D, 16, 0, 0, 0]  # [rip+16]


def dbl(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtsi2sd", ("x", 1), ("r", 0), 2, 6, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc), (("x", 9), ("r", 11), 10))
                row = dec(mod, MEM)
                self.assertEqual((row.b, row.size), (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.size), (("m", 0, 1, 4, 16, False), 8))
                row = dec(mod, RIP)
                self.assertEqual((row.b, row.size), (("m", None, None, 1, 26, False), 10))
                for raw in ([0x62, 0xF1, 0xEF, 0x0A, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x8A, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x88, 0x2A, 0xC8],
                            [0x62, 0xF1, 0x6F, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x28, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x48, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x68, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x18, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEF, 0x18, 0x2A, 0x48, 0x02],
                            [0x62, 0xF1, 0xEF, 0x00, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEC, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xED, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEE, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF1, 0xEB, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF0, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF2, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF3, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF5, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xF9, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xE1, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x62, 0xB1, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x66, 0x62, 0xF1, 0xEF, 0x08, 0x2A, 0xC8],
                            [0x48, 0x62, 0xF1, 0xEF, 0x08, 0x2A, 0xC8],
                            [0xF2, 0x62, 0xF1, 0xEF, 0x08, 0x2A, 0xC8]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: old dest [1.0, 100.0],
        # first source [2.0, 100.0]; low qword
        # is the converted int64, bits 127:64
        # copied from the first source.
        old = dbl(1.0) | dbl(100.0) << 64
        s1 = dbl(2.0) | dbl(100.0) << 64
        upper = dbl(100.0) << 64
        cases = [(-3, 0xC008000000000000), (0, 0),
                 ((1 << 53) + 1, 0x4340000000000000),
                 ((1 << 53) + 3, 0x4340000000000002),
                 ((1 << 63) - 1, 0x43E0000000000000),
                 (-(1 << 63), 0xC3E0000000000000)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, bits in cases:
                    m = run(mod, BASE, {1: old, 2: s1}, regs={0: value & (1 << 64) - 1})
                    self.assertEqual(m.xmm[1], upper | bits, value)
                m = run(mod, HIGH, {9: old, 10: s1}, regs={11: (-3) & (1 << 64) - 1})
                self.assertEqual(m.xmm[9], upper | dbl(-3.0))
                m = run(mod, ALIAS, {1: s1}, regs={0: (-3) & (1 << 64) - 1})
                self.assertEqual(m.xmm[1], upper | dbl(-3.0))
                m = run(mod, MEM, {1: old, 2: s1}, regs={0: 0x1000},
                        mem={0x1010: 222})
                self.assertEqual(m.xmm[1], upper | dbl(222.0))
                m = run(mod, SIB, {1: old, 2: s1}, regs={0: 0x1000, 1: 8},
                        mem={0x1000 + 32 + 16: (-7) & (1 << 64) - 1})
                self.assertEqual(m.xmm[1], upper | dbl(-7.0))
                m = run(mod, RIP, {1: old, 2: s1},
                        mem={26: (-7) & (1 << 64) - 1})
                self.assertEqual(m.xmm[1], upper | dbl(-7.0))


if __name__ == "__main__":
    unittest.main()

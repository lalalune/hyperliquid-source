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
    machine.k = [0xFF] * 8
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


# vfpclasssd k1, xmm3, imm8
def base(imm):
    return [0x62, 0xF3, 0xFD, 0x08, 0x67, 0xCB, imm]


HIGH = [0x62, 0xD3, 0xFD, 0x08, 0x67, 0xEB, 0x81]  # k5, xmm11
MEM = [0x62, 0xF3, 0xFD, 0x08, 0x67, 0x08, 0xFF]  # k1, [rax]
MEM8 = [0x62, 0xF3, 0xFD, 0x08, 0x67, 0x48, 0x01, 0xFF]
SIB = [0x62, 0xB3, 0xFD, 0x08, 0x67, 0x14, 0x01, 0x04]  # k2, [rcx+r8]


QNAN = 0x7FF8000000000001
SNAN = 0x7FF0000000000001
PINF = 0x7FF0000000000000
NINF = 0xFFF0000000000000
NZERO = 0x8000000000000000
PDEN = 0x0000000000000001
NDEN = 0x8000000000000001
NEG = 0xBFF8000000000000
POS = 0x3FF8000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0xFF))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vfpclasssd", ("k", 1), ("x", 3), 0xFF, 7, 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 5), ("x", 11), 0x81))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b),
                                 (("k", 1), ("m", 0, None, 1, 0, False)))
                row = dec(mod, MEM8)
                self.assertEqual((row.b, row.size),
                                 (("m", 0, None, 1, 8, False), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 2), ("m", 1, 8, 1, 0, False), 4))
                for raw in ([0x62, 0xF3, 0xFD, 0x09, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x88, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x18, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x18, 0x67, 0x08, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x28, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x48, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x68, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x00, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFC, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFE, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFF, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0x7D, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xF5, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF0, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF1, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF2, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xF3, 0xFD, 0x08, 0x66, 0xCB, 0xFF],
                            [0x62, 0x73, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xE3, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x62, 0xB3, 0xFD, 0x08, 0x67, 0xC9, 0xFF],
                            [0x66, 0x62, 0xF3, 0xFD, 0x08, 0x67, 0xCB, 0xFF],
                            [0x48, 0x62, 0xF3, 0xFD, 0x08, 0x67, 0xCB, 0xFF]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, imm8 bit per class; upper qword ignored
        cases = [(QNAN, [(0xFF, 1), (0, 0), (1, 1), (2, 0), (128, 0)]),
                 (0, [(0xFF, 1), (2, 1), (4, 0)]),
                 (NZERO, [(0xFF, 1), (4, 1), (2, 0)]),
                 (PINF, [(0xFF, 1), (8, 1), (16, 0)]),
                 (NINF, [(0xFF, 1), (16, 1), (8, 0)]),
                 (PDEN, [(0xFF, 1), (32, 1), (64, 0)]),
                 (NDEN, [(0xFF, 1), (32, 1), (64, 1), (0, 0)]),
                 (NEG, [(0xFF, 1), (64, 1), (32, 0)]),
                 (SNAN, [(0xFF, 1), (128, 1), (1, 0)]),
                 (POS, [(0xFF, 0), (0, 0)]),
                 (0x000FFFFFFFFFFFFF, [(0xFF, 1), (32, 1)]),
                 (0x0010000000000000, [(0xFF, 0), (32, 0)])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, imms in cases:
                    for imm, want in imms:
                        m = run(mod, base(imm), {3: src | (QNAN << 64)})
                        self.assertEqual(m.k[1], want, (hex(src), imm))
                m = run(mod, HIGH, {11: SNAN})
                self.assertEqual(m.k[5], 1)
                m = run(mod, MEM, {}, {0: 0x1000}, {0x1000: QNAN})
                self.assertEqual(m.k[1], 1)
                m = run(mod, MEM8, {}, {0: 0x1000},
                        {0x1000: POS, 0x1008: NZERO})
                self.assertEqual(m.k[1], 1)


if __name__ == "__main__":
    unittest.main()

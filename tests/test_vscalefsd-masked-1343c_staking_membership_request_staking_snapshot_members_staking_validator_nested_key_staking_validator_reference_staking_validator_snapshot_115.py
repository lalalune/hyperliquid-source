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
    machine.k = [0xFF] * 8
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


UPPER = 0xAAAAAAAAAAAAAAAA << 64
OLD = (0xDDDDDDDDDDDDDDDD << 64) | 0x1111111111111111
OLDLOW = 0x1111111111111111

BASE = [0x62, 0xF2, 0xED, 0x09, 0x2D, 0xCB]  # xmm1{k1}, xmm2, xmm3
BASEZ = [0x62, 0xF2, 0xED, 0x89, 0x2D, 0xCB]  # {k1}{z}
HIGH = [0x62, 0x52, 0xAD, 0x0F, 0x2D, 0xCB]  # xmm9{k7}, xmm10, xmm11
MEM = [0x62, 0xF2, 0xED, 0x0A, 0x2D, 0x08]  # xmm1{k2}, xmm2, [rax]
MEM8Z = [0x62, 0xF2, 0xED, 0x8A, 0x2D, 0x48, 0x01]  # {k2}{z} [rax+8]
SIB = [0x62, 0xB2, 0xED, 0x09, 0x2D, 0x0C, 0x01]  # {k1} [rcx+r8]
LIG = [0x62, 0xF2, 0xED, 0x29, 0x2D, 0xCB]  # L'L=01 masked
ALIAS1 = [0x62, 0xF2, 0xF5, 0x09, 0x2D, 0xCB]  # xmm1{k1}, xmm1, xmm3
ALIAS1Z = [0x62, 0xF2, 0xF5, 0x89, 0x2D, 0xCB]
ALIAS2 = [0x62, 0xF2, 0xED, 0x09, 0x2D, 0xC9]  # xmm1{k1}, xmm2, xmm1


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vscalefsd_masked", ("x", 1), ("x", 3),
                                  2 | (1 << 12), 6, 8))
                row = dec(mod, BASEZ)
                self.assertEqual(row.cc, 2 | (1 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | (7 << 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | (2 << 12)))
                row = dec(mod, MEM8Z)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 8, False),
                                  2 | (2 << 12) | (1 << 15), 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | (1 << 12)))
                row = dec(mod, LIG)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vscalefsd_masked", ("x", 1), ("x", 3),
                                  2 | (1 << 12)))
                for raw in ([0x62, 0xF2, 0xED, 0x08, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x19, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x19, 0x2D, 0x08],
                            [0x62, 0xF2, 0xED, 0x69, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x01, 0x2D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xEE, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xEF, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF0, 0xED, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF1, 0xED, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF3, 0xED, 0x09, 0x2D, 0xCB],
                            [0x62, 0xF2, 0xED, 0x09, 0x2C, 0xCB],
                            [0x62, 0xE2, 0xED, 0x09, 0x2D, 0xCB],
                            [0x62, 0xB2, 0xED, 0x09, 0x2D, 0xCB],
                            [0x66, 0x62, 0xF2, 0xED, 0x09, 0x2D, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x09, 0x2D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        cases = [(3.0, 2.0, 12.0), (3.0, -2.0, 0.75),
                 (3.0, 2.9, 12.0), (3.0, -2.9, 0.375),
                 (3.0, 0.5, 3.0), (3.0, -0.5, 1.5),
                 (1.5, 1.0, 3.0), (-3.0, 2.0, -12.0),
                 (0.0, 5.0, 0.0), (3.0, 0.0, 3.0),
                 (1.0, -1075.0, 0.0)]
        bit_cases = [(bits(1.0), bits(1023.0), 0x7FE0000000000000),
                     (bits(1.0), bits(1024.0), 0x7FF0000000000000),
                     (bits(1.0), bits(-1022.0), 0x0010000000000000),
                     (bits(1.0), bits(-1074.0), 0x0000000000000001),
                     (bits(1.5), bits(-1075.0), 0x0000000000000001),
                     (bits(3.0), bits(-1076.0), 0x0000000000000001),
                     (1, bits(-1.0), 0),
                     (3, bits(-1.0), 2),
                     (5, bits(-1.0), 2),
                     (7, bits(-1.0), 4),
                     (1, bits(1.0), 2),
                     (0x000FFFFFFFFFFFFF, bits(1.0),
                      0x001FFFFFFFFFFFFE),
                     (0x000FFFFFFFFFFFFF, bits(2.0),
                      0x002FFFFFFFFFFFFE),
                     (0x0010000000000000, bits(-1.0),
                      0x0008000000000000),
                     (0x7FEFFFFFFFFFFFFF, bits(1.0),
                      0x7FF0000000000000),
                     (0x7FEFFFFFFFFFFFFF, bits(-1.0),
                      0x7FDFFFFFFFFFFFFF),
                     (0x8000000000000000, bits(5.0),
                      0x8000000000000000),
                     (0x7FF0000000000001, bits(2.0),
                      0x7FF8000000000001),
                     (bits(3.0), 0x7FF0000000000001,
                      0x7FF8000000000001),
                     (0x7FF0000000000001, 0x7FF8000000000002,
                      0x7FF8000000000001),
                     (0x7FF8000000000002, 0x7FF0000000000001,
                      0x7FF8000000000002),
                     (0xFFF0000000000001, bits(2.0),
                      0xFFF8000000000001),
                     (0x7FF0000000000000, bits(2.0),
                      0x7FF0000000000000),
                     (0xFFF0000000000000, bits(-2.0),
                      0xFFF0000000000000),
                     (bits(3.0), 0x7FF0000000000000,
                      0x7FF0000000000000),
                     (bits(-3.0), 0x7FF0000000000000,
                      0xFFF0000000000000),
                     (bits(3.0), 0xFFF0000000000000, 0),
                     (bits(-3.0), 0xFFF0000000000000,
                      0x8000000000000000),
                     (0, 0x7FF0000000000000, 0xFFF8000000000000),
                     (0x8000000000000000, 0x7FF0000000000000,
                      0xFFF8000000000000),
                     (0x7FF0000000000000, 0xFFF0000000000000,
                      0xFFF8000000000000),
                     (0xFFF0000000000000, 0x7FF0000000000000,
                      0xFFF0000000000000),
                     (0, 0xFFF0000000000000, 0),
                     (bits(3.0), 1, bits(3.0)),
                     (bits(3.0), 0x8000000000000001, bits(1.5)),
                     (bits(1.0), bits(1e10), 0x7FF0000000000000),
                     (bits(1.0), bits(-1e10), 0)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, scale, want in cases:
                    for kval in (1, 3, 0xFF):
                        m = run(mod, BASE,
                                {2: UPPER | bits(value),
                                 3: bits(scale) | (0xBBBBBBBBBBBBBBBB << 64),
                                 1: OLD}, k={1: kval})
                        self.assertEqual(m.xmm[1], UPPER | bits(want),
                                         (value, scale, kval))
                    for kval in (0, 2, 0xFE):
                        m = run(mod, BASE,
                                {2: UPPER | bits(value), 3: bits(scale),
                                 1: OLD}, k={1: kval})
                        self.assertEqual(m.xmm[1], UPPER | OLDLOW,
                                         (value, scale, kval))
                        m = run(mod, BASEZ,
                                {2: UPPER | bits(value), 3: bits(scale),
                                 1: OLD}, k={1: kval})
                        self.assertEqual(m.xmm[1], UPPER,
                                         (value, scale, kval))
                    m = run(mod, BASEZ,
                            {2: UPPER | bits(value), 3: bits(scale), 1: OLD},
                            k={1: 1})
                    self.assertEqual(m.xmm[1], UPPER | bits(want),
                                     (value, scale))
                for src, scale, want in bit_cases:
                    m = run(mod, BASE, {2: UPPER | src, 3: scale, 1: OLD},
                            k={1: 1})
                    self.assertEqual(m.xmm[1], UPPER | want,
                                     (hex(src), hex(scale)))
                    m = run(mod, BASE, {2: UPPER | src, 3: scale, 1: OLD},
                            k={1: 0})
                    self.assertEqual(m.xmm[1], UPPER | OLDLOW,
                                     (hex(src), hex(scale)))
                    m = run(mod, BASEZ, {2: UPPER | src, 3: scale, 1: OLD},
                            k={1: 2})
                    self.assertEqual(m.xmm[1], UPPER,
                                     (hex(src), hex(scale)))
                m = run(mod, HIGH, {10: UPPER | bits(3.0), 11: bits(2.0),
                                    9: OLD}, k={7: 1})
                self.assertEqual(m.xmm[9], UPPER | bits(12.0))
                m = run(mod, HIGH, {10: UPPER | bits(3.0), 11: bits(2.0),
                                    9: OLD}, k={7: 0})
                self.assertEqual(m.xmm[9], UPPER | OLDLOW)
                m = run(mod, MEM, {2: UPPER | bits(3.0), 1: OLD},
                        {0: 0x1000}, {0x1000: bits(2.0)}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(12.0))
                m = run(mod, MEM, {2: UPPER | bits(3.0), 1: OLD},
                        {0: 0x1000}, {0x1000: bits(2.0)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | OLDLOW)
                m = run(mod, MEM8Z, {2: UPPER | bits(3.0), 1: OLD},
                        {0: 0x1000}, {0x1000: bits(9.5), 0x1008: bits(2.0)},
                        k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(12.0))
                m = run(mod, MEM8Z, {2: UPPER | bits(3.0), 1: OLD},
                        {0: 0x1000}, {0x1000: bits(9.5), 0x1008: bits(2.0)},
                        k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
                m = run(mod, ALIAS1,
                        {1: (0xDDDDDDDDDDDDDDDD << 64) | bits(3.0),
                         3: bits(2.0)}, k={1: 1})
                self.assertEqual(m.xmm[1],
                                 (0xDDDDDDDDDDDDDDDD << 64) | bits(12.0))
                m = run(mod, ALIAS1,
                        {1: (0xDDDDDDDDDDDDDDDD << 64) | bits(3.0),
                         3: bits(2.0)}, k={1: 0})
                self.assertEqual(m.xmm[1],
                                 (0xDDDDDDDDDDDDDDDD << 64) | bits(3.0))
                m = run(mod, ALIAS1Z,
                        {1: (0xDDDDDDDDDDDDDDDD << 64) | bits(3.0),
                         3: bits(2.0)}, k={1: 0})
                self.assertEqual(m.xmm[1], 0xDDDDDDDDDDDDDDDD << 64)
                m = run(mod, ALIAS2,
                        {2: UPPER | bits(3.0), 1: bits(2.0)}, k={1: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(12.0))
                m = run(mod, ALIAS2,
                        {2: UPPER | bits(3.0), 1: bits(2.0)}, k={1: 0})
                self.assertEqual(m.xmm[1], UPPER | bits(2.0))


if __name__ == "__main__":
    unittest.main()

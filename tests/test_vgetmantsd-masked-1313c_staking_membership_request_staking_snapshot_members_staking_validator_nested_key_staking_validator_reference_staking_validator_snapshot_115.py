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
SRC1 = UPPER | 0x1234567890ABCDEF
OLD = (0xDDDDDDDDDDDDDDDD << 64) | 0x1111111111111111
OLDLOW = 0x1111111111111111


# vgetmantsd xmm1{k1}, xmm2, xmm3, imm8 (merging)
def base(imm):
    return [0x62, 0xF3, 0xED, 0x09, 0x27, 0xCB, imm]


def basez(imm):  # zeroing
    return [0x62, 0xF3, 0xED, 0x89, 0x27, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x27, 0xCB, 9]  # xmm9{k7}, xmm10, xmm11, 9
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x27, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
MEM8Z = [0x62, 0xF3, 0xED, 0x8A, 0x27, 0x48, 0x01, 2]  # {k2}{z} [rax+8], 2
SIB = [0x62, 0xB3, 0xED, 0x09, 0x27, 0x0C, 0x01, 4]  # {k1} [rcx+r8], 4
LIG = [0x62, 0xF3, 0xED, 0x29, 0x27, 0xCB, 0]  # L'L=01 masked, same scalar
ALIAS1 = [0x62, 0xF3, 0xF5, 0x09, 0x27, 0xCB, 0]  # xmm1{k1}, xmm1, xmm3, 0
ALIAS1Z = [0x62, 0xF3, 0xF5, 0x89, 0x27, 0xCB, 0]
ALIAS2 = [0x62, 0xF3, 0xED, 0x09, 0x27, 0xC9, 0]  # xmm1{k1}, xmm2, xmm1, 0


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetmantsd_masked", ("x", 1), ("x", 3),
                                  2 | (1 << 12), 7, 8))
                row = dec(mod, basez(0xAB))
                self.assertEqual(row.cc, 2 | (0xAB << 4) | (1 << 12) | (1 << 15))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11),
                                  10 | (9 << 4) | (7 << 12)))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 | (1 << 4) | (2 << 12)))
                row = dec(mod, MEM8Z)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 8, False),
                                  2 | (2 << 4) | (2 << 12) | (1 << 15), 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False),
                                  2 | (4 << 4) | (1 << 12)))
                row = dec(mod, LIG)
                self.assertEqual((row.op, row.a, row.b, row.cc),
                                 ("vgetmantsd_masked", ("x", 1), ("x", 3),
                                  2 | (1 << 12)))
                # unmasked, z without mask, EVEX.b reg/mem,
                # L'L=11, V'=0 (src1 xmm18), W=0 (masked
                # vgetmantss), pp none/F3/F2, m-mmmm
                # 00/0F/0F38, opcode 26, dest xmm17, src2
                # xmm19, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x19, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x19, 0x27, 0x08, 0],
                            [0x62, 0xF3, 0xED, 0x69, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x01, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xEC, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x09, 0x26, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x09, 0x27, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x09, 0x27, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors; dest upper qword always from
        # src1, low qword computed / preserved / zeroed
        # by writemask bit 0 and z; src2 upper ignored
        cases = [(3.0, [(0, 1.5), (1, 0.75), (2, 0.75), (3, 0.75),
                        (4, 1.5), (0x10, 1.5), (0xFF, 0.75)]),
                 (5.0, [(0, 1.25), (1, 1.25), (2, 0.625), (3, 1.25)]),
                 (-3.0, [(0, -1.5), (1, -0.75), (4, 1.5)]),
                 (6.0, [(0, 1.5), (1, 1.5), (3, 0.75)]),
                 (0.75, [(0, 1.5), (1, 0.75)]),
                 (1.5, [(0, 1.5), (3, 0.75)]),
                 (2.0, [(0, 1.0), (1, 0.5), (3, 1.0)]),
                 (12.5, [(0, 1.5625), (1, 0.78125)])]
        bit_cases = [(0xBFF8000000000000, [(8, 0xFFF8000000000000),
                                           (12, 0xFFF8000000000000)]),
                     (0x7FF0000000000001, [(0, 0x7FF8000000000001),
                                           (12, 0x7FF8000000000001)]),
                     (0xFFF0000000000001, [(12, 0xFFF8000000000001)]),
                     (0x7FF0000000000000, [(0, 0x3FF0000000000000)]),
                     (0xFFF0000000000000, [(0, 0xBFF0000000000000),
                                           (8, 0xFFF8000000000000)]),
                     (0x0000000000000000, [(0, 0x3FF0000000000000)]),
                     (0x8000000000000000, [(0, 0xBFF0000000000000),
                                           (8, 0xBFF0000000000000),
                                           (12, 0x3FF0000000000000)]),
                     (0x0000000000000001, [(0, 0x3FF0000000000000),
                                           (2, 0x3FE0000000000000)]),
                     (0x000FFFFFFFFFFFFF, [(0, 0x3FFFFFFFFFFFFFFE),
                                           (1, 0x3FEFFFFFFFFFFFFE)]),
                     (0x8000000000000001, [(8, 0xFFF8000000000000)]),
                     (0x7FEFFFFFFFFFFFFF, [(0, 0x3FFFFFFFFFFFFFFF)])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, imms in cases:
                    for imm, want in imms:
                        for kval in (1, 3, 0xFF):
                            m = run(mod, base(imm),
                                    {2: SRC1,
                                     3: bits(value) | (0xBBBBBBBBBBBBBBBB << 64),
                                     1: OLD}, k={1: kval})
                            self.assertEqual(m.xmm[1], UPPER | bits(want),
                                             (value, imm, kval))
                        for kval in (0, 2, 0xFE):
                            m = run(mod, base(imm),
                                    {2: SRC1, 3: bits(value), 1: OLD},
                                    k={1: kval})
                            self.assertEqual(m.xmm[1], UPPER | OLDLOW,
                                             (value, imm, kval))
                            m = run(mod, basez(imm),
                                    {2: SRC1, 3: bits(value), 1: OLD},
                                    k={1: kval})
                            self.assertEqual(m.xmm[1], UPPER,
                                             (value, imm, kval))
                        m = run(mod, basez(imm),
                                {2: SRC1, 3: bits(value), 1: OLD}, k={1: 1})
                        self.assertEqual(m.xmm[1], UPPER | bits(want),
                                         (value, imm))
                for src, imms in bit_cases:
                    for imm, want in imms:
                        m = run(mod, base(imm), {2: SRC1, 3: src, 1: OLD},
                                k={1: 1})
                        self.assertEqual(m.xmm[1], UPPER | want,
                                         (hex(src), imm))
                        m = run(mod, base(imm), {2: SRC1, 3: src, 1: OLD},
                                k={1: 0})
                        self.assertEqual(m.xmm[1], UPPER | OLDLOW,
                                         (hex(src), imm))
                m = run(mod, HIGH, {10: SRC1, 11: bits(-3.0), 9: OLD},
                        k={7: 1})
                self.assertEqual(m.xmm[9], UPPER | 0xFFF8000000000000)
                m = run(mod, HIGH, {10: SRC1, 11: bits(-3.0), 9: OLD},
                        k={7: 0})
                self.assertEqual(m.xmm[9], UPPER | OLDLOW)
                m = run(mod, MEM, {2: SRC1, 1: OLD}, {0: 0x1000},
                        {0x1000: bits(3.0)}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(0.75))
                m = run(mod, MEM, {2: SRC1, 1: OLD}, {0: 0x1000},
                        {0x1000: bits(3.0)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER | OLDLOW)
                m = run(mod, MEM8Z, {2: SRC1, 1: OLD}, {0: 0x1000},
                        {0x1000: bits(9.5), 0x1008: bits(3.0)}, k={2: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(0.75))
                m = run(mod, MEM8Z, {2: SRC1, 1: OLD}, {0: 0x1000},
                        {0x1000: bits(9.5), 0x1008: bits(3.0)}, k={2: 0})
                self.assertEqual(m.xmm[1], UPPER)
                # dest aliases src1: upper from old dest,
                # low computed / preserved / zeroed
                m = run(mod, ALIAS1, {1: OLD, 3: bits(3.0)}, k={1: 1})
                self.assertEqual(m.xmm[1],
                                 (0xDDDDDDDDDDDDDDDD << 64) | bits(1.5))
                m = run(mod, ALIAS1, {1: OLD, 3: bits(3.0)}, k={1: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, ALIAS1Z, {1: OLD, 3: bits(3.0)}, k={1: 0})
                self.assertEqual(m.xmm[1], 0xDDDDDDDDDDDDDDDD << 64)
                # dest aliases src2
                m = run(mod, ALIAS2, {2: SRC1, 1: bits(3.0)}, k={1: 1})
                self.assertEqual(m.xmm[1], UPPER | bits(1.5))
                m = run(mod, ALIAS2, {2: SRC1, 1: bits(3.0)}, k={1: 0})
                self.assertEqual(m.xmm[1], UPPER | bits(3.0))


if __name__ == "__main__":
    unittest.main()

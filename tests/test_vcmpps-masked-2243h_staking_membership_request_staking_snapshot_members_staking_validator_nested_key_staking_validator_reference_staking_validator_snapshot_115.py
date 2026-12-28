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


# vcmpps k1{k2}, xmm3, xmm4, pred
def base(pred=0):
    return [0x62, 0xF1, 0x64, 0x0A, 0xC2, 0xCC, pred]


HIGH = [0x62, 0xD1, 0x34, 0x0E, 0xC2, 0xFB, 0x1F]  # k7{k6}, xmm9, xmm11, 31
MEM = [0x62, 0xF1, 0x64, 0x0A, 0xC2, 0x08, 0x00]  # k1{k2}, xmm3, [rax], 0
MEM16 = [0x62, 0xF1, 0x64, 0x0A, 0xC2, 0x48, 0x01, 0x02]  # [rax+16], 2
SIB = [0x62, 0xB1, 0x64, 0x0B, 0xC2, 0x0C, 0x01, 0x04]  # {k3} [rcx+r8], 4
DESTK0 = [0x62, 0xF1, 0x64, 0x0A, 0xC2, 0xC4, 0x00]
SELF = [0x62, 0xF1, 0x64, 0x0A, 0xC2, 0xD4, 0x00]  # k2{k2}, xmm3, xmm4, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<I", struct.pack("<f", value))[0] << (32 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


# Native vectors: src1 [1.0, 2.0, qNaN, -0.0] vs
# src2 [1.0, 3.0, 1.0, +0.0] is equal/less/
# unordered/equal; src1 [3.0, 1.0, qNaN, -1.0] vs
# src2 [1.0, 3.0, 1.0, -2.0] is greater/less/
# unordered/greater. All 32 predicates, mask 0xf.
PRED_EQ = [9, 2, 11, 4, 6, 13, 4, 11, 13, 6, 15, 0, 2, 9, 0, 15,
           9, 2, 11, 4, 6, 13, 4, 11, 13, 6, 15, 0, 2, 9, 0, 15]
PRED_GT = [0, 2, 2, 4, 15, 13, 13, 11, 4, 6, 6, 0, 11, 9, 9, 15,
           0, 2, 2, 4, 15, 13, 13, 11, 4, 6, 6, 0, 11, 9, 9, 15]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcmpps", ("k", 1), ("x", 4), 2 << 12 | 3 << 5, 7, 16))
                row = dec(mod, base(pred=31))
                self.assertEqual(row.cc, 2 << 12 | 3 << 5 | 31)
                # imm8 bits 7:5 ignored natively
                row = dec(mod, base(pred=0xE0))
                self.assertEqual(row.cc, 2 << 12 | 3 << 5)
                row = dec(mod, base(pred=0xFF))
                self.assertEqual(row.cc, 2 << 12 | 3 << 5 | 31)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 6 << 12 | 9 << 5 | 31))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 1), ("m", 0, None, 1, 0, False), 2 << 12 | 3 << 5))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 3 << 5 | 2, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12 | 3 << 5 | 4))
                row = dec(mod, DESTK0)
                self.assertEqual(row.a, ("k", 0))
                # B extension: second source xmm12
                row = dec(mod, [0x62, 0xD1, 0x64, 0x0A, 0xC2, 0xCC, 0x00])
                self.assertEqual(row.b, ("x", 12))
                # unmasked, z with/without mask, EVEX.b
                # (register and broadcast mem32), L'L,
                # V'=0 (src1 xmm19), pp 66/F3/F2 at
                # W=0/W=1 (vcmppd/vcmpss/vcmpsd
                # siblings), W=1 pp none, U=0,
                # m-mmmm 00/0F38/0F3A, R=0/R'=0 dest,
                # other opcode, src2 xmm20 via X
                # extension, reserved P0 bit,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0x64, 0x08, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x8A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x88, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x1A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x1A, 0xC2, 0x08, 0x00],
                            [0x62, 0xF1, 0x64, 0x2A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x4A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x6A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x02, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x65, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0xE5, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x66, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x67, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0xE6, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0xE7, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0xE4, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x60, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF0, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF2, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF3, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0x71, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xE1, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x0A, 0xC1, 0xCC, 0x00],
                            [0x62, 0xF1, 0x64, 0x0A, 0xC3, 0xCC, 0x00],
                            [0x62, 0xB1, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x62, 0xF5, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x66, 0x62, 0xF1, 0x64, 0x0A, 0xC2, 0xCC, 0x00],
                            [0x48, 0x62, 0xF1, 0x64, 0x0A, 0xC2, 0xCC, 0x00]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        s1 = pack_bits([0x3F800000, 0x40000000, 0x7FC00000, 0x80000000])
        s2 = pack_bits([0x3F800000, 0x40400000, 0x3F800000, 0x00000000])
        g1 = pack_bits([0x40400000, 0x3F800000, 0x7FC00000, 0xBF800000])
        g2 = pack_bits([0x3F800000, 0x40400000, 0x3F800000, 0xC0000000])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for pred in range(32):
                    m = run(mod, base(pred), {3: s1, 4: s2}, k={1: 0xFFFF, 2: 15})
                    self.assertEqual(m.k[1], PRED_EQ[pred], pred)
                    m = run(mod, base(pred), {3: g1, 4: g2}, k={1: 0xFFFF, 2: 15})
                    self.assertEqual(m.k[1], PRED_GT[pred], pred)
                # writemask gates lanes, other dest bits
                # cleared, mask bits above lane 3 ignored
                for mask, want in ((0, 0), (1, 1), (2, 0), (5, 1), (10, 8),
                                   (15, 9), (16, 0), (17, 1), (0xFFFF, 9)):
                    m = run(mod, base(), {3: s1, 4: s2}, k={1: 0xFFFF, 2: mask})
                    self.assertEqual(m.k[1], want, mask)
                # imm8 upper bits ignored in execution too
                m = run(mod, base(0xE0), {3: s1, 4: s2}, k={1: 0xFFFF, 2: 15})
                self.assertEqual(m.k[1], 9)
                m = run(mod, base(0xFF), {3: s1, 4: s2}, k={1: 0xFFFF, 2: 15})
                self.assertEqual(m.k[1], 15)
                # sNaN either side is unordered; infinities
                # compare ordered; subnormal vs zero is greater
                n1 = pack_bits([0x7F800001, 0x3F800000, 0x7F800000, 0x00000001])
                n2 = pack_bits([0x3F800000, 0xFF800001, 0x7F800000, 0x00000000])
                m = run(mod, base(3), {3: n1, 4: n2}, k={2: 15})
                self.assertEqual(m.k[1], 3)
                m = run(mod, base(0), {3: n1, 4: n2}, k={2: 15})
                self.assertEqual(m.k[1], 4)
                m = run(mod, base(14), {3: n1, 4: n2}, k={2: 15})
                self.assertEqual(m.k[1], 8)
                # high registers and dest k0
                m = run(mod, HIGH, {9: s1, 11: s2}, k={6: 15, 7: 0xFFFF})
                self.assertEqual(m.k[7], 15)
                m = run(mod, DESTK0, {3: s1, 4: s2}, k={0: 0xFFFF, 2: 15})
                self.assertEqual(m.k[0], 9)
                # destination is the writemask register:
                # mask read before the write
                m = run(mod, SELF, {3: s1, 4: s2}, k={2: 5})
                self.assertEqual(m.k[2], 1)
                m = run(mod, SELF, {3: s1, 4: s2}, k={2: 10})
                self.assertEqual(m.k[2], 8)
                # mem128 second source (native mask 5)
                m = run(mod, MEM, {3: s1}, regs={0: 0x1000},
                        mem={0x1000: s2}, k={1: 0xFFFF, 2: 5})
                self.assertEqual(m.k[1], 1)


if __name__ == "__main__":
    unittest.main()

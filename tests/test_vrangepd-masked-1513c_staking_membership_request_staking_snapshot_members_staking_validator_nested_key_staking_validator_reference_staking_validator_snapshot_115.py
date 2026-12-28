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


# vrangepd xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(imm, z=0):
    return [0x62, 0xF3, 0xED, 0x8A if z else 0x0A, 0x50, 0xCB, imm]


HIGH = [0x62, 0x53, 0xAD, 0x0F, 0x50, 0xCB, 9]  # xmm9{k7}, xmm10, xmm11, 9
MEM = [0x62, 0xF3, 0xED, 0x0A, 0x50, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF3, 0xED, 0x8A, 0x50, 0x48, 0x01, 2]  # {z} [rax+16], 2
SIB = [0x62, 0xB3, 0xED, 0x0B, 0x50, 0x0C, 0x01, 4]  # {k3} [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0xF5, 0x0A, 0x50, 0xCB, 0]  # xmm1{k2}, xmm1, xmm3, 0


def pack(values):
    result = 0
    for lane, value in enumerate(values):
        result |= struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * lane)
    return result


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vrangepd", ("x", 1), ("x", 3), 2 | 2 << 12, 7, 16))
                row = dec(mod, base(0x12, z=1))
                self.assertEqual(row.cc, 2 | 0x12 << 4 | 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10 | 9 << 4 | 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 | 1 << 4 | 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 | 2 << 4 | 2 << 12 | 1 << 15, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 2 | 4 << 4 | 3 << 12))
                # unmasked, z without mask, EVEX.b, L'L, V'=0,
                # pp none/F3/F2, W=0, m-mmmm 00/0F/0F38,
                # opcode 51, dest/src2 xmm17, legacy
                # prefix or REX before EVEX
                for raw in ([0x62, 0xF3, 0xED, 0x08, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x88, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x1A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x2A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x4A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x6A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x02, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xEC, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xEE, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xEF, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0x51, 0xCB, 0],
                            [0x62, 0xE3, 0xED, 0x0A, 0x50, 0xCB, 0],
                            [0x62, 0xB3, 0xED, 0x0A, 0x50, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0xED, 0x0A, 0x50, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0xED, 0x0A, 0x50, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src1=[3,-5], src2=[-2,4]
        s1 = pack([3.0, -5.0])
        s2 = pack([-2.0, 4.0])
        cases = [(0, [2.0, -5.0]), (1, [3.0, -4.0]),
                 (2, [2.0, -4.0]), (3, [3.0, -5.0]),
                 (4, [-2.0, -5.0]), (5, [3.0, 4.0]),
                 (6, [-2.0, 4.0]), (7, [3.0, -5.0]),
                 (8, [2.0, 5.0]), (9, [3.0, 4.0]),
                 (10, [2.0, 4.0]), (11, [3.0, 5.0]),
                 (12, [-2.0, -5.0]), (13, [-3.0, -4.0]),
                 (14, [-2.0, -4.0]), (15, [-3.0, -5.0]),
                 (0xF5, [3.0, 4.0]), (0xFF, [-3.0, -5.0])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {2: s1, 3: s2, 1: (1 << 128) - 1})
                    self.assertEqual(m.xmm[1], pack(want), imm)
                # SNaN either source quieted, no sign control
                m = run(mod, base(0x0C),
                        {2: pack_bits([0x7FF0000000000001, 0x4000000000000000]),
                         3: pack_bits([0x4000000000000000, 0xFFF0000000000002])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF8000000000001, 0xFFF8000000000002]))
                # lone QNaN -> other magnitude, selected sign;
                # two QNaNs -> src1 payload, selected sign
                m = run(mod, base(0),
                        {2: pack_bits([0xFFF8000000000001, 0x7FF8000000000001]),
                         3: pack_bits([0x4000000000000000, 0xFFF8000000000002])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xC000000000000000, 0x7FF8000000000001]))
                m = run(mod, base(0x0C),
                        {2: pack_bits([0x7FF8000000000001, 0x4000000000000000]),
                         3: pack_bits([0xFFF8000000000002, 0x7FF8000000000002])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFF8000000000001, 0xC000000000000000]))
                # infinities as magnitudes, ties
                m = run(mod, base(1),
                        {2: pack_bits([0x7FF0000000000000, 0xC000000000000000]),
                         3: pack([-3.0, 2.0])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000000, 0xC000000000000000]))
                m = run(mod, base(6), {2: pack([2.0, -0.0]), 3: pack([-2.0, 0.0])})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xC000000000000000, 0x8000000000000000]))
                m = run(mod, base(7), {2: pack([2.0, -0.0]), 3: pack([-2.0, 0.0])})
                self.assertEqual(m.xmm[1], pack_bits([0x4000000000000000, 0]))
                m = run(mod, HIGH, {10: s1, 11: s2})
                self.assertEqual(m.xmm[9], pack([3.0, 4.0]))
                m = run(mod, MEM, {2: s1}, {0: 0x1000}, {0x1000: s2})
                self.assertEqual(m.xmm[1], pack([3.0, -4.0]))
                m = run(mod, MEM16, {2: s1}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5]), 0x1010: s2})
                self.assertEqual(m.xmm[1], pack([2.0, -4.0]))
                # Per-lane merging / zeroing (native):
                old = pack_bits([0x1111111111111111,
                                 0x2222222222222222])
                m = run(mod, base(0), {1: old, 2: s1, 3: s2},
                        k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4000000000000000, 0x2222222222222222]))
                m = run(mod, base(0, z=1), {1: old, 2: s1, 3: s2},
                        k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4000000000000000, 0]))
                m = run(mod, base(0), {1: old, 2: s1, 3: s2},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xC014000000000000]))
                m = run(mod, base(0, z=1), {1: old, 2: s1, 3: s2},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xC014000000000000]))
                m = run(mod, base(0), {1: old, 2: s1, 3: s2},
                        k={2: 0})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(0, z=1), {1: old, 2: s1, 3: s2},
                        k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                # Mask bits above lane 1 ignored (native)
                m = run(mod, base(0), {1: old, 2: s1, 3: s2},
                        k={2: 4})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, base(0, z=1), {1: old, 2: s1, 3: s2},
                        k={2: 4})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(0), {1: old, 2: s1, 3: s2},
                        k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4000000000000000, 0x2222222222222222]))
                m = run(mod, base(15, z=1), {1: old, 2: s1, 3: s2},
                        k={2: 6})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xC014000000000000]))
                # SNaN in an inactive lane is not quieted
                snan = pack_bits([0x7FF0000000000001,
                                  0xC014000000000000])
                m = run(mod, base(0x0C),
                        {1: old, 2: snan, 3: pack([2.0, 4.0])},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xC014000000000000]))
                m = run(mod, base(0x0C, z=1),
                        {1: old, 2: snan, 3: pack([2.0, 4.0])},
                        k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xC014000000000000]))
                m = run(mod, ALIAS, {1: s1, 3: s2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack([2.0, -5.0]))


if __name__ == "__main__":
    unittest.main()

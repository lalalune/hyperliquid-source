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


# vgetmantps xmm1{k2}, xmm3, imm8 (merging / zeroing)
def base(imm, z=0):
    return [0x62, 0xF3, 0x7D, 0x8A if z else 0x0A, 0x26, 0xCB, imm]


HIGH = [0x62, 0x53, 0x7D, 0x0F, 0x26, 0xCB, 9]  # xmm9{k7}, xmm11, 9
MEM = [0x62, 0xF3, 0x7D, 0x0A, 0x26, 0x08, 1]  # xmm1{k2}, [rax], 1
MEM16 = [0x62, 0xF3, 0x7D, 0x8A, 0x26, 0x48, 0x01, 2]  # {z} [rax+16], 2
SIB = [0x62, 0xB3, 0x7D, 0x0B, 0x26, 0x0C, 0x01, 4]  # {k3} [rcx+r8], 4
ALIAS = [0x62, 0xF3, 0x7D, 0x0A, 0x26, 0xC9, 0]  # xmm1{k2}, xmm1, 0
OLD = sum(v << (32 * i) for i, v in enumerate(
    [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]))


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


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetmantps", ("x", 1), ("x", 3),
                                  0 | 2 << 8, 7, 16))
                row = dec(mod, base(9, z=1))
                self.assertEqual(row.cc, 9 | 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  1 | 2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 | 2 << 8 | 1 << 11, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 4 | 3 << 8))
                # unmasked, z without mask, EVEX.b, L'L
                # 01/10/11, V'=0, pp none/F3/F2, W=1,
                # vvvv != 1111, m-mmmm 00/0F/0F38, opcode
                # 09, dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF3, 0x7D, 0x08, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x88, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x1A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x2A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x4A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x6A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x02, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7F, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x75, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x09, 0xCB, 0],
                            [0x62, 0xE3, 0x7D, 0x0A, 0x26, 0xCB, 0],
                            [0x62, 0xB3, 0x7D, 0x0A, 0x26, 0xC9, 0],
                            [0x66, 0x62, 0xF3, 0x7D, 0x0A, 0x26, 0xCB, 0],
                            [0x48, 0x62, 0xF3, 0x7D, 0x0A, 0x26, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, source [3, 5, -3, 6]
        source = pack([3.0, 5.0, -3.0, 6.0])
        cases = [(0, [0x3FC00000, 0x3FA00000, 0xBFC00000, 0x3FC00000]),
                 (1, [0x3F400000, 0x3FA00000, 0xBF400000, 0x3FC00000]),
                 (2, [0x3F400000, 0x3F200000, 0xBF400000, 0x3F400000]),
                 (3, [0x3F400000, 0x3FA00000, 0xBF400000, 0x3F400000]),
                 (4, [0x3FC00000, 0x3FA00000, 0x3FC00000, 0x3FC00000]),
                 (8, [0x3FC00000, 0x3FA00000, 0xFFC00000, 0x3FC00000]),
                 (9, [0x3F400000, 0x3FA00000, 0xFFC00000, 0x3FC00000]),
                 (12, [0x3FC00000, 0x3FA00000, 0xFFC00000, 0x3FC00000]),
                 (15, [0x3F400000, 0x3FA00000, 0xFFC00000, 0x3F400000]),
                 (0x10, [0x3FC00000, 0x3FA00000, 0xBFC00000, 0x3FC00000]),
                 (0xD0, [0x3FC00000, 0x3FA00000, 0xBFC00000, 0x3FC00000])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {3: source, 1: OLD},
                            k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # per-lane merging / zeroing, mask bits
                # above lane 3 ignored
                m = run(mod, base(0), {3: source, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0xBBBBBBBB, 0xBFC00000, 0xDDDDDDDD]))
                m = run(mod, base(0, z=1), {3: source, 1: OLD},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0, 0xBFC00000, 0]))
                m = run(mod, base(0), {3: source, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(0, z=1), {3: source, 1: OLD},
                        k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(1), {3: source, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0x3FA00000, 0xCCCCCCCC, 0x3FC00000]))
                m = run(mod, base(1, z=1), {3: source, 1: OLD},
                        k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x3FA00000, 0, 0x3FC00000]))
                # interval-3 boundary source [0.75, 1, 1.5, 2]
                edge = pack([0.75, 1.0, 1.5, 2.0])
                m = run(mod, base(3), {3: edge, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F400000, 0x3F800000, 0x3F400000, 0x3F800000]))
                # SNaN quieted only in active lanes; QNaN,
                # inf, -0; NaN exempt from imm8 sign/QNaN
                special = pack_bits([0x7F800001, 0xFFC00000,
                                     0x7F800000, 0x80000000])
                m = run(mod, base(0), {3: special, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0xFFC00000, 0x3F800000, 0xBF800000]))
                m = run(mod, base(12), {3: special, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0xFFC00000, 0x3F800000, 0x3F800000]))
                m = run(mod, base(0), {3: special, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0xBBBBBBBB, 0x3F800000, 0xDDDDDDDD]))
                m = run(mod, base(0, z=1), {3: special, 1: OLD},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FC00001, 0, 0x3F800000, 0]))
                # -inf, +0, denormals
                special2 = pack_bits([0xFF800000, 0, 1, 0x007FFFFF])
                m = run(mod, base(0), {3: special2, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBF800000, 0x3F800000, 0x3F800000, 0x3FFFFFFE]))
                m = run(mod, base(1), {3: special2, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xBF800000, 0x3F800000, 0x3F000000, 0x3F7FFFFE]))
                m = run(mod, base(8), {3: special2, 1: OLD}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFC00000, 0x3F800000, 0x3F800000, 0x3FFFFFFE]))
                m = run(mod, base(8, z=1), {3: special2, 1: OLD},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xFFC00000, 0, 0x3F800000, 0]))
                m = run(mod, HIGH, {11: source, 9: OLD}, k={7: 0xF})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x3F400000, 0x3FA00000, 0xFFC00000, 0x3FC00000]))
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: source}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F400000, 0x3FA00000, 0xBF400000, 0x3FC00000]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: source}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F400000, 0, 0xBF400000, 0]))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: source}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0x3FA00000, 0x3FC00000, 0x3FC00000]))
                m = run(mod, ALIAS, {1: source}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0x40A00000, 0xBFC00000, 0x40C00000]))
                m = run(mod, [0x62, 0xF3, 0x7D, 0x8A, 0x26, 0xC9, 0],
                        {1: source}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3FC00000, 0, 0xBFC00000, 0]))


if __name__ == "__main__":
    unittest.main()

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


# vgetexpps xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x42, 0xCB]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x42, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x42, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF2, 0x7D, 0x8A, 0x42, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x42, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x42, 0xC9]  # xmm1{k2}, xmm1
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
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vgetexpps", ("x", 1), ("x", 3),
                                  2 << 8, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 8 | 1 << 11)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False),
                                  2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False),
                                  2 << 8 | 1 << 11, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 8))
                # unmasked, z without mask, EVEX.b, L'L
                # 01/10/11, V'=0, pp none/F3/F2, W=1,
                # vvvv != 1111, m-mmmm 00/0F/0F3A, opcode
                # 43, dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x88, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x02, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x75, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x42, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x43, 0xCB],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x42, 0xCB],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x42, 0xC9],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x42, 0xCB],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x42, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors, source [1, 2, 3, 0.5]
        source = pack([1.0, 2.0, 3.0, 0.5])
        cases = [
            (pack([1.0, 2.0, 3.0, 0.5]), pack([0.0, 1.0, 1.0, -1.0])),
            (pack([-8.0, 0.25, 100.0, -0.0]),
             pack_bits([0x40400000, 0xC0000000, 0x40C00000, 0xFF800000])),
            (pack_bits([0x7F800000, 0xFF800000, 0x7FC00001, 0x7F800001]),
             pack_bits([0x7F800000, 0x7F800000, 0x7FC00001, 0x7FC00001])),
            (pack_bits([0x00000001, 0x007FFFFF, 0x00400000, 0x00800000]),
             pack([-149.0, -127.0, -127.0, -126.0])),
            (pack_bits([0x7F7FFFFF, 0x3FFFFFFF, 0xFF800001, 0x00000000]),
             pack_bits([0x42FE0000, 0x00000000, 0xFFC00001, 0xFF800000])),
            (pack_bits([0xBF800000, 0x7E800000, 0x00800001, 0x80000001]),
             pack([0.0, 126.0, -126.0, -149.0])),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for src, want in cases:
                    m = run(mod, base(), {3: src, 1: OLD}, k={2: 0xF})
                    self.assertEqual(m.xmm[1], want)
                # per-lane merging / zeroing, mask bits
                # above lane 3 ignored
                m = run(mod, base(), {3: source, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0xBBBBBBBB, 0x3F800000, 0xDDDDDDDD]))
                m = run(mod, base(z=1), {3: source, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0, 0x3F800000, 0]))
                m = run(mod, base(), {3: source, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(z=1), {3: source, 1: OLD}, k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: source, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0x3F800000, 0xCCCCCCCC, 0xBF800000]))
                m = run(mod, base(z=1), {3: source, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0x3F800000, 0, 0xBF800000]))
                m = run(mod, base(), {3: source, 1: OLD}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], cases[0][1])
                m = run(mod, base(), {3: source, 1: OLD}, k={2: 0xF5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0xBBBBBBBB, 0x3F800000, 0xDDDDDDDD]))
                # SNaN quieted only in active lanes
                special = cases[2][0]
                m = run(mod, base(), {3: special, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7F800000, 0xBBBBBBBB, 0x7FC00001, 0xDDDDDDDD]))
                m = run(mod, base(z=1), {3: special, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7F800000, 0, 0x7FC00001, 0]))
                m = run(mod, HIGH, {11: source, 9: OLD}, k={7: 0xF})
                self.assertEqual(m.xmm[9], cases[0][1])
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: cases[1][0]}, k={2: 0xF})
                self.assertEqual(m.xmm[1], cases[1][1])
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: pack([9.5, 9.5, 9.5, 9.5]),
                         0x1010: cases[3][0]}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xC2FE0000, 0, 0xC2FC0000]))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: source}, k={3: 0xF})
                self.assertEqual(m.xmm[1], cases[0][1])
                m = run(mod, ALIAS, {1: source}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0x40000000, 0x3F800000, 0x3F000000]))
                m = run(mod, [0x62, 0xF2, 0x7D, 0x8A, 0x42, 0xC9],
                        {1: source}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x00000000, 0, 0x3F800000, 0]))


if __name__ == "__main__":
    unittest.main()

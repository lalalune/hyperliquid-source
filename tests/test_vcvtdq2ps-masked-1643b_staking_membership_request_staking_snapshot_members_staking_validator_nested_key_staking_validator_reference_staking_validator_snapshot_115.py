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


# vcvtdq2ps xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0x7C, 0x8A if z else 0x0A, 0x5B, 0xCB]


HIGH = [0x62, 0x51, 0x7C, 0x0F, 0x5B, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0x7C, 0x8A, 0x5B, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0x7C, 0x0B, 0x5B, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xC9]  # xmm1{k2}, xmm1
OLD = sum(v << (32 * i) for i, v in enumerate(
    [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]))


def pack_ints(values):
    return int.from_bytes(struct.pack("<4i", *values), "little")


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


SRC = pack_ints([1, -2, 16777217, 2147483647])
WANT = [0x3F800000, 0xC0000000, 0x4B800000, 0x4F000000]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtdq2ps", ("x", 1), ("x", 3),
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
                # unmasked, z without mask, EVEX.b
                # reg/mem, L'L 01/10/11, V'=0,
                # pp=66/F3/F2, W=1, vvvv != 1111,
                # m-mmmm 00/0F38/0F3A, other opcode,
                # dest/src xmm17, legacy prefix/REX
                for raw in ([0x62, 0xF1, 0x7C, 0x08, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x88, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x1A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x1A, 0x5B, 0x08],
                            [0x62, 0xF1, 0x7C, 0x2A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x4A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x6A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x02, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x74, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF0, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF3, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x5C, 0xCB],
                            [0x62, 0xE1, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x62, 0xB1, 0x7C, 0x0A, 0x5B, 0xC9],
                            [0x66, 0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xCB],
                            [0x48, 0x62, 0xF1, 0x7C, 0x0A, 0x5B, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: round to nearest even
        cases = [
            ([1, -2, 16777217, 2147483647], WANT),
            ([0, -2147483648, 16777219, -16777217],
             [0, 0xCF000000, 0x4B800002, 0xCB800000]),
            ([-1, 1000000, -1000000, 123456789],
             [0xBF800000, 0x49742400, 0xC9742400, 0x4CEB79A3]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for values, want in cases:
                    m = run(mod, base(), {3: pack_ints(values), 1: OLD},
                            k={2: 0xF})
                    self.assertEqual(m.xmm[1], pack_bits(want), values)
                # per-lane merging / zeroing, mask
                # bits above lane 3 ignored
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0xBBBBBBBB, 0x4B800000, 0xDDDDDDDD]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0, 0x4B800000, 0]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0xC0000000, 0xCCCCCCCC, 0x4F000000]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xF0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0xF0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(WANT))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xF5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x3F800000, 0xBBBBBBBB, 0x4B800000, 0xDDDDDDDD]))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 0xF})
                self.assertEqual(m.xmm[9], pack_bits(WANT))
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={2: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(WANT))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC}, k={2: 0xA})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0, 0xC0000000, 0, 0x4F000000]))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: SRC}, k={3: 0xF})
                self.assertEqual(m.xmm[1], pack_bits(WANT))
                # alias: clear lanes keep old dwords
                m = run(mod, ALIAS, {1: pack_ints([3, 4, 5, 6])},
                        k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x40400000, 4, 0x40A00000, 6]))


if __name__ == "__main__":
    unittest.main()

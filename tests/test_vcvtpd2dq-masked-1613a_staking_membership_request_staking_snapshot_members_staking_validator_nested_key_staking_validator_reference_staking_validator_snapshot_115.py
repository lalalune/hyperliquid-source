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


# vcvtpd2dq xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFF, 0x8A if z else 0x0A, 0xE6, 0xCB]


HIGH = [0x62, 0x51, 0xFF, 0x0F, 0xE6, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0xFF, 0x0A, 0xE6, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0xFF, 0x8A, 0xE6, 0x48, 0x01]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xFF, 0x0B, 0xE6, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFF, 0x0A, 0xE6, 0xC9]  # xmm1{k2}, xmm1
OLD = sum(v << (32 * i) for i, v in enumerate(
    [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD]))


def pack_doubles(a, b):
    return int.from_bytes(struct.pack("<dd", a, b), "little")


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


SRC = pack_doubles(1.5, 2.5)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vcvtpd2dq", ("x", 1), ("x", 3),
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
                # 01/10/11, V'=0, pp none/F3/F2, W=0,
                # vvvv != 1111, m-mmmm 00/0F38/0F3A,
                # other opcode, dest/src xmm17,
                # legacy prefix/REX before EVEX
                for raw in ([0x62, 0xF1, 0xFF, 0x08, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x88, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x1A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x2A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x4A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x6A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x02, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xF7, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF0, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF3, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0xE7, 0xCB],
                            [0x62, 0xE1, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x62, 0xB1, 0xFF, 0x0A, 0xE6, 0xC9],
                            [0x66, 0x62, 0xF1, 0xFF, 0x0A, 0xE6, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFF, 0x0A, 0xE6, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: round to nearest even,
        # upper 64 bits of destination always zero
        cases = [
            ((1.5, 2.5), [2, 2, 0, 0]),
            ((-1.5, -2.5), [0xFFFFFFFE, 0xFFFFFFFE, 0, 0]),
            ((0.5, 3.5), [0, 4, 0, 0]),
            ((4.5, -0.5), [4, 0, 0, 0]),
            ((1.4, 1.6), [1, 2, 0, 0]),
            ((2147483647.0, 2147483648.0), [0x7FFFFFFF, 0x80000000, 0, 0]),
            ((-2147483648.0, -2147483649.0), [0x80000000, 0x80000000, 0, 0]),
            ((3e9, -3e9), [0x80000000, 0x80000000, 0, 0]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for (a, b), want in cases:
                    m = run(mod, base(), {3: pack_doubles(a, b), 1: OLD},
                            k={2: 0x3})
                    self.assertEqual(m.xmm[1], pack_bits(want), (a, b))
                # NaN / SNaN / infinities / -0 / denormal
                for bits, want in [
                        ((0x7FF8000000000001, 0x7FF0000000000000),
                         [0x80000000, 0x80000000, 0, 0]),
                        ((0x7FF4000000000001, 0xFFF0000000000000),
                         [0x80000000, 0x80000000, 0, 0]),
                        ((0x8000000000000000, 0x0000000000000001),
                         [0, 0, 0, 0])]:
                    src = bits[0] | bits[1] << 64
                    m = run(mod, base(), {3: src, 1: OLD}, k={2: 0x3})
                    self.assertEqual(m.xmm[1], pack_bits(want))
                # per-lane merging / zeroing, only lanes
                # 0-1 governed, mask bits above ignored
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_bits([2, 0xBBBBBBBB, 0, 0]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_bits([2, 0, 0, 0]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_bits([0xAAAAAAAA, 2, 0, 0]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_bits([0, 2, 0, 0]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0xBBBBBBBB, 0, 0]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x4})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xAAAAAAAA, 0xBBBBBBBB, 0, 0]))
                m = run(mod, base(z=1), {3: SRC, 1: OLD}, k={2: 0xC})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits([2, 2, 0, 0]))
                m = run(mod, base(), {3: SRC, 1: OLD}, k={2: 0x5})
                self.assertEqual(m.xmm[1], pack_bits([2, 0xBBBBBBBB, 0, 0]))
                m = run(mod, HIGH, {11: SRC, 9: OLD}, k={7: 0x3})
                self.assertEqual(m.xmm[9], pack_bits([2, 2, 0, 0]))
                m = run(mod, MEM, {1: OLD}, {0: 0x1000},
                        {0x1000: SRC}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack_bits([2, 2, 0, 0]))
                m = run(mod, MEM16, {1: OLD}, {0: 0x1000},
                        {0x1000: OLD, 0x1010: SRC}, k={2: 0x2})
                self.assertEqual(m.xmm[1], pack_bits([0, 2, 0, 0]))
                m = run(mod, SIB, {1: OLD}, {1: 0x1000, 8: 0},
                        {0x1000: SRC}, k={3: 0x3})
                self.assertEqual(m.xmm[1], pack_bits([2, 2, 0, 0]))
                # alias: old lane 1 is high dword of 1.5
                m = run(mod, ALIAS, {1: SRC}, k={2: 0x1})
                self.assertEqual(m.xmm[1], pack_bits([2, 0x3FF80000, 0, 0]))


if __name__ == "__main__":
    unittest.main()

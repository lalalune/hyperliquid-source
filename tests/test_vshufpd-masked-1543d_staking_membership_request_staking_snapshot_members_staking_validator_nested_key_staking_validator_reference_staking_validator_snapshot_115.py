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


# vshufpd xmm1{k2}, xmm2, xmm3, imm8 (merging / zeroing)
def base(imm, z=0):
    return [0x62, 0xF1, 0xED, 0x8A if z else 0x0A, 0xC6, 0xCB, imm]


HIGH = [0x62, 0x51, 0xAD, 0x0F, 0xC6, 0xCB, 9]  # xmm9{k7}, xmm10, xmm11, 9
MEM = [0x62, 0xF1, 0xED, 0x0A, 0xC6, 0x08, 1]  # xmm1{k2}, xmm2, [rax], 1
MEM16 = [0x62, 0xF1, 0xED, 0x8A, 0xC6, 0x48, 0x01, 2]  # {z} [rax+16], 2
SIB = [0x62, 0xB1, 0xED, 0x0B, 0xC6, 0x0C, 0x01, 4]  # {k3} [rcx+r8], 4
ALIAS = [0x62, 0xF1, 0xF5, 0x0A, 0xC6, 0xCB, 1]  # xmm1{k2}, xmm1, xmm3, 1
ALIASZ = [0x62, 0xF1, 0xF5, 0x8A, 0xC6, 0xCB, 1]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


A0, A1 = 0xA000000000000001, 0xA100000000000002
B0, B1 = 0xB000000000000003, 0xB100000000000004
OLD = pack_bits([0x1111111111111111, 0x2222222222222222])
S1 = pack_bits([A0, A1])
S2 = pack_bits([B0, B1])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base(0))
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vshufpd", ("x", 1), ("x", 3), 2 | 2 << 12, 7, 16))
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
                for raw in ([0x62, 0xF1, 0xED, 0x08, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x88, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x1A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x2A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x4A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x6A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x02, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xEC, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xEE, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xEF, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6D, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0x6C, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF0, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF2, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF3, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xF1, 0xED, 0x0A, 0xC7, 0xCB, 0],
                            [0x62, 0xE1, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x62, 0xB1, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x66, 0x62, 0xF1, 0xED, 0x0A, 0xC6, 0xCB, 0],
                            [0x48, 0x62, 0xF1, 0xED, 0x0A, 0xC6, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        cases = [(0, [A0, B0]), (1, [A1, B0]), (2, [A0, B1]),
                 (3, [A1, B1]), (0xFC, [A0, B0]), (0xFF, [A1, B1]),
                 (0x12, [A0, B1])]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for imm, want in cases:
                    m = run(mod, base(imm), {1: OLD, 2: S1, 3: S2})
                    self.assertEqual(m.xmm[1], pack_bits(want), imm)
                # SNaN patterns copied unquieted
                snan1 = pack_bits([0x7FF0000000000001, A1])
                snan2 = pack_bits([B0, 0xFFF0000000000002])
                m = run(mod, base(2), {1: OLD, 2: snan1, 3: snan2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x7FF0000000000001, 0xFFF0000000000002]))
                m = run(mod, HIGH, {10: S1, 11: S2})
                self.assertEqual(m.xmm[9], pack_bits([A1, B0]))
                m = run(mod, MEM, {2: S1}, {0: 0x1000}, {0x1000: S2})
                self.assertEqual(m.xmm[1], pack_bits([A1, B0]))
                m = run(mod, MEM16, {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1000: pack_bits([9, 9]), 0x1010: S2})
                self.assertEqual(m.xmm[1], pack_bits([A0, B1]))
                # Per-lane merging / zeroing (native, imm8=3)
                m = run(mod, base(3), {1: OLD, 2: S1, 3: S2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([A1, 0x2222222222222222]))
                m = run(mod, base(3, z=1), {1: OLD, 2: S1, 3: S2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([A1, 0]))
                m = run(mod, base(3), {1: OLD, 2: S1, 3: S2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([0x1111111111111111, B1]))
                m = run(mod, base(3, z=1), {1: OLD, 2: S1, 3: S2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([0, B1]))
                m = run(mod, base(3), {1: OLD, 2: S1, 3: S2}, k={2: 0})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(3, z=1), {1: OLD, 2: S1, 3: S2}, k={2: 0})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(3), {1: OLD, 2: S1, 3: S2}, k={2: 4})
                self.assertEqual(m.xmm[1], OLD)
                m = run(mod, base(3, z=1), {1: OLD, 2: S1, 3: S2}, k={2: 4})
                self.assertEqual(m.xmm[1], 0)
                m = run(mod, base(3), {1: OLD, 2: S1, 3: S2}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits([A1, 0x2222222222222222]))
                m = run(mod, base(3, z=1), {1: OLD, 2: S1, 3: S2}, k={2: 6})
                self.assertEqual(m.xmm[1], pack_bits([0, B1]))
                # SNaN in an inactive lane
                m = run(mod, base(2), {1: OLD, 2: snan1, 3: snan2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x1111111111111111, 0xFFF0000000000002]))
                m = run(mod, base(2, z=1), {1: OLD, 2: snan1, 3: snan2}, k={2: 2})
                self.assertEqual(m.xmm[1], pack_bits([0, 0xFFF0000000000002]))
                m = run(mod, ALIAS, {1: S1, 3: S2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([A1, A1]))
                m = run(mod, ALIASZ, {1: S1, 3: S2}, k={2: 1})
                self.assertEqual(m.xmm[1], pack_bits([A1, 0]))


if __name__ == "__main__":
    unittest.main()

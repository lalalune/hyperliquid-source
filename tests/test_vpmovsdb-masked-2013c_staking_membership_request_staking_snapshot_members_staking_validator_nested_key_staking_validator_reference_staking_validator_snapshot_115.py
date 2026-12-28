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
    machine.k = [0xFFFF] * 8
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



# vpmovsdb xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7E, 0x8A if z else 0x0A, 0x21, 0xD1]


HIGH = [0x62, 0x52, 0x7E, 0x0F, 0x21, 0xD1]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7E, 0x0A, 0x21, 0x10]  # [rax]{k2}, xmm2
MEM4 = [0x62, 0xF2, 0x7E, 0x0A, 0x21, 0x50, 0x01]  # [rax+4]{k2}
MEMNEG = [0x62, 0xF2, 0x7E, 0x0A, 0x21, 0x50, 0xFF]  # [rax-4]{k2}
SIB = [0x62, 0xB2, 0x7E, 0x0B, 0x21, 0x14, 0x01]  # [rcx+r8]{k3}, xmm2
ALIAS = [0x62, 0xF2, 0x7E, 0x0A, 0x21, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0x7E, 0x8A, 0x21, 0xD2]


def pack_dwords(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (32 * lane)
    return result


def pack_bytes(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (8 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpmovsdb", ("x", 1), ("x", 2), 2 << 12, 6, 4))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 2), 2 << 12))
                row = dec(mod, MEM4)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 4, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -4, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, zeroing memory
                # destination, EVEX.b register/memory, L'L,
                # V'=0, vvvv, W=1, pp none/66/F2, m-mmmm
                # 00/0F/0F3A, opcode 20/11/31/22/25, dest/src
                # xmm17/18, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x8A, 0x21, 0x10],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x1A, 0x21, 0x10],
                            [0x62, 0xF2, 0x7E, 0x2A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x4A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x6A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x02, 0x21, 0xD1],
                            [0x62, 0xF2, 0x76, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF0, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x11, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x31, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x22, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x25, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7E, 0x0A, 0x21, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7E, 0x0A, 0x21, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source dwords 0x12345678,
        # 0xfffffffe, 0x80000000, 0x0000002a signed-
        # saturate to bytes 7f/fe/80/2a (boundaries
        # 127/128/-128/-129 to 7f/7f/80/80 native).
        # Writemask is per byte lane; clear lanes keep
        # old dest merging or zero zeroing, and the
        # upper 96 bits are always zeroed.
        src = pack_dwords([0x12345678, 0xFFFFFFFE,
                           0x80000000, 0x0000002A])
        oldb = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F]
        old = pack_bytes(oldb)
        full = [0x7F, 0xFE, 0x80, 0x2A] + [0] * 12
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for raw, mask, want in (
                        (base(), 0xF, full),
                        (base(z=1), 0xF, full),
                        (base(), 0, oldb[:4] + [0] * 12),
                        (base(z=1), 0, [0] * 16),
                        (base(), 0x5, [0x7F, 0x22, 0x80, 0x44]
                         + [0] * 12),
                        (base(z=1), 0x5, [0x7F, 0, 0x80, 0]
                         + [0] * 12),
                        (base(), 0xA, [0x11, 0xFE, 0x33, 0x2A]
                         + [0] * 12),
                        (base(z=1), 0xA, [0, 0xFE, 0, 0x2A]
                         + [0] * 12),
                        # mask bits above lane 3 ignored
                        (base(), 0x10, oldb[:4] + [0] * 12),
                        (base(z=1), 0x10, [0] * 16),
                        (base(), 0x1F, full),
                        (base(), 0xFFFF, full)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bytes(want), (raw, mask))
                    self.assertEqual(m.xmm[2], src)
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 0x5})
                self.assertEqual(m.xmm[9], pack_bytes(
                    [0x7F, 0x22, 0x80, 0x44] + [0] * 12))
                # memory destination merges into mem32 and
                # leaves the following bytes untouched
                for raw, mask, want in (
                        (MEM, 0, oldb),
                        (MEM, 0x5, [0x7F, 0x22, 0x80, 0x44] + oldb[4:]),
                        (MEM, 0xA, [0x11, 0xFE, 0x33, 0x2A] + oldb[4:]),
                        (MEM, 0xF, [0x7F, 0xFE, 0x80, 0x2A] + oldb[4:])):
                    m = run(mod, raw, {2: src}, {0: 0x1000},
                            {0x1000: old}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_bytes(want), (raw, mask))
                m = run(mod, MEM4, {2: src}, {0: 0x1000},
                        {0x1000: old}, k={2: 0x5})
                self.assertEqual(m.memory.read(0x1000, 4),
                                 pack_bytes(oldb[:4]))
                self.assertEqual(m.memory.read(0x1004, 16), pack_bytes(
                    [0x7F, 0x66, 0x80, 0x88] + oldb[8:] + [0] * 4))
                m = run(mod, SIB, {2: src}, {1: 0x1000, 8: 0x10},
                        {0x1010: old}, k={3: 0xF})
                self.assertEqual(m.memory.read(0x1010, 16), pack_bytes(
                    [0x7F, 0xFE, 0x80, 0x2A] + oldb[4:]))
                # alias dest = source (native)
                m = run(mod, ALIAS, {2: src}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_bytes(
                    [0x7F, 0x56, 0x80, 0x12] + [0] * 12))
                m = run(mod, ALIAS, {2: src}, k={2: 0xF})
                self.assertEqual(m.xmm[2], pack_bytes(full))
                m = run(mod, ALIAS_Z, {2: src}, k={2: 0x5})
                self.assertEqual(m.xmm[2], pack_bytes(
                    [0x7F, 0, 0x80, 0] + [0] * 12))



if __name__ == "__main__":
    unittest.main()

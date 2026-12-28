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



# vpcompressb xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x63, 0xD1]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x63, 0xD1]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x63, 0x10]  # [rax]{k2}, xmm2
MEM16 = [0x62, 0xF2, 0x7D, 0x0A, 0x63, 0x50, 0x10]  # [rax+16]{k2}
MEMNEG = [0x62, 0xF2, 0x7D, 0x0A, 0x63, 0x50, 0xF0]  # [rax-16]{k2}
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x63, 0x14, 0x01]  # [rcx+r8]{k3}, xmm2
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x63, 0xD2]  # xmm2{k2}, xmm2
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x63, 0xD2]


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
                                 ("vpcompressb", ("x", 1), ("x", 2), 2 << 12, 6, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 2), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                # unmasked, z without mask, zeroing memory
                # destination, EVEX.b register/memory, L'L,
                # V'=0, vvvv, W=1, pp none/F3/F2, m-mmmm
                # 00/0F/0F3A, opcode 62/8a/89, dest/src
                # xmm17/18, legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x88, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x8A, 0x63, 0x10],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x63, 0x10],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x02, 0x63, 0xD1],
                            [0x62, 0xF2, 0x75, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x62, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x8A, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x89, 0xD1],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x63, 0xD1],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x63, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source bytes a0..af, old dest
        # 11/22/33/44/55/66/77/88/99/aa/bb/cc/dd/ee/f0/0f.
        # Selected bytes pack into the low destination
        # bytes in order; remaining register bytes keep
        # the old bytes merging or zero zeroing.
        srcb = list(range(0xA0, 0xB0))
        src = pack_bytes(srcb)
        oldb = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x0F]
        old = pack_bytes(oldb)
        cases = [
            (0, []), (1, [0xA0]), (0x5, [0xA0, 0xA2]),
            (0xA, [0xA1, 0xA3]),
            (0x5555, [0xA0, 0xA2, 0xA4, 0xA6, 0xA8, 0xAA, 0xAC, 0xAE]),
            (0x8001, [0xA0, 0xAF]), (0xFFFF, srcb),
            (0x1234, [0xA2, 0xA4, 0xA5, 0xA9, 0xAC]),
        ]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, sel in cases:
                    m = run(mod, base(), {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bytes(
                        sel + oldb[len(sel):]), mask)
                    self.assertEqual(m.xmm[2], src)
                    m = run(mod, base(z=1), {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bytes(
                        sel + [0] * (16 - len(sel))), mask)
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 0x5555})
                self.assertEqual(m.xmm[9], pack_bytes(
                    cases[4][1] + oldb[8:]))
                # memory destination writes exactly
                # popcount(mask) bytes, rest untouched
                for mask, sel in cases:
                    m = run(mod, MEM, {2: src}, {0: 0x1000},
                            {0x1000: old}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_bytes(sel + oldb[len(sel):]),
                                     mask)
                m = run(mod, MEM16, {2: src}, {0: 0x1000},
                        {0x1000: old}, k={2: 0x5})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                self.assertEqual(m.memory.read(0x1010, 4),
                                 pack_bytes([0xA0, 0xA2, 0, 0]))
                m = run(mod, SIB, {2: src}, {1: 0x1000, 8: 0x10},
                        {0x1010: old}, k={3: 0xFFFF})
                self.assertEqual(m.memory.read(0x1010, 16), src)
                # alias dest = source (native)
                m = run(mod, ALIAS, {2: src}, k={2: 0x5555})
                self.assertEqual(m.xmm[2], pack_bytes(
                    cases[4][1] + srcb[8:]))
                m = run(mod, ALIAS, {2: src}, k={2: 0xFFFF})
                self.assertEqual(m.xmm[2], src)
                m = run(mod, ALIAS_Z, {2: src}, k={2: 0x5555})
                self.assertEqual(m.xmm[2], pack_bytes(
                    cases[4][1] + [0] * 8))
                m = run(mod, ALIAS, {2: src}, k={2: 0})
                self.assertEqual(m.xmm[2], src)


if __name__ == "__main__":
    unittest.main()

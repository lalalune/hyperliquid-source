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


# vpshuflw xmm1{k2}, xmm3, imm8 (merging / zeroing)
def base(z=0, imm=0x1B, w=0):
    return [0x62, 0xF1, 0xFF if w else 0x7F, 0x8A if z else 0x0A, 0x70, 0xCB, imm]


HIGH = [0x62, 0x51, 0x7F, 0x0F, 0x70, 0xCB, 0x09]  # xmm9{k7}, xmm11, 9
MEM = [0x62, 0xF1, 0x7F, 0x0A, 0x70, 0x08, 0x03]  # xmm1{k2}, [rax], 3
MEM16 = [0x62, 0xF1, 0x7F, 0x8A, 0x70, 0x48, 0x01, 0x00]  # {z} [rax+16], 0
SIB = [0x62, 0xB1, 0x7F, 0x0B, 0x70, 0x0C, 0x01, 0x01]  # {k3} [rcx+r8], 1
ALIAS = [0x62, 0xF1, 0x7F, 0x0A, 0x70, 0xC9, 0x1B]  # xmm1{k2}, xmm1, 0x1b
ALIAS_Z = [0x62, 0xF1, 0x7F, 0x8A, 0x70, 0xC9, 0x1B]


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (16 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vpshuflw", ("x", 1), ("x", 3), 0x1B | 2 << 8, 7, 16))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 0x1B | 2 << 8 | 1 << 11)
                row = dec(mod, base(w=1))
                self.assertEqual((row.op, row.cc), ("vpshuflw", 0x1B | 2 << 8))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 9 | 7 << 8))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 3 | 2 << 8))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 8 | 1 << 11, 8))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 1 | 3 << 8))
                for raw in ([0x62, 0xF1, 0x7F, 0x08, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x88, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x1A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x1A, 0x70, 0x08, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x2A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x4A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x6A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x02, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x77, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7C, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF0, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF3, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x71, 0xCB, 0x1B],
                            [0x62, 0xE1, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x62, 0xB1, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0xF2, 0x62, 0xF1, 0x7F, 0x0A, 0x70, 0xCB, 0x1B],
                            [0x48, 0x62, 0xF1, 0x7F, 0x0A, 0x70, 0xCB, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src words 1111..8888, old dest
        # AAAA..B2B2, low words selected by imm8 2-bit fields
        src = pack_bits([0x1111, 0x2222, 0x3333, 0x4444,
                         0x5555, 0x6666, 0x7777, 0x8888])
        old = pack_bits([0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD,
                         0xEEEE, 0xFFFF, 0xA1A1, 0xB2B2])
        hi = [0x5555, 0x6666, 0x7777, 0x8888]
        rev = [0x4444, 0x3333, 0x2222, 0x1111] + hi
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {1: old, 3: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(rev))
                m = run(mod, base(imm=0xE4), {1: old, 3: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], src)
                m = run(mod, base(imm=0x00), {1: old, 3: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits([0x1111] * 4 + hi))
                m = run(mod, base(imm=0xFF), {1: old, 3: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits([0x4444] * 4 + hi))
                for raw, mask, want in (
                        (base(), 0x55, [rev[0], 0xBBBB, rev[2], 0xDDDD,
                                        0x5555, 0xFFFF, 0x7777, 0xB2B2]),
                        (base(z=1), 0x55, [rev[0], 0, rev[2], 0,
                                           0x5555, 0, 0x7777, 0]),
                        (base(), 0xAA, [0xAAAA, rev[1], 0xCCCC, rev[3],
                                        0xEEEE, 0x6666, 0xA1A1, 0x8888]),
                        (base(z=1), 0xAA, [0, rev[1], 0, rev[3],
                                           0, 0x6666, 0, 0x8888]),
                        (base(w=1), 0x55, [rev[0], 0xBBBB, rev[2], 0xDDDD,
                                           0x5555, 0xFFFF, 0x7777, 0xB2B2]),
                        (base(z=1, w=1), 0x55, [rev[0], 0, rev[2], 0,
                                                0x5555, 0, 0x7777, 0]),
                        (base(), 0x00, [0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD,
                                        0xEEEE, 0xFFFF, 0xA1A1, 0xB2B2]),
                        (base(z=1), 0x00, [0] * 8),
                        (base(), 0xFF00, [0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD,
                                          0xEEEE, 0xFFFF, 0xA1A1, 0xB2B2]),
                        (base(z=1), 0xFF55, [rev[0], 0, rev[2], 0,
                                             0x5555, 0, 0x7777, 0]),
                        (base(), 0xFFFF, rev)):
                    m = run(mod, raw, {1: old, 3: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 0xFF})
                self.assertEqual(m.xmm[9], pack_bits(
                    [0x2222, 0x3333, 0x1111, 0x1111] + hi))
                m = run(mod, MEM, {1: old}, {0: 0x1000}, {0x1000: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x4444, 0x1111, 0x1111, 0x1111] + hi))
                m = run(mod, MEM16, {1: old}, {0: 0x1000},
                        {0x1000: pack_bits([0] * 8), 0x1010: src}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits([0x1111] * 4 + hi))
                m = run(mod, SIB, {1: old}, {1: 0x1000, 8: 0},
                        {0x1000: src}, k={3: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x2222, 0x1111, 0x1111, 0x1111] + hi))
                # alias dest = source
                m = run(mod, ALIAS, {1: old}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDDDD, 0xBBBB, 0xBBBB, 0xDDDD,
                     0xEEEE, 0xFFFF, 0xA1A1, 0xB2B2]))
                m = run(mod, ALIAS_Z, {1: old}, k={2: 0x55})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDDDD, 0, 0xBBBB, 0, 0xEEEE, 0, 0xA1A1, 0]))
                m = run(mod, ALIAS, {1: old}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDDDD, 0xCCCC, 0xBBBB, 0xAAAA,
                     0xEEEE, 0xFFFF, 0xA1A1, 0xB2B2]))


if __name__ == "__main__":
    unittest.main()

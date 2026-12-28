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


# vmovddup xmm1{k2}, xmm3 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF1, 0xFF, 0x8A if z else 0x0A, 0x12, 0xCB]


HIGH = [0x62, 0x51, 0xFF, 0x0F, 0x12, 0xCB]  # xmm9{k7}, xmm11
MEM = [0x62, 0xF1, 0xFF, 0x0A, 0x12, 0x08]  # xmm1{k2}, [rax]
MEM16 = [0x62, 0xF1, 0xFF, 0x8A, 0x12, 0x48, 0x02]  # {z} [rax+16]
SIB = [0x62, 0xB1, 0xFF, 0x0B, 0x12, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF1, 0xFF, 0x8A, 0x12, 0xC9]


def pack64(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, base())
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovddup", ("x", 1), ("x", 3), 2 << 12, 6, 8))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                for raw in ([0x62, 0xF1, 0xFF, 0x08, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x88, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x1A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x1A, 0x12, 0x08],
                            [0x62, 0xF1, 0xFF, 0x2A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x4A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x6A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x02, 0x12, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xF7, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF0, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF2, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF3, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x13, 0xCB],
                            [0x62, 0xE1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x62, 0xB1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0xF2, 0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xCB],
                            [0x48, 0x62, 0xF1, 0xFF, 0x0A, 0x12, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: src qwords low/high, old dest qwords
        src = pack64([0x2222222211111111, 0x4444444433333333])
        old = pack64([0xBBBBBBBBAAAAAAAA, 0xDDDDDDDDCCCCCCCC])
        dup = 0x2222222211111111
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {1: old, 3: src}, k={2: 0x3})
                self.assertEqual(m.xmm[1], pack64([dup, dup]))
                for raw, mask, want in (
                        (base(), 0x1, [dup, 0xDDDDDDDDCCCCCCCC]),
                        (base(z=1), 0x1, [dup, 0]),
                        (base(), 0x2, [0xBBBBBBBBAAAAAAAA, dup]),
                        (base(z=1), 0x2, [0, dup]),
                        (base(), 0x0, [0xBBBBBBBBAAAAAAAA,
                                       0xDDDDDDDDCCCCCCCC]),
                        (base(z=1), 0x0, [0, 0]),
                        (base(), 0xC, [0xBBBBBBBBAAAAAAAA,
                                       0xDDDDDDDDCCCCCCCC]),
                        (base(z=1), 0xD, [dup, 0]),
                        (base(), 0xFFFF, [dup, dup])):
                    m = run(mod, raw, {1: old, 3: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack64(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 11: src}, k={7: 0x3})
                self.assertEqual(m.xmm[9], pack64([dup, dup]))
                m = run(mod, MEM, {1: old}, {0: 0x1000},
                        {0x1000: pack64([0x0123456789ABCDEF,
                                         0xFEDCBA9876543210])}, k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack64([0x0123456789ABCDEF] * 2))
                m = run(mod, MEM16, {1: old}, {0: 0x1000},
                        {0x1000: pack64([0, 0]),
                         0x1010: pack64([0x0123456789ABCDEF, 0])}, k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack64([0x0123456789ABCDEF] * 2))
                m = run(mod, SIB, {1: old}, {1: 0x1000, 8: 0},
                        {0x1000: src}, k={3: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack64([dup, 0xDDDDDDDDCCCCCCCC]))
                # alias dest = source: low qword is old lane 0
                m = run(mod, ALIAS, {1: old}, k={2: 0x1})
                self.assertEqual(m.xmm[1], old)
                m = run(mod, ALIAS_Z, {1: old}, k={2: 0x1})
                self.assertEqual(m.xmm[1],
                                 pack64([0xBBBBBBBBAAAAAAAA, 0]))
                m = run(mod, ALIAS, {1: old}, k={2: 0x3})
                self.assertEqual(m.xmm[1],
                                 pack64([0xBBBBBBBBAAAAAAAA] * 2))


if __name__ == "__main__":
    unittest.main()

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


# vbroadcastss xmm1{k2}, xmm2 (merging / zeroing)
def base(z=0):
    return [0x62, 0xF2, 0x7D, 0x8A if z else 0x0A, 0x18, 0xCA]


HIGH = [0x62, 0x52, 0x7D, 0x0F, 0x18, 0xCA]  # xmm9{k7}, xmm10
MEM = [0x62, 0xF2, 0x7D, 0x0A, 0x18, 0x08]  # xmm1{k2}, [rax]
MEM4 = [0x62, 0xF2, 0x7D, 0x8A, 0x18, 0x48, 0x01]  # {z} [rax+4]
SIB = [0x62, 0xB2, 0x7D, 0x0B, 0x18, 0x0C, 0x01]  # {k3} [rcx+r8]
ALIAS = [0x62, 0xF2, 0x7D, 0x0A, 0x18, 0xC9]  # xmm1{k2}, xmm1
ALIAS_Z = [0x62, 0xF2, 0x7D, 0x8A, 0x18, 0xC9]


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
                                 ("vbroadcastss", ("x", 1), ("x", 2), 2 << 12, 6, 4))
                row = dec(mod, base(z=1))
                self.assertEqual(row.cc, 2 << 12 | 1 << 15)
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 10), 7 << 12))
                row = dec(mod, MEM)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("m", 0, None, 1, 0, False), 2 << 12))
                row = dec(mod, MEM4)
                self.assertEqual((row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 4, False), 2 << 12 | 1 << 15, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), 3 << 12))
                for raw in ([0x62, 0xF2, 0x7D, 0x08, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x88, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x1A, 0x18, 0x08],
                            [0x62, 0xF2, 0x7D, 0x2A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x4A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x6A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x02, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7F, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF0, 0x7D, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x75, 0x0A, 0x18, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x19, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x0A, 0x58, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x0A, 0x18, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x0A, 0x18, 0xCB],
                            [0x66, 0x62, 0xF2, 0x7D, 0x0A, 0x18, 0xCA],
                            [0x48, 0x62, 0xF2, 0x7D, 0x0A, 0x18, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        src = pack_bits([0x7F800001, 0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC])
        old = pack_bits([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, base(), {1: old, 2: src}, k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits([0x7F800001] * 4))
                for raw, mask, want in (
                        (base(), 1, [0x7F800001, 0x22222222, 0x33333333, 0x44444444]),
                        (base(z=1), 1, [0x7F800001, 0, 0, 0]),
                        (base(), 5, [0x7F800001, 0x22222222, 0x7F800001, 0x44444444]),
                        (base(z=1), 5, [0x7F800001, 0, 0x7F800001, 0]),
                        (base(), 10, [0x11111111, 0x7F800001, 0x33333333, 0x7F800001]),
                        (base(z=1), 10, [0, 0x7F800001, 0, 0x7F800001]),
                        (base(), 0, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (base(z=1), 0, [0, 0, 0, 0]),
                        (base(), 16, [0x11111111, 0x22222222, 0x33333333, 0x44444444]),
                        (base(z=1), 16, [0, 0, 0, 0]),
                        (base(), 21, [0x7F800001, 0x22222222, 0x7F800001, 0x44444444]),
                        (base(), 0xFFFF, [0x7F800001] * 4)):
                    m = run(mod, raw, {1: old, 2: src}, k={2: mask})
                    self.assertEqual(m.xmm[1], pack_bits(want), (raw, mask))
                m = run(mod, HIGH, {9: old, 10: src}, k={7: 15})
                self.assertEqual(m.xmm[9], pack_bits([0x7F800001] * 4))
                m = run(mod, MEM, {1: old}, {0: 0x1000},
                        {0x1000: pack_bits([0xDEADBEEF, 0x12345678, 0, 0])},
                        k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0xDEADBEEF, 0x22222222, 0xDEADBEEF, 0x44444444]))
                m = run(mod, MEM4, {1: old}, {0: 0x1000},
                        {0x1000: pack_bits([0xDEADBEEF, 0x12345678, 0, 0])},
                        k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits([0x12345678] * 4))
                m = run(mod, ALIAS, {1: old}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x11111111, 0x22222222, 0x11111111, 0x44444444]))
                m = run(mod, ALIAS_Z, {1: old}, k={2: 5})
                self.assertEqual(m.xmm[1], pack_bits(
                    [0x11111111, 0, 0x11111111, 0]))
                m = run(mod, ALIAS, {1: old}, k={2: 15})
                self.assertEqual(m.xmm[1], pack_bits([0x11111111] * 4))


if __name__ == "__main__":
    unittest.main()

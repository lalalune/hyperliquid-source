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


BASE = [0x62, 0xF1, 0xFD, 0x0A, 0x11, 0x08]  # [rax]{k2}, xmm1
MEM16 = [0x62, 0xF1, 0xFD, 0x0A, 0x11, 0x48, 0x01]  # [rax+16]{k2}
MEMNEG = [0x62, 0xF1, 0xFD, 0x0A, 0x11, 0x48, 0xFF]  # [rax-16]{k2}
SIB = [0x62, 0xB1, 0xFD, 0x0B, 0x11, 0x14, 0x01]  # [rcx+r8]{k3}, xmm2
HIGH = [0x62, 0x71, 0xFD, 0x0F, 0x11, 0x08]  # [rax]{k7}, xmm9


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovupd", ("m", 0, None, 1, 0, False),
                                  ("x", 1), 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 9), 7 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.size),
                                 (("m", 0, None, 1, 16, False), 7))
                row = dec(mod, MEMNEG)
                self.assertEqual(row.a, ("m", 0, None, 1, -16, False))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), ("x", 2), 3 << 12))
                # unmasked, z with/without mask, EVEX.b,
                # L'L, V'=0, vvvv, pp none/F3/F2, W=0,
                # m-mmmm 00/0F38/0F3A, load opcode 10,
                # register destination, source xmm17,
                # legacy prefix or REX before EVEX
                for raw in ([0x62, 0xF1, 0xFD, 0x08, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x8A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x88, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x1A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x2A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x4A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x6A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x02, 0x11, 0x08],
                            [0x62, 0xF1, 0xF5, 0x0A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x11, 0x08],
                            [0x62, 0xF1, 0x7D, 0x0A, 0x11, 0x08],
                            [0x62, 0xF0, 0xFD, 0x0A, 0x11, 0x08],
                            [0x62, 0xF2, 0xFD, 0x0A, 0x11, 0x08],
                            [0x62, 0xF3, 0xFD, 0x0A, 0x11, 0x08],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x10, 0x08],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x11, 0xC8],
                            [0x62, 0xE1, 0xFD, 0x0A, 0x11, 0x08],
                            [0x66, 0x62, 0xF1, 0xFD, 0x0A, 0x11, 0x08],
                            [0x48, 0x62, 0xF1, 0xFD, 0x0A, 0x11, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors: source=[1.0,SNaN], old
        # memory lanes distinct and kept where the
        # mask bit is clear (lane not written)
        source = pack_bits([0x3FF0000000000000, 0x7FF8000000000001])
        old = pack_bits([0x1111111111111111, 0x2222222222222222])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for mask, want in (
                        (0, [0x1111111111111111, 0x2222222222222222]),
                        (1, [0x3FF0000000000000, 0x2222222222222222]),
                        (2, [0x1111111111111111, 0x7FF8000000000001]),
                        (3, [0x3FF0000000000000, 0x7FF8000000000001]),
                        # mask bits above lane 1 ignored
                        (4, [0x1111111111111111, 0x2222222222222222]),
                        (5, [0x3FF0000000000000, 0x2222222222222222]),
                        (0xFFFF,
                         [0x3FF0000000000000, 0x7FF8000000000001])):
                    m = run(mod, BASE, {1: source}, {0: 0x1000},
                            {0x1000: old}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16),
                                     pack_bits(want), mask)
                    self.assertEqual(m.xmm[1], source)
                m = run(mod, HIGH, {9: source}, {0: 0x1000},
                        {0x1000: old}, k={7: 2})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0x1111111111111111, 0x7FF8000000000001]))
                m = run(mod, MEM16, {1: source}, {0: 0x1000},
                        {0x1000: old, 0x1010: old}, k={2: 3})
                self.assertEqual(m.memory.read(0x1000, 16), old)
                self.assertEqual(m.memory.read(0x1010, 16), source)
                m = run(mod, SIB, {2: source}, {1: 0x1000, 8: 0x40},
                        {0x1040: old}, k={3: 1})
                self.assertEqual(m.memory.read(0x1040, 16), pack_bits(
                    [0x3FF0000000000000, 0x2222222222222222]))


if __name__ == "__main__":
    unittest.main()

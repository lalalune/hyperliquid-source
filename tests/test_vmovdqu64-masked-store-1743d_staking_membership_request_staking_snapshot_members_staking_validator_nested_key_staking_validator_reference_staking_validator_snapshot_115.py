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


# vmovdqu64 [rax]{k2}, xmm1 (masked store, no z)
BASE = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x08]
HIGH = [0x62, 0x71, 0xFE, 0x0F, 0x7F, 0x08]  # [rax]{k7}, xmm9
MEM16 = [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x48, 0x01]  # [rax+16]{k2}
SIB = [0x62, 0xB1, 0xFE, 0x0B, 0x7F, 0x0C, 0x01]  # [rcx+r8]{k3}, xmm1


def pack_bits(values):
    result = 0
    for lane, value in enumerate(values):
        result |= value << (64 * lane)
    return result


OLD = pack_bits([0x1111111111111111, 0x2222222222222222])
SRC = pack_bits([0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, BASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size, row.width),
                                 ("vmovdqu64", ("m", 0, None, 1, 0, False),
                                  ("x", 1), 2 << 12, 6, 16))
                row = dec(mod, HIGH)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 0, None, 1, 0, False), ("x", 9), 7 << 12))
                row = dec(mod, MEM16)
                self.assertEqual((row.a, row.b, row.cc, row.size),
                                 (("m", 0, None, 1, 16, False), ("x", 1), 2 << 12, 7))
                row = dec(mod, SIB)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("m", 1, 8, 1, 0, False), ("x", 1), 3 << 12))
                for raw in (                            [0x62, 0xF1, 0xFE, 0x08, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x8A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x88, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x1A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x2A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x4A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x6A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x02, 0x7F, 0x08],
                            [0x62, 0xF1, 0x7E, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFD, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFC, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFF, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFA, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xF6, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF0, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF2, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF3, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF5, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF9, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x6F, 0x08],
                            [0x62, 0xE1, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0xCB],
                            [0x66, 0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x08],
                            [0x48, 0x62, 0xF1, 0xFE, 0x0A, 0x7F, 0x08]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # clear lanes keep old memory, bits above lane 1 ignored
                for mask, want in (
                        (3, SRC),
                        (0, OLD),
                        (1, pack_bits([0xAAAAAAAAAAAAAAAA,
                                       0x2222222222222222])),
                        (2, pack_bits([0x1111111111111111,
                                       0xBBBBBBBBBBBBBBBB])),
                        (4, OLD),
                        (7, SRC)):
                    m = run(mod, BASE, {1: SRC}, {0: 0x1000},
                            {0x1000: OLD}, k={2: mask})
                    self.assertEqual(m.memory.read(0x1000, 16), want)
                    self.assertEqual(m.xmm[1], SRC)
                m = run(mod, HIGH, {9: SRC}, {0: 0x1000},
                        {0x1000: OLD}, k={7: 1})
                self.assertEqual(m.memory.read(0x1000, 16), pack_bits(
                    [0xAAAAAAAAAAAAAAAA, 0x2222222222222222]))
                m = run(mod, MEM16, {1: SRC}, {0: 0x1000},
                        {0x1000: pack_bits([9, 9]), 0x1010: OLD},
                        k={2: 2})
                self.assertEqual(m.memory.read(0x1000, 16),
                                 pack_bits([9, 9]))
                self.assertEqual(m.memory.read(0x1010, 16), pack_bits(
                    [0x1111111111111111, 0xBBBBBBBBBBBBBBBB]))
                m = run(mod, SIB, {1: SRC}, {1: 0x1000, 8: 0x20},
                        {0x1020: OLD}, k={3: 1})
                self.assertEqual(m.memory.read(0x1020, 16), pack_bits(
                    [0xAAAAAAAAAAAAAAAA, 0x2222222222222222]))

if __name__ == "__main__":
    unittest.main()

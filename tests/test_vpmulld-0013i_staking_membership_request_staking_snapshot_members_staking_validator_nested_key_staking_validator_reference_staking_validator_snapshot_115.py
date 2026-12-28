import pathlib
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


def run(mod, raw, xmm, regs=None, mem=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


CASE_D = [0x62, 0xF2, 0x6D, 0x08, 0x40, 0xCB]
CASE_Q = [0x62, 0xF2, 0xED, 0x08, 0x40, 0xCB]
HIGH_D = [0x62, 0x52, 0x2D, 0x08, 0x40, 0xD9]
HIGH_Q = [0x62, 0x52, 0xAD, 0x08, 0x40, 0xD9]
MEM_D = [0x62, 0xF2, 0x6D, 0x08, 0x40, 0x09]
MEM16_Q = [0x62, 0xF2, 0xED, 0x08, 0x40, 0x49, 0x01]
SIB_D = [0x62, 0xD2, 0x6D, 0x08, 0x40, 0x4C, 0x80, 0x01]
ALIAS_D_V = [0x62, 0xF2, 0x75, 0x08, 0x40, 0xCB]
ALIAS_D_R = [0x62, 0xF2, 0x6D, 0x08, 0x40, 0xC9]
ALIAS_Q_V = [0x62, 0xF2, 0xF5, 0x08, 0x40, 0xCB]
ALIAS_Q_R = [0x62, 0xF2, 0xED, 0x08, 0x40, 0xC9]


def pack32(dwords):
    return sum((w & 0xFFFFFFFF) << (32 * i)
               for i, w in enumerate(dwords))


def pack64(qwords):
    return sum((w & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, w in enumerate(qwords))


A32 = pack32([3, -2, 0x10000, 0x7FFFFFFF])
B32 = pack32([7, 5, 0x10000, 2])
EXPECT32 = pack32([21, -10, 0, 0xFFFFFFFE])
A64 = pack64([3, -2])
B64 = pack64([7, 0x100000000])
EXPECT64 = pack64([21, -8589934592])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE_D)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpmulld", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, CASE_Q)
                self.assertEqual((row.op, row.a, row.b, row.size, row.cc),
                                 ("vpmullq", ("x", 1), ("x", 3), 6, 2))
                row = dec(mod, HIGH_D)
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                row = dec(mod, MEM_D)
                self.assertEqual(row.b, ("m", 1, None, 1, 0, False))
                row = dec(mod, MEM16_Q)
                self.assertEqual((row.b, row.size),
                                 (("m", 1, None, 1, 16, False), 7))
                row = dec(mod, SIB_D)
                self.assertEqual((row.b, row.size),
                                 (("m", 8, 0, 4, 16, False), 8))
                for raw in ([0x62, 0xF2, 0x6D, 0x28, 0x40, 0xCB],
                            [0x62, 0xF2, 0xED, 0x48, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6F, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x40, 0x09],
                            [0x62, 0xF2, 0xED, 0x18, 0x40, 0x09],
                            [0x62, 0xF2, 0x6D, 0x88, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x09, 0x40, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x40, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x40, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x41, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x3F, 0xCB],
                            [0x66, 0x62, 0xF2, 0x6D, 0x08, 0x40, 0xCB],
                            [0x48, 0x62, 0xF2, 0xED, 0x08, 0x40, 0xCB],
                            [0xC4, 0xE2, 0x69, 0x40, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="d"):
                m = run(mod, CASE_D, {2: A32, 3: B32})
                self.assertEqual(m.xmm[1], EXPECT32)
                m = run(mod, HIGH_D, {10: A32, 9: B32})
                self.assertEqual(m.xmm[11], EXPECT32)
                m = run(mod, MEM_D, {2: A32}, {1: 0x1000},
                        {0x1000: B32})
                self.assertEqual(m.xmm[1], EXPECT32)
                m = run(mod, SIB_D, {2: A32}, {8: 0x1000, 0: 0},
                        {0x1010: B32})
                self.assertEqual(m.xmm[1], EXPECT32)
                m = run(mod, ALIAS_D_V, {1: A32, 3: B32})
                self.assertEqual(m.xmm[1], EXPECT32)
                m = run(mod, ALIAS_D_R, {1: B32, 2: A32})
                self.assertEqual(m.xmm[1], EXPECT32)
            with self.subTest(mod=mod.__name__, op="q"):
                m = run(mod, CASE_Q, {2: A64, 3: B64})
                self.assertEqual(m.xmm[1], EXPECT64)
                m = run(mod, HIGH_Q, {10: A64, 9: B64})
                self.assertEqual(m.xmm[11], EXPECT64)
                m = run(mod, MEM16_Q, {2: A64}, {1: 0x1000},
                        {0x1010: B64})
                self.assertEqual(m.xmm[1], EXPECT64)
                m = run(mod, ALIAS_Q_V, {1: A64, 3: B64})
                self.assertEqual(m.xmm[1], EXPECT64)
                m = run(mod, ALIAS_Q_R, {1: B64, 2: A64})
                self.assertEqual(m.xmm[1], EXPECT64)


if __name__ == "__main__":
    unittest.main()

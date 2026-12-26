import math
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


# dest xmm0, SRC1 xmm2 (VEX.vvvv), SRC2 xmm1 (r/m); verified
# with as/objdump: c5 ea 51 c1 / c5 eb 51 c1.
CASES = {'vsqrtss': [197, 234, 81, 193],
         'vsqrtsd': [197, 235, 81, 193]}
EXT = {'vsqrtss': [196, 65, 42, 81, 193],
       'vsqrtsd': [196, 65, 43, 81, 193]}

SRC1 = 0x112233445566778899AABBCCDDEEFF00
SS = [(16.0, 4.0), (2.0, None), (0.25, 0.5)]
SD = [(81.0, 9.0), (2.0, None), (0.25, 0.5)]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 1))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(dec(mod, raw[:-1] + [0]).op, op)
                    row = dec(mod, EXT[op])
                    self.assertEqual((row.op, row.a, row.b, row.cc),
                                     (op, ("x", 8), ("x", 9), 10))
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [197, 238, 81, 193])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for value, root in SS:
                    want = (SRC1 & ~0xFFFFFFFF) | f32(
                        math.sqrt(value) if root is None else root)
                    m = run(mod, CASES['vsqrtss'],
                            {0: (1 << 128) - 1, 1: f32(value), 2: SRC1})
                    self.assertEqual(m.xmm[0], want, value)
                m = run(mod, CASES['vsqrtss'],
                        {0: 0, 1: f32(-0.0), 2: SRC1})
                self.assertEqual(m.xmm[0],
                                 (SRC1 & ~0xFFFFFFFF) | f32(-0.0))
                m = run(mod, CASES['vsqrtss'],
                        {0: 0, 1: f32(-4.0), 2: SRC1})
                self.assertEqual(m.xmm[0],
                                 (SRC1 & ~0xFFFFFFFF) | 0xFFC00000)
                m = run(mod, CASES['vsqrtss'],
                        {0: 0, 1: 0x7F800001, 2: SRC1})
                self.assertEqual(m.xmm[0],
                                 (SRC1 & ~0xFFFFFFFF) | 0x7FC00001)
                m = run(mod, CASES['vsqrtss'][:-1] + [0],
                        {0: 0, 2: SRC1}, {0: 0x1000}, {0x1000: f32(49.0)})
                self.assertEqual(m.xmm[0],
                                 (SRC1 & ~0xFFFFFFFF) | f32(7.0))
                m = run(mod, EXT['vsqrtss'], {9: f32(49.0), 10: SRC1})
                self.assertEqual(m.xmm[8],
                                 (SRC1 & ~0xFFFFFFFF) | f32(7.0))
                for value, root in SD:
                    want = (SRC1 & ~0xFFFFFFFFFFFFFFFF) | f64(
                        math.sqrt(value) if root is None else root)
                    m = run(mod, CASES['vsqrtsd'],
                            {0: (1 << 128) - 1, 1: f64(value), 2: SRC1})
                    self.assertEqual(m.xmm[0], want, value)
                m = run(mod, CASES['vsqrtsd'],
                        {0: 0, 1: f64(-0.0), 2: SRC1})
                self.assertEqual(m.xmm[0],
                                 (SRC1 & ~0xFFFFFFFFFFFFFFFF) | f64(-0.0))
                m = run(mod, CASES['vsqrtsd'],
                        {0: 0, 1: f64(-1.0), 2: SRC1})
                self.assertEqual(
                    m.xmm[0],
                    (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0xFFF8000000000000)
                m = run(mod, CASES['vsqrtsd'],
                        {0: 0, 1: 0x7FF0000000000001, 2: SRC1})
                self.assertEqual(
                    m.xmm[0],
                    (SRC1 & ~0xFFFFFFFFFFFFFFFF) | 0x7FF8000000000001)
                m = run(mod, CASES['vsqrtsd'][:-1] + [0],
                        {0: 0, 2: SRC1}, {0: 0x1000}, {0x1000: f64(121.0)})
                self.assertEqual(
                    m.xmm[0], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | f64(11.0))
                m = run(mod, EXT['vsqrtsd'], {9: f64(121.0), 10: SRC1})
                self.assertEqual(
                    m.xmm[8], (SRC1 & ~0xFFFFFFFFFFFFFFFF) | f64(11.0))

if __name__ == "__main__":
    unittest.main()

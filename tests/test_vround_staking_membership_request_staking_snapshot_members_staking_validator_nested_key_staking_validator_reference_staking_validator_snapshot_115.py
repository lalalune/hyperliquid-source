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


# VEX.128.66.0F3A forms: vroundps xmm0,xmm1,1 (floor),
# vroundpd xmm0,xmm1,2 (ceil), vroundss xmm0,xmm1,xmm2,3
# (truncate), vroundsd xmm0,xmm1,xmm2,0 (nearest-even).
CASES = {'vroundps': [196, 227, 121, 8, 193, 1],
         'vroundpd': [196, 227, 121, 9, 193, 2],
         'vroundss': [196, 227, 113, 10, 194, 3],
         'vroundsd': [196, 227, 113, 11, 194, 0]}
EXT = {'vroundps': [196, 67, 121, 8, 193, 1],
       'vroundpd': [196, 67, 121, 9, 193, 2],
       'vroundss': [196, 67, 49, 10, 194, 3],
       'vroundsd': [196, 67, 49, 11, 194, 0]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= f32(lane) << (32 * i)
    return value


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.target, raw[-1])
                    if op in ("vroundps", "vroundpd"):
                        self.assertEqual(row.b, ("x", 1))
                        self.assertIsNone(row.cc)
                    else:
                        self.assertEqual(row.b, ("x", 2))
                        self.assertEqual(row.cc, 1)
                    mem = dec(mod, raw[:-2] + [0, raw[-1]])
                    self.assertEqual((mem.op, mem.target), (op, raw[-1]))
                    row = dec(mod, EXT[op])
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 9 if op in
                                             ("vroundps", "vroundpd")
                                             else 10))
                    if op in ("vroundss", "vroundsd"):
                        self.assertEqual(row.cc, 9)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # VEX.vvvv is reserved for the packed forms.
                with self.assertRaises(mod.EvidenceError):
                    dec(mod, [196, 227, 113, 8, 193, 1])

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Packed single, floor; then nearest-even ties.
                src = pack32([1.5, -1.5, 2.5, -0.5])
                m = run(mod, CASES['vroundps'], {1: src})
                self.assertEqual(m.xmm[0],
                                 pack32([1.0, -2.0, 2.0, -1.0]))
                raw = CASES['vroundps'][:-1] + [0]
                m = run(mod, raw, {1: pack32([0.5, 1.5, 2.5, 3.5])})
                self.assertEqual(m.xmm[0],
                                 pack32([0.0, 2.0, 2.0, 4.0]))
                # Packed double, ceil.
                src = f64(1.5) | f64(-1.5) << 64
                m = run(mod, CASES['vroundpd'], {1: src})
                self.assertEqual(m.xmm[0], f64(2.0) | f64(-1.0) << 64)
                # Scalar single, truncate; upper bits from src1.
                upper = 0x0123456789ABCDEFFEDCBA9876543210
                m = run(mod, CASES['vroundss'],
                        {1: upper, 2: f32(-1.9)})
                self.assertEqual(m.xmm[0], (upper & ~0xFFFFFFFF)
                                 | f32(-1.0))
                # Scalar double, nearest-even incl. sign of zero.
                m = run(mod, CASES['vroundsd'],
                        {1: upper, 2: f64(2.5)})
                self.assertEqual(m.xmm[0], (upper & ~((1 << 64) - 1))
                                 | f64(2.0))
                m = run(mod, CASES['vroundsd'],
                        {1: upper, 2: f64(-0.5)})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1),
                                 f64(-0.0))
                # Memory forms (m128/m128/m32/m64).
                m = run(mod, CASES['vroundps'][:-2] + [0, 1], {},
                        {0: 0x1000}, {0x1000: pack32([1.5, -1.5,
                                                       2.5, -0.5])})
                self.assertEqual(m.xmm[0],
                                 pack32([1.0, -2.0, 2.0, -1.0]))
                m = run(mod, CASES['vroundss'][:-2] + [0, 3],
                        {1: upper}, {0: 0x1000},
                        {0x1000: f32(1.9) | (0xFFFFFFFF << 32)})
                self.assertEqual(m.xmm[0], (upper & ~0xFFFFFFFF)
                                 | f32(1.0))
                m = run(mod, CASES['vroundsd'][:-2] + [0, 0],
                        {1: upper}, {0: 0x1000}, {0x1000: f64(3.5)})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1), f64(4.0))
                # Extended registers execute.
                m = run(mod, EXT['vroundps'],
                        {9: pack32([1.5, -1.5, 2.5, -0.5])})
                self.assertEqual(m.xmm[8],
                                 pack32([1.0, -2.0, 2.0, -1.0]))
                m = run(mod, EXT['vroundss'],
                        {9: upper, 10: f32(-1.9)})
                self.assertEqual(m.xmm[8], (upper & ~0xFFFFFFFF)
                                 | f32(-1.0))

if __name__ == "__main__":
    unittest.main()

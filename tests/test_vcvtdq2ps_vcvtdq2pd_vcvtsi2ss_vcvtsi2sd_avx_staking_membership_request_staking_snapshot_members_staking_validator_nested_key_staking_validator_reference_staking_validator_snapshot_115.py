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


def run(mod, raw, xmm, regs=None):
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
    machine.step(dec(mod, raw))
    return machine


CASES = {'vcvtdq2ps': [197, 248, 91, 193], 'vcvtdq2pd': [197, 250, 230, 193], 'vcvtsi2ss': [197, 242, 42, 192], 'vcvtsi2sd': [197, 243, 42, 192]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="ext"):
                row = dec(mod, [0xC4, 0x41, 0x78, 0x5B, 0xC1])
                self.assertEqual((row.op, row.a, row.b),
                                 ("vcvtdq2ps", ("x", 8), ("x", 9)))
                row = dec(mod, [0xC4, 0x41, 0x32, 0x2A, 0xC0])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vcvtsi2ss", ("x", 8), ("r", 8), 9, 4))
                row = dec(mod, [0xC4, 0x41, 0xB3, 0x2A, 0xC0])
                self.assertEqual((row.op, row.a, row.b, row.cc, row.width),
                                 ("vcvtsi2sd", ("x", 8), ("r", 8), 9, 8))
                row = dec(mod, [0xC4, 0xE1, 0xF2, 0x2A, 0xC0])
                self.assertEqual((row.op, row.width), ("vcvtsi2ss", 8))

    def test_execute(self):
        full = (1 << 128) - 1
        keep = pack32([0x11111111, 0x22222222, 0x33333333, 0x44444444])
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = pack32([1, -2, 16777217, -2147483648])
                m = run(mod, CASES["vcvtdq2ps"], {0: full, 1: src})
                self.assertEqual(m.xmm[0], pack32(
                    [f32(1.0), f32(-2.0), f32(16777216.0),
                     f32(-2147483648.0)]))
                src = pack32([3, -4]) | (full << 64)
                m = run(mod, CASES["vcvtdq2pd"], {0: full, 1: src & full})
                self.assertEqual(m.xmm[0], f64(3.0) | f64(-4.0) << 64)
                # scalar forms keep the upper lanes of src1 (xmm1);
                # the r32 form reads only the low dword of eax
                m = run(mod, CASES["vcvtsi2ss"], {0: full, 1: keep},
                        {0: 0xFFFFFFFFFFFFFFFB})
                self.assertEqual(m.xmm[0], (keep & ~0xFFFFFFFF) | f32(-5.0))
                m = run(mod, CASES["vcvtsi2sd"], {0: full, 1: keep},
                        {0: 7})
                self.assertEqual(m.xmm[0],
                                 (keep & ~0xFFFFFFFFFFFFFFFF) | f64(7.0))
                # VEX.W=1 reads the full signed r64
                m = run(mod, [0xC4, 0xE1, 0xF2, 0x2A, 0xC0],
                        {0: full, 1: keep}, {0: 1 << 40})
                self.assertEqual(m.xmm[0],
                                 (keep & ~0xFFFFFFFF) | f32(float(1 << 40)))
                m = run(mod, [0xC4, 0xE1, 0xF3, 0x2A, 0xC0],
                        {0: full, 1: keep}, {0: (1 << 64) - (1 << 40)})
                self.assertEqual(m.xmm[0], (keep & ~0xFFFFFFFFFFFFFFFF)
                                 | f64(-float(1 << 40)))
                # memory sources
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.memory.write(0x1000, 16,
                                     pack32([10, 20, 30, 40]))
                machine.step(dec(mod, [0xC5, 0xF8, 0x5B, 0x00]))
                self.assertEqual(machine.xmm[0], pack32(
                    [f32(10.0), f32(20.0), f32(30.0), f32(40.0)]))
                machine.xmm[1] = keep
                machine.memory.write(0x1000, 4, 0xFFFFFFF9)
                machine.step(dec(mod, [0xC5, 0xF2, 0x2A, 0x00]))
                self.assertEqual(machine.xmm[0],
                                 (keep & ~0xFFFFFFFF) | f32(-7.0))
                machine.memory.write(0x1000, 8, (1 << 64) - 9)
                machine.step(dec(mod, [0xC4, 0xE1, 0xF3, 0x2A, 0x00]))
                self.assertEqual(machine.xmm[0],
                                 (keep & ~0xFFFFFFFFFFFFFFFF) | f64(-9.0))

if __name__ == "__main__":
    unittest.main()

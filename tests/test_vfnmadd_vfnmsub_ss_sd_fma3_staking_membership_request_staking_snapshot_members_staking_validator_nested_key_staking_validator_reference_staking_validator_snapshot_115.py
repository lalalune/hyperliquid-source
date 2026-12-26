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


# dest xmm0, vvvv xmm1, third operand xmm2 (as/objdump verified:
# c4 e2 71 9d/ad/bd/9f/af/bf c2 ss, c4 e2 f1 9d/ad/bd/9f/af/bf c2 sd)
CASES = {'vfnmadd132ss': [0xC4, 0xE2, 0x71, 0x9D, 0xC2],
         'vfnmadd213ss': [0xC4, 0xE2, 0x71, 0xAD, 0xC2],
         'vfnmadd231ss': [0xC4, 0xE2, 0x71, 0xBD, 0xC2],
         'vfnmsub132ss': [0xC4, 0xE2, 0x71, 0x9F, 0xC2],
         'vfnmsub213ss': [0xC4, 0xE2, 0x71, 0xAF, 0xC2],
         'vfnmsub231ss': [0xC4, 0xE2, 0x71, 0xBF, 0xC2],
         'vfnmadd132sd': [0xC4, 0xE2, 0xF1, 0x9D, 0xC2],
         'vfnmadd213sd': [0xC4, 0xE2, 0xF1, 0xAD, 0xC2],
         'vfnmadd231sd': [0xC4, 0xE2, 0xF1, 0xBD, 0xC2],
         'vfnmsub132sd': [0xC4, 0xE2, 0xF1, 0x9F, 0xC2],
         'vfnmsub213sd': [0xC4, 0xE2, 0xF1, 0xAF, 0xC2],
         'vfnmsub231sd': [0xC4, 0xE2, 0xF1, 0xBF, 0xC2]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum(f32(v) << (32 * i) for i, v in enumerate(values))


def pack64(values):
    return sum(f64(v) << (64 * i) for i, v in enumerate(values))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.cc, 1)
                    # extended registers: xmm8, xmm9 (vvvv), xmm10
                    raw_ext = [0xC4, 0x42, raw[2] & 0x80 | 0x31, raw[3], 0xC2]
                    row = dec(mod, raw_ext)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    # memory third operand decodes as memory
                    row = dec(mod, raw[:4] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")
                    self.assertEqual(row.cc, 1)

    def test_execute(self):
        upper = 0x0123456789ABCDEFFEDCBA9876543210
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # ss: dest low 2.0, src2 low 10.0, src3 low 0.5;
                # upper bits of dest must be preserved.
                dest = (upper & ~0xFFFFFFFF) | f32(2.0)
                src2 = (upper & ~0xFFFFFFFF) | f32(10.0)
                src3 = (upper & ~0xFFFFFFFF) | f32(0.5)
                expect_ss = {
                    'vfnmadd132ss': 9.0, 'vfnmadd213ss': -19.5,
                    'vfnmadd231ss': -3.0, 'vfnmsub132ss': -11.0,
                    'vfnmsub213ss': -20.5, 'vfnmsub231ss': -7.0,
                }
                for op, value in expect_ss.items():
                    m = run(mod, CASES[op], {0: dest, 1: src2, 2: src3})
                    self.assertEqual(
                        m.xmm[0],
                        (upper & ~0xFFFFFFFF) | f32(value), op)
                # sd: dest low 2.0, src2 low 10.0, src3 low 0.5
                dest = (upper & ~((1 << 64) - 1)) | f64(2.0)
                src2 = (upper & ~((1 << 64) - 1)) | f64(10.0)
                src3 = (upper & ~((1 << 64) - 1)) | f64(0.5)
                expect_sd = {
                    'vfnmadd132sd': 9.0, 'vfnmadd213sd': -19.5,
                    'vfnmadd231sd': -3.0, 'vfnmsub132sd': -11.0,
                    'vfnmsub213sd': -20.5, 'vfnmsub231sd': -7.0,
                }
                for op, value in expect_sd.items():
                    m = run(mod, CASES[op], {0: dest, 1: src2, 2: src3})
                    self.assertEqual(
                        m.xmm[0],
                        (upper & ~((1 << 64) - 1)) | f64(value), op)
                # memory third operand reads only m64:
                # vfnmsub231sd xmm0, xmm1, [rax], sentinel above
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [(1 << 128) - 1] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[0] = dest
                machine.xmm[1] = src2
                machine.memory.write(0, 16,
                                     f64(0.5) | (0xFFFFFFFFFFFFFFFF << 64))
                machine.step(dec(mod, [0xC4, 0xE2, 0xF1, 0xBF, 0x00]))
                self.assertEqual(
                    machine.xmm[0],
                    (upper & ~((1 << 64) - 1)) | f64(-7.0))
                # extended registers: vfnmadd132ss xmm8, xmm9, xmm10
                m = run(mod, [0xC4, 0x42, 0x31, 0x9D, 0xC2],
                        {8: (upper & ~0xFFFFFFFF) | f32(2.0),
                         9: f32(10.0), 10: f32(0.5)})
                self.assertEqual(
                    m.xmm[8], (upper & ~0xFFFFFFFF) | f32(9.0))

if __name__ == "__main__":
    unittest.main()

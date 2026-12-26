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


CASES = {'vcvtps2pd': [197, 248, 90, 194], 'vcvtpd2ps': [197, 249, 90, 194],
         'vcvtps2dq': [197, 249, 91, 194], 'vcvttps2dq': [197, 250, 91, 194],
         'vcvtpd2dq': [197, 251, 230, 194], 'vcvttpd2dq': [197, 249, 230, 194]}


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
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 0))
                    self.assertEqual(row.b, ("x", 2))
                    # three-byte VEX (map 1) form, xmm8 from xmm9
                    pp = raw[1] & 3
                    raw3 = [0xC4, 0x41, 0x78 | pp, raw[2], 0xC1]
                    row = dec(mod, raw3)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 9))
                    # memory source decodes as a memory operand
                    row = dec(mod, raw[:3] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                src = f32(1.5) | f32(-2.25) << 32 | full << 64
                m = run(mod, CASES["vcvtps2pd"], {0: full, 2: src & full})
                self.assertEqual(m.xmm[0], f64(1.5) | f64(-2.25) << 64)
                src = f64(1.5) | f64(-2.25) << 64
                m = run(mod, CASES["vcvtpd2ps"], {0: full, 2: src})
                self.assertEqual(m.xmm[0], f32(1.5) | f32(-2.25) << 32)
                src = pack32([f32(1.5), f32(2.5), f32(-1.5), 0x7FC00000])
                m = run(mod, CASES["vcvtps2dq"], {0: full, 2: src})
                self.assertEqual(m.xmm[0],
                                 pack32([2, 2, -2, 0x80000000]))
                src = pack32([f32(1.9), f32(-1.9), f32(2147483648.0),
                              0x7F800000])
                m = run(mod, CASES["vcvttps2dq"], {0: full, 2: src})
                self.assertEqual(m.xmm[0],
                                 pack32([1, -1, 0x80000000, 0x80000000]))
                src = f64(3.5) | f64(-0.5) << 64
                m = run(mod, CASES["vcvtpd2dq"], {0: full, 2: src})
                self.assertEqual(m.xmm[0], pack32([4, 0]))
                src = f64(-3.9) | f64(1e30) << 64
                m = run(mod, CASES["vcvttpd2dq"], {0: full, 2: src})
                self.assertEqual(m.xmm[0], pack32([-3, 0x80000000]))
                # memory source: vcvtpd2ps xmm0, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.memory.write(0, 16, f64(0.5) | f64(-0.25) << 64)
                machine.step(dec(mod, [0xC5, 0xF9, 0x5A, 0x00]))
                self.assertEqual(machine.xmm[0],
                                 f32(0.5) | f32(-0.25) << 32)
                # extended registers via three-byte VEX
                src = f32(1.5) | f32(-2.25) << 32
                m = run(mod, [0xC4, 0x41, 0x78, 0x5A, 0xC1],
                        {8: full, 9: src})
                self.assertEqual(m.xmm[8], f64(1.5) | f64(-2.25) << 64)

if __name__ == "__main__":
    unittest.main()

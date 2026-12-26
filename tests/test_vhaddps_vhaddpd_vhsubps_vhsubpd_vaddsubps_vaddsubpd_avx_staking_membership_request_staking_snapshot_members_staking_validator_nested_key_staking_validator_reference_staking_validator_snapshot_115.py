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


# dest xmm0, first source xmm1 (vvvv), second source xmm2
CASES = {'vhaddps': [0xC5, 0xF3, 0x7C, 0xC2], 'vhaddpd': [0xC5, 0xF1, 0x7C, 0xC2],
         'vhsubps': [0xC5, 0xF3, 0x7D, 0xC2], 'vhsubpd': [0xC5, 0xF1, 0x7D, 0xC2],
         'vaddsubps': [0xC5, 0xF3, 0xD0, 0xC2], 'vaddsubpd': [0xC5, 0xF1, 0xD0, 0xC2]}


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


def pack64(values):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i) for i, v in enumerate(values))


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
                    pp = raw[1] & 3
                    row = dec(mod, [0xC4, 0x41, 0x30 | pp, raw[2], 0xC2])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    self.assertEqual(row.cc, 9)
                    row = dec(mod, raw[:3] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                a32 = pack32([f32(v) for v in (1.0, 2.0, 3.0, 4.0)])
                b32 = pack32([f32(v) for v in (10.0, 20.0, 30.0, 40.0)])
                m = run(mod, CASES["vhaddps"], {0: full, 1: a32, 2: b32})
                self.assertEqual(m.xmm[0], pack32([f32(v) for v in (3.0, 7.0, 30.0, 70.0)]))
                m = run(mod, CASES["vhsubps"], {0: full, 1: a32, 2: b32})
                self.assertEqual(m.xmm[0], pack32([f32(v) for v in (-1.0, -1.0, -10.0, -10.0)]))
                m = run(mod, CASES["vaddsubps"], {0: full, 1: a32, 2: b32})
                self.assertEqual(m.xmm[0], pack32([f32(v) for v in (-9.0, 22.0, -27.0, 44.0)]))
                a64 = pack64([f64(1.5), f64(2.5)])
                b64 = pack64([f64(10.0), f64(20.0)])
                m = run(mod, CASES["vhaddpd"], {0: full, 1: a64, 2: b64})
                self.assertEqual(m.xmm[0], pack64([f64(4.0), f64(30.0)]))
                m = run(mod, CASES["vhsubpd"], {0: full, 1: a64, 2: b64})
                self.assertEqual(m.xmm[0], pack64([f64(-1.0), f64(-10.0)]))
                m = run(mod, CASES["vaddsubpd"], {0: full, 1: a64, 2: b64})
                self.assertEqual(m.xmm[0], pack64([f64(-8.5), f64(22.5)]))
                # sNaN first operand is quieted, payload kept
                snan = pack32([0x7F800001, f32(1.0), f32(3.0), f32(4.0)])
                m = run(mod, CASES["vhaddps"], {0: full, 1: snan, 2: b32})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x7FC00001)
                # inf - inf gives the indefinite NaN
                infs = pack32([f32(float("inf"))] * 4)
                m = run(mod, CASES["vhsubps"], {0: full, 1: infs, 2: b32})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xFFC00000)
                m = run(mod, CASES["vhsubpd"],
                        {0: full, 1: pack64([f64(float("inf"))] * 2), 2: b64})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFFFFFFFFFF, 0xFFF8000000000000)
                # memory second source: vhaddps xmm0, xmm1, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [full] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = a32
                machine.memory.write(0, 16, b32)
                machine.step(dec(mod, [0xC5, 0xF3, 0x7C, 0x00]))
                self.assertEqual(machine.xmm[0],
                                 pack32([f32(v) for v in (3.0, 7.0, 30.0, 70.0)]))
                # extended registers via three-byte VEX
                m = run(mod, [0xC4, 0x41, 0x31, 0xD0, 0xC2],
                        {8: full, 9: a64, 10: b64})
                self.assertEqual(m.xmm[8], pack64([f64(-8.5), f64(22.5)]))

if __name__ == "__main__":
    unittest.main()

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


# first operand xmm0, second operand xmm2, vvvv reserved 1111
CASES = {'vcomiss': [0xC5, 0xF8, 0x2F, 0xC2], 'vucomiss': [0xC5, 0xF8, 0x2E, 0xC2],
         'vcomisd': [0xC5, 0xF9, 0x2F, 0xC2], 'vucomisd': [0xC5, 0xF9, 0x2E, 0xC2]}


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
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.width, 4 if op.endswith("ss") else 8)
                    pp = raw[1] & 3
                    row = dec(mod, [0xC4, 0x41, 0x78 | pp, raw[2], 0xC2])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 8))
                    self.assertEqual(row.b, ("x", 10))
                    row = dec(mod, raw[:3] + [0x00])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")

    def test_execute(self):
        full = (1 << 128) - 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # greater: ZF=PF=CF=0, operands unchanged
                m = run(mod, CASES["vcomiss"], {0: f32(2.0) | (full << 32), 2: f32(1.0)})
                self.assertEqual((m.zf, m.pf, m.cf, m.of, m.sf, m.af),
                                 (False, False, False, False, False, False))
                self.assertEqual(m.xmm[0], f32(2.0) | (full << 32))
                # less: CF=1 only
                m = run(mod, CASES["vucomiss"], {0: f32(1.0), 2: f32(2.0)})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, True))
                # equal, including +0 == -0: ZF=1 only
                m = run(mod, CASES["vcomiss"], {0: f32(0.0), 2: f32(-0.0)})
                self.assertEqual((m.zf, m.pf, m.cf), (True, False, False))
                # unordered (NaN either side): ZF=PF=CF=1
                m = run(mod, CASES["vucomiss"], {0: 0x7FC00000, 2: f32(1.0)})
                self.assertEqual((m.zf, m.pf, m.cf), (True, True, True))
                m = run(mod, CASES["vcomiss"], {0: f32(1.0), 2: 0xFFC00000})
                self.assertEqual((m.zf, m.pf, m.cf), (True, True, True))
                # double forms read the low 64 bits only
                m = run(mod, CASES["vcomisd"],
                        {0: f64(1.5) | (full << 64), 2: f64(2.5) | (full << 64)})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, True))
                m = run(mod, CASES["vucomisd"], {0: f64(2.5), 2: f64(2.5)})
                self.assertEqual((m.zf, m.pf, m.cf), (True, False, False))
                m = run(mod, CASES["vcomisd"], {0: 0x7FF8000000000000, 2: f64(1.0)})
                self.assertEqual((m.zf, m.pf, m.cf), (True, True, True))
                # memory second operand: vcomiss xmm0, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[0] = f32(3.0)
                machine.memory.write(0, 4, f32(4.0))
                machine.step(dec(mod, [0xC5, 0xF8, 0x2F, 0x00]))
                self.assertEqual((machine.zf, machine.pf, machine.cf),
                                 (False, False, True))
                # extended registers via three-byte VEX
                m = run(mod, [0xC4, 0x41, 0x79, 0x2F, 0xC2],
                        {8: f64(9.0), 10: f64(8.0)})
                self.assertEqual((m.zf, m.pf, m.cf), (False, False, False))

if __name__ == "__main__":
    unittest.main()

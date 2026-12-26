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


# Two-byte VEX (C5), dest xmm1, source xmm2; pp 0=ss, 1=sd
CASES = {'vcomiss': [0xC5, 0xF8, 0x2F, 0xCA],
         'vcomisd': [0xC5, 0xF9, 0x2F, 0xCA],
         'vucomiss': [0xC5, 0xF8, 0x2E, 0xCA],
         'vucomisd': [0xC5, 0xF9, 0x2E, 0xCA]}


def f32bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 2))
                    self.assertEqual(row.width, 8 if op.endswith("sd") else 4)
                    # three-byte VEX, extended xmm9/xmm10 (R/B inverted)
                    row = dec(mod, [0xC4, 0x41, 0x78 | (raw[1] & 3),
                                    raw[2], 0xCA])
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 9))
                    self.assertEqual(row.b, ("x", 10))
                    # memory second source [rax]
                    row = dec(mod, raw[:3] + [0x08])
                    self.assertEqual(row.op, op)
                    self.assertNotEqual(row.b[0], "x")

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vcomiss less: CF=1, ZF=PF=0
                m = run(mod, CASES["vcomiss"],
                        {1: f32bits(1.5), 2: f32bits(2.5)})
                self.assertTrue(m.cf)
                self.assertFalse(m.zf)
                self.assertFalse(m.pf)
                self.assertFalse(m.of)
                self.assertFalse(m.sf)
                self.assertFalse(m.af)
                # vucomiss greater: all clear; equal: ZF=1 only
                m = run(mod, CASES["vucomiss"],
                        {1: f32bits(2.5), 2: f32bits(1.5)})
                self.assertFalse(m.cf or m.zf or m.pf)
                m = run(mod, CASES["vucomiss"],
                        {1: f32bits(-0.0), 2: f32bits(0.0)})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf or m.pf)
                # unordered (NaN source): ZF=PF=CF=1, OF/SF/AF cleared
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = True
                machine.pf = machine.af = True
                machine.xmm[1] = f32bits(1.0)
                machine.xmm[2] = 0x7FC00000  # quiet NaN
                machine.step(dec(mod, CASES["vcomiss"]))
                self.assertTrue(machine.zf and machine.pf and machine.cf)
                self.assertFalse(machine.of or machine.sf or machine.af)
                # vcomisd/vucomisd double precision, incl. infinity
                m = run(mod, CASES["vcomisd"],
                        {1: f64bits(1e300), 2: f64bits(float("inf"))})
                self.assertTrue(m.cf)
                self.assertFalse(m.zf or m.pf)
                m = run(mod, CASES["vucomisd"],
                        {1: f64bits(3.25), 2: f64bits(3.25)})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf or m.pf)
                # memory second source: vcomiss xmm1, [rax]
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = machine.of = False
                machine.pf = machine.af = False
                machine.xmm[1] = f32bits(1.5)
                machine.memory.write(0, 4, f32bits(2.5))
                machine.step(dec(mod, [0xC5, 0xF8, 0x2F, 0x08]))
                self.assertTrue(machine.cf)
                self.assertFalse(machine.zf)
                # extended registers execute: vucomisd xmm9, xmm10
                m = run(mod, [0xC4, 0x41, 0x79, 0x2E, 0xCA],
                        {9: f64bits(1.0), 10: f64bits(2.0)})
                self.assertTrue(m.cf)
                self.assertFalse(m.zf or m.pf)

if __name__ == "__main__":
    unittest.main()

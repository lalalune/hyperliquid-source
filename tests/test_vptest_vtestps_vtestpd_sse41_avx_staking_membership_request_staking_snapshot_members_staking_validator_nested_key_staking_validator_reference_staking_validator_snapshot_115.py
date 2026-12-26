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


CASES = {'vptest': [196, 226, 121, 23, 194], 'vtestps': [196, 226, 121, 14, 194], 'vtestpd': [196, 226, 121, 15, 194]}


def lanes(value, bits):
    return [(value >> (bits * i)) & ((1 << bits) - 1)
            for i in range(128 // bits)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vptest: disjoint bits -> ZF=1, CF=0, xmm kept
                m = run(mod, CASES["vptest"], {0: 0xF0, 2: 0x0F})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)
                self.assertEqual(m.xmm[0], 0xF0)
                # vptest: src subset of first -> ZF=0, CF=1
                m = run(mod, CASES["vptest"], {0: 0xFF, 2: 0x0F})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)
                # vptest: both zero -> ZF=1, CF=1; flags cleared
                m = run(mod, CASES["vptest"], {0: 0, 2: 0})
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)
                m.sf = m.of = m.pf = m.af = True
                m.step(dec(mod, CASES["vptest"]))
                self.assertFalse(m.sf or m.of or m.pf or m.af)
                # vtestps: sign bits in different lanes
                m = run(mod, CASES["vtestps"],
                        {0: 0x80000000, 2: 0x80000000 << 32})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)
                # vtestps: overlapping sign, src subset -> CF=1
                m = run(mod, CASES["vtestps"],
                        {0: 0x80000000 | 0x80000000 << 32,
                         2: 0x80000000})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)
                # vtestps: non-sign bits ignored entirely
                m = run(mod, CASES["vtestps"],
                        {0: 0x7FFFFFFF, 2: 0x7FFFFFFF})
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)
                # vtestpd: sign bits in different 64-bit lanes
                m = run(mod, CASES["vtestpd"],
                        {0: 1 << 63, 2: 1 << 127})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)
                # vtestpd: overlapping sign, src subset -> CF=1
                m = run(mod, CASES["vtestpd"],
                        {0: (1 << 63) | (1 << 127), 2: 1 << 63})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)
                # vtestpd: low 63 bits of a lane ignored
                m = run(mod, CASES["vtestpd"],
                        {0: (1 << 63) - 1, 2: (1 << 63) - 1})
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)

if __name__ == "__main__":
    unittest.main()

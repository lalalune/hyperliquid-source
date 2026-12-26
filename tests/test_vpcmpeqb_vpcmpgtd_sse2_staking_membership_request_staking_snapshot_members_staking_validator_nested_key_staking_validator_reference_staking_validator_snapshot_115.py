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


CASES = {'vpcmpeqb': [196, 225, 113, 116, 194], 'vpcmpeqw': [196, 225, 113, 117, 194], 'vpcmpeqd': [196, 225, 113, 118, 194], 'vpcmpgtb': [196, 225, 113, 100, 194], 'vpcmpgtw': [196, 225, 113, 101, 194], 'vpcmpgtd': [196, 225, 113, 102, 194]}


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
                m = run(mod, CASES["vpcmpeqb"],
                        {1: 5 | 0x80 << 8 | 7 << 16,
                         2: 5 | 0x7F << 8 | 7 << 16})
                self.assertEqual(lanes(m.xmm[0], 8)[:3],
                                 [0xFF, 0, 0xFF])
                m = run(mod, CASES["vpcmpeqw"],
                        {1: 5 | 0x8000 << 16,
                         2: 5 | 0x7FFF << 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xFFFF, 0])
                m = run(mod, CASES["vpcmpeqd"],
                        {1: 5 | 0x80000000 << 32,
                         2: 6 | 0x80000000 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0, 0xFFFFFFFF])
                m = run(mod, CASES["vpcmpgtb"],
                        {1: 0x80 | 5 << 8 | 0xFF << 16,
                         2: 0x7F | 0xFB << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:3],
                                 [0, 0xFF, 0])
                m = run(mod, CASES["vpcmpgtw"],
                        {1: 0x8000 | 5 << 16,
                         2: 0x7FFF | 0xFFFB << 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0, 0xFFFF])
                m = run(mod, CASES["vpcmpgtd"],
                        {1: 0x80000000 | 5 << 32,
                         2: 0x7FFFFFFF | 0xFFFFFFFB << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0, 0xFFFFFFFF])

if __name__ == "__main__":
    unittest.main()

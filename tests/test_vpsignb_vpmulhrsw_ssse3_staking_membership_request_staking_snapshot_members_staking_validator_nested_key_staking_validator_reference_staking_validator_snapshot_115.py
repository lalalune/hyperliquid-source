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


CASES = {'vpsignb': [196, 226, 113, 8, 194], 'vpsignw': [196, 226, 113, 9, 194], 'vpsignd': [196, 226, 113, 10, 194], 'vpmaddubsw': [196, 226, 113, 4, 194], 'vpmulhrsw': [196, 226, 113, 11, 194]}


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
                m = run(mod, CASES["vpsignb"],
                        {1: 5 | 6 << 8 | 7 << 16,
                         2: 1 | 0xFF << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:3],
                                 [5, 0xFA, 0])
                m = run(mod, CASES["vpsignw"],
                        {1: 5 | 6 << 16, 2: 0xFFFF})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xFFFB, 0])
                m = run(mod, CASES["vpsignd"],
                        {1: 5 | 6 << 32, 2: 1 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0, 6])
                # pmaddubsw: 255*127 + 255*127 saturates
                m = run(mod, CASES["vpmaddubsw"],
                        {1: 0xFFFF, 2: 0x7F7F})
                self.assertEqual(lanes(m.xmm[0], 16)[0], 0x7FFF)
                m = run(mod, CASES["vpmaddubsw"],
                        {1: 2 | 3 << 8, 2: 4 | 0xFB << 8})
                self.assertEqual(lanes(m.xmm[0], 16)[0],
                                 (8 - 15) & 0xFFFF)
                # pmulhrsw: 0x4000*0x4000 -> 0x2000
                m = run(mod, CASES["vpmulhrsw"],
                        {1: 0x4000, 2: 0x4000})
                self.assertEqual(lanes(m.xmm[0], 16)[0], 0x2000)
                m = run(mod, CASES["vpmulhrsw"],
                        {1: 0x8000, 2: 0x8000})
                self.assertEqual(lanes(m.xmm[0], 16)[0], 0x7FFF)

if __name__ == "__main__":
    unittest.main()

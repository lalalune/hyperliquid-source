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


CASES = {'vpminsb': [196, 226, 113, 56, 194], 'vpminuw': [196, 226, 113, 58, 194], 'vpminud': [196, 226, 113, 59, 194], 'vpmaxsb': [196, 226, 113, 60, 194], 'vpmaxuw': [196, 226, 113, 62, 194], 'vpmaxud': [196, 226, 113, 63, 194]}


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
                m = run(mod, CASES["vpminsb"],
                        {1: 0x80 | 5 << 8, 2: 0x7F | 0xFB << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:2],
                                 [0x80, 0xFB])
                m = run(mod, CASES["vpmaxsb"],
                        {1: 0x80 | 5 << 8, 2: 0x7F | 0xFB << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:2],
                                 [0x7F, 5])
                m = run(mod, CASES["vpminuw"],
                        {1: 0xFFFF | 3 << 16, 2: 1 | 9 << 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2], [1, 3])
                m = run(mod, CASES["vpmaxuw"],
                        {1: 0xFFFF | 3 << 16, 2: 1 | 9 << 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xFFFF, 9])
                m = run(mod, CASES["vpminud"],
                        {1: 0xFFFFFFFF | 3 << 32,
                         2: 1 | 9 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2], [1, 3])
                m = run(mod, CASES["vpmaxud"],
                        {1: 0xFFFFFFFF | 3 << 32,
                         2: 1 | 9 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0xFFFFFFFF, 9])

if __name__ == "__main__":
    unittest.main()

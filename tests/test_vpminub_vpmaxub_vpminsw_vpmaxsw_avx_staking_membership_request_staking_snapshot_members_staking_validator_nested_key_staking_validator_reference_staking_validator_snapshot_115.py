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


CASES = {'vpminub': [196, 225, 113, 218, 194], 'vpmaxub': [196, 225, 113, 222, 194], 'vpminsw': [196, 225, 113, 234, 194], 'vpmaxsw': [196, 225, 113, 238, 194]}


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
                a8 = {1: 0 | 10 << 8 | 255 << 16 | 200 << 24,
                      2: 5 | 10 << 8 | 0 << 16 | 199 << 24}
                m = run(mod, CASES["vpminub"], a8)
                self.assertEqual(lanes(m.xmm[0], 8)[:4],
                                 [0, 10, 0, 199])
                m = run(mod, CASES["vpmaxub"], a8)
                self.assertEqual(lanes(m.xmm[0], 8)[:4],
                                 [5, 10, 255, 200])
                # signed words: a = -1, 100, -32768, 32767
                # b = 1, -100, 0, -32768
                a16 = {1: 0xFFFF | 100 << 16 | 0x8000 << 32
                       | 32767 << 48,
                       2: 1 | 0xFF9C << 16 | 0 << 32
                       | 0x8000 << 48}
                m = run(mod, CASES["vpminsw"], a16)
                self.assertEqual(lanes(m.xmm[0], 16)[:4],
                                 [0xFFFF, 0xFF9C, 0x8000,
                                  0x8000])
                m = run(mod, CASES["vpmaxsw"], a16)
                self.assertEqual(lanes(m.xmm[0], 16)[:4],
                                 [1, 100, 0, 32767])

if __name__ == "__main__":
    unittest.main()

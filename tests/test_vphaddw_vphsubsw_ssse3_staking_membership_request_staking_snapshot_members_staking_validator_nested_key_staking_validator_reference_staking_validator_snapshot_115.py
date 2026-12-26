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


CASES = {'vphaddw': [196, 226, 113, 1, 194], 'vphaddd': [196, 226, 113, 2, 194], 'vphaddsw': [196, 226, 113, 3, 194], 'vphsubw': [196, 226, 113, 5, 194], 'vphsubd': [196, 226, 113, 6, 194], 'vphsubsw': [196, 226, 113, 7, 194]}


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
                a = 1 | 2 << 16 | 0xFFFD << 32 | 4 << 48
                b = 10 | 20 << 16 | 30 << 32 | 40 << 48
                m = run(mod, CASES["vphaddw"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [3, 1, 0, 0, 30, 70, 0, 0])
                m = run(mod, CASES["vphsubw"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [0xFFFF, 0xFFF9, 0, 0,
                                  0xFFF6, 0xFFF6, 0, 0])
                sat = 0x7FFF | 0x7FFF << 16
                m = run(mod, CASES["vphaddsw"], {1: sat, 2: 0})
                self.assertEqual(lanes(m.xmm[0], 16)[0], 0x7FFF)
                m = run(mod, CASES["vphsubsw"],
                        {1: 0x8000 | 0x7FFF << 16, 2: 0})
                self.assertEqual(lanes(m.xmm[0], 16)[0], 0x8000)
                a32 = 5 | 0xFFFFFFF9 << 32
                b32 = 100 | 200 << 32
                m = run(mod, CASES["vphaddd"], {1: a32, 2: b32})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0xFFFFFFFE, 0, 300, 0])
                m = run(mod, CASES["vphsubd"], {1: a32, 2: b32})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [12, 0, 0xFFFFFF9C, 0])

if __name__ == "__main__":
    unittest.main()

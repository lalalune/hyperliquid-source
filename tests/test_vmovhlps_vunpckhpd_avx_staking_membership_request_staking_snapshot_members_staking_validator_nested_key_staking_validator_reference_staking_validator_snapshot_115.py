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


CASES = {'vmovhlps': [197, 240, 18, 194], 'vmovlhps': [197, 240, 22, 194], 'vunpcklps': [197, 240, 20, 194], 'vunpckhps': [197, 240, 21, 194], 'vunpcklpd': [197, 241, 20, 194], 'vunpckhpd': [197, 241, 21, 194]}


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
        a = (0x11111111 | 0x22222222 << 32 | 0x33333333 << 64
             | 0x44444444 << 96)
        b = (0xAAAAAAAA | 0xBBBBBBBB << 32 | 0xCCCCCCCC << 64
             | 0xDDDDDDDD << 96)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, CASES["vmovhlps"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0xDDDDDDDDCCCCCCCC,
                                  0x4444444433333333])
                m = run(mod, CASES["vmovlhps"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0x2222222211111111,
                                  0xBBBBBBBBAAAAAAAA])
                m = run(mod, CASES["vunpcklps"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0x11111111, 0xAAAAAAAA,
                                  0x22222222, 0xBBBBBBBB])
                m = run(mod, CASES["vunpckhps"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0x33333333, 0xCCCCCCCC,
                                  0x44444444, 0xDDDDDDDD])
                m = run(mod, CASES["vunpcklpd"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0x2222222211111111,
                                  0xBBBBBBBBAAAAAAAA])
                m = run(mod, CASES["vunpckhpd"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0x4444444433333333,
                                  0xDDDDDDDDCCCCCCCC])
                # memory source form of vunpcklps
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.xmm[1] = a
                machine.memory.write(0x1000, 16, b)
                machine.step(dec(mod, [0xC5, 0xF0, 0x14, 0x00]))
                self.assertEqual(lanes(machine.xmm[0], 32),
                                 [0x11111111, 0xAAAAAAAA,
                                  0x22222222, 0xBBBBBBBB])

if __name__ == "__main__":
    unittest.main()

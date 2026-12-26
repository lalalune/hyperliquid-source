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


CASES = {'vpblendw': [196, 227, 113, 14, 194, 165], 'vpshufd': [197, 249, 112, 194, 27], 'vpshufhw': [197, 250, 112, 194, 27], 'vpshuflw': [197, 251, 112, 194, 27], 'vpslldq': [197, 249, 115, 250, 3], 'vpsrldq': [197, 249, 115, 218, 3]}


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
                first = sum((0x1000 + i) << (16 * i) for i in range(8))
                second = sum((0x2000 + i) << (16 * i) for i in range(8))
                m = run(mod, CASES["vpblendw"], {1: first, 2: second})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [0x2000, 0x1001, 0x2002, 0x1003,
                                  0x1004, 0x2005, 0x1006, 0x2007])
                src = sum((10 * (i + 1)) << (32 * i) for i in range(4))
                m = run(mod, CASES["vpshufd"], {2: src})
                self.assertEqual(lanes(m.xmm[0], 32), [40, 30, 20, 10])
                words = sum(i << (16 * i) for i in range(8))
                m = run(mod, CASES["vpshufhw"], {2: words})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [0, 1, 2, 3, 7, 6, 5, 4])
                m = run(mod, CASES["vpshuflw"], {2: words})
                self.assertEqual(lanes(m.xmm[0], 16),
                                 [3, 2, 1, 0, 4, 5, 6, 7])
                wide = 0x0102030405060708090A0B0C0D0E0F10
                m = run(mod, CASES["vpslldq"], {2: wide})
                self.assertEqual(m.xmm[0],
                                 (wide << 24) & ((1 << 128) - 1))
                m = run(mod, CASES["vpsrldq"], {2: wide})
                self.assertEqual(m.xmm[0], wide >> 24)
                for op in ("vpslldq", "vpsrldq"):
                    raw = CASES[op][:-1] + [16]
                    m = run(mod, raw, {2: wide})
                    self.assertEqual(m.xmm[0], 0)

if __name__ == "__main__":
    unittest.main()

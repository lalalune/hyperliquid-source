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


CASES = {'vpunpcklbw': [197, 241, 96, 194], 'vpunpcklwd': [197, 241, 97, 194], 'vpunpckldq': [197, 241, 98, 194], 'vpunpckhbw': [197, 241, 104, 194], 'vpunpckhwd': [197, 241, 105, 194], 'vpunpckhdq': [197, 241, 106, 194], 'vpunpcklqdq': [197, 241, 108, 194], 'vpunpckhqdq': [197, 241, 109, 194]}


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
                a = sum(i << (8 * i) for i in range(16))
                b = sum((0xA0 + i) << (8 * i) for i in range(16))
                m = run(mod, CASES["vpunpcklbw"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 8),
                    [0, 0xA0, 1, 0xA1, 2, 0xA2, 3, 0xA3,
                     4, 0xA4, 5, 0xA5, 6, 0xA6, 7, 0xA7])
                m = run(mod, CASES["vpunpckhbw"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 8),
                    [8, 0xA8, 9, 0xA9, 10, 0xAA, 11, 0xAB,
                     12, 0xAC, 13, 0xAD, 14, 0xAE, 15, 0xAF])
                m = run(mod, CASES["vpunpcklwd"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 16),
                    [0x0100, 0xA1A0, 0x0302, 0xA3A2,
                     0x0504, 0xA5A4, 0x0706, 0xA7A6])
                m = run(mod, CASES["vpunpckhwd"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 16),
                    [0x0908, 0xA9A8, 0x0B0A, 0xABAA,
                     0x0D0C, 0xADAC, 0x0F0E, 0xAFAE])
                m = run(mod, CASES["vpunpckldq"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 32),
                    [0x03020100, 0xA3A2A1A0,
                     0x07060504, 0xA7A6A5A4])
                m = run(mod, CASES["vpunpckhdq"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 32),
                    [0x0B0A0908, 0xABAAA9A8,
                     0x0F0E0D0C, 0xAFAEADAC])
                m = run(mod, CASES["vpunpcklqdq"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 64),
                    [0x0706050403020100, 0xA7A6A5A4A3A2A1A0])
                m = run(mod, CASES["vpunpckhqdq"], {1: a, 2: b})
                self.assertEqual(
                    lanes(m.xmm[0], 64),
                    [0x0F0E0D0C0B0A0908, 0xAFAEADACABAAA9A8])
                # three-byte VEX form decodes the same
                row = dec(mod, [0xC4, 0xE1, 0x71, 0x60, 0xC2])
                self.assertEqual((row.op, row.cc),
                                 ("vpunpcklbw", 1))
                # memory source: zeroed memory interleaves
                m = run(mod, [0xC5, 0xF1, 0x62, 0x02],
                        {1: a}, regs={2: 0x1000})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0x03020100, 0, 0x07060504, 0])

if __name__ == "__main__":
    unittest.main()

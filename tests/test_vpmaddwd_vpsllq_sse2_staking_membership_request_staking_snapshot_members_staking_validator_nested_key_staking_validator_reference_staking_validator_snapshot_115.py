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


CASES = {'vpmaddwd': [196, 225, 113, 245, 194], 'vpsrlw': [196, 225, 113, 209, 194], 'vpsrld': [196, 225, 113, 210, 194], 'vpsrlq': [196, 225, 113, 211, 194], 'vpsllw': [196, 225, 113, 241, 194], 'vpslld': [196, 225, 113, 242, 194], 'vpsllq': [196, 225, 113, 243, 194], 'vpsraw': [196, 225, 113, 225, 194], 'vpsrad': [196, 225, 113, 226, 194]}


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
                m = run(mod, CASES["vpmaddwd"],
                        {1: 0x8000 | 0x8000 << 16 | 3 << 32 | 0xFFFE << 48,
                         2: 0x8000 | 0x8000 << 16 | 4 << 32 | 5 << 48})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0x80000000, 2])
                m = run(mod, CASES["vpsrlw"],
                        {1: 0x8001 | 0x00F0 << 16, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0x0800, 0x000F])
                m = run(mod, CASES["vpsllw"],
                        {1: 0x8001 | 0x00F0 << 16, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0x0010, 0x0F00])
                m = run(mod, CASES["vpsraw"],
                        {1: 0x8001 | 0x7FF0 << 16, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xF800, 0x07FF])
                m = run(mod, CASES["vpsraw"],
                        {1: 0x8001 | 0x7FF0 << 16, 2: 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xFFFF, 0])
                m = run(mod, CASES["vpsrld"],
                        {1: 0x80000001 | 0xF0 << 32, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0x08000000, 0x0F])
                m = run(mod, CASES["vpslld"],
                        {1: 0x80000001 | 0xF0 << 32, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0x00000010, 0xF00])
                m = run(mod, CASES["vpsrad"],
                        {1: 0x80000001 | 0x7FFFFFF0 << 32, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0xF8000000, 0x07FFFFFF])
                m = run(mod, CASES["vpsrlq"],
                        {1: 0x8000000000000001 | 0xF0 << 64, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0x0800000000000000, 0x0F])
                m = run(mod, CASES["vpsrlq"],
                        {1: 0x8000000000000001, 2: 64})
                self.assertEqual(m.xmm[0], 0)
                m = run(mod, CASES["vpsllq"],
                        {1: 0x8000000000000001 | 0xF0 << 64, 2: 4})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0x10, 0xF00])

if __name__ == "__main__":
    unittest.main()

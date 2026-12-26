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


CASES = {'vpmaskmovd': [196, 226, 113, 140, 0], 'vpmaskmovq': [196, 226, 241, 140, 0]}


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
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.memory.write(
                    0x1000, 16,
                    0x44444444333333332222222211111111)
                machine.xmm[0] = (1 << 128) - 1
                machine.xmm[1] = 0x80000000 | 0x80000000 << 96
                machine.step(dec(mod, CASES["vpmaskmovd"]))
                self.assertEqual(lanes(machine.xmm[0], 32),
                                 [0x11111111, 0, 0, 0x44444444])
                machine.xmm[0] = (1 << 128) - 1
                machine.xmm[1] = 1 << 63
                machine.step(dec(mod, CASES["vpmaskmovq"]))
                self.assertEqual(
                    lanes(machine.xmm[0], 64),
                    [0x2222222211111111, 0])
                # store q: high lane only
                machine.xmm[0] = 0xDDDDDDDDDDDDDDDD                     | 0xEEEEEEEEEEEEEEEE << 64
                machine.xmm[1] = 1 << 127
                machine.memory.write(0x1000, 16,
                                     0xAAAAAAAAAAAAAAAA)
                machine.step(dec(mod, [0xC4, 0xE2, 0xF1, 0x8E,
                                       0x00]))
                got = machine.memory.read(0x1000, 16)
                self.assertEqual(lanes(got, 64),
                                 [0xAAAAAAAAAAAAAAAA,
                                  0xEEEEEEEEEEEEEEEE])

if __name__ == "__main__":
    unittest.main()

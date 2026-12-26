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


CASES = {'vpcmpgtq': [196, 226, 113, 55, 194], 'vmovntdqa': [196, 226, 121, 42, 0], 'vphminposuw': [196, 226, 121, 65, 194]}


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
                a = 5 | 0xFFFFFFFFFFFFFFFD << 64
                b = 3 | 0xFFFFFFFFFFFFFFFB << 64
                m = run(mod, CASES["vpcmpgtq"], {1: a, 2: b})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0xFFFFFFFFFFFFFFFF,
                                  0xFFFFFFFFFFFFFFFF])
                m = run(mod, CASES["vpcmpgtq"], {1: b, 2: a})
                self.assertEqual(lanes(m.xmm[0], 64), [0, 0])
                m = run(mod, CASES["vpcmpgtq"], {1: a, 2: a})
                self.assertEqual(lanes(m.xmm[0], 64), [0, 0])
                src = (5 | 3 << 16 | 3 << 32 | 9 << 48
                       | 0xFFFFFFFFFFFFFFFF << 64)
                m = run(mod, CASES["vphminposuw"], {2: src})
                self.assertEqual(m.xmm[0], 3 | 1 << 16)
                m = run(mod, CASES["vphminposuw"],
                        {2: (1 << 128) - 1 - (0xFFFF << 112)})
                self.assertEqual(m.xmm[0], 7 << 16)
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.xmm[0] = (1 << 128) - 1
                machine.memory.write(
                    0x1000, 16,
                    0x44444444333333332222222211111111)
                machine.step(dec(mod, CASES["vmovntdqa"]))
                self.assertEqual(
                    machine.xmm[0],
                    0x44444444333333332222222211111111)

if __name__ == "__main__":
    unittest.main()

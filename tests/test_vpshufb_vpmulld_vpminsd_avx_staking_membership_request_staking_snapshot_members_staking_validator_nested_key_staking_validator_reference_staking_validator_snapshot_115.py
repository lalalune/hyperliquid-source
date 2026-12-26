import pathlib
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


class AvxIntTests(unittest.TestCase):
    def test_decode(self):
        cases = {"vpshufb": [0xC4, 0xE2, 0x71, 0x00, 0xC2],
                 "vpmulld": [0xC4, 0xE2, 0x71, 0x40, 0xC2],
                 "vpminsd": [0xC4, 0xE2, 0x71, 0x39, 0xC2],
                 "vpmaxsd": [0xC4, 0xE2, 0x71, 0x3D, 0xC2],
                 "vpmuldq": [0xC4, 0xE2, 0x71, 0x28, 0xC2],
                 "vpcmpeqq": [0xC4, 0xE2, 0x71, 0x29, 0xC2],
                 "vpackusdw": [0xC4, 0xE2, 0x71, 0x2B, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0xC4, 0xE2, 0x71, 0x00, 0xC2],
                        {1: 0x0F0E0D0C0B0A09080706050403020100,
                         2: 0x80})
                self.assertEqual(m.xmm[0], 0)
                m.xmm[2] = 1
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x00, 0xC2]))
                self.assertEqual(m.xmm[0], 1)
                m.xmm[1] = 3 | (1 << 32) - 2 << 32
                m.xmm[2] = 4 | 5 << 32
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x40, 0xC2]))
                self.assertEqual(m.xmm[0],
                                 12 | ((1 << 32) - 10) << 32)
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x39, 0xC2]))
                self.assertEqual(m.xmm[0],
                                 3 | ((1 << 32) - 2) << 32)
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x3D, 0xC2]))
                self.assertEqual(m.xmm[0], 4 | 5 << 32)
                m.xmm[1] = 3
                m.xmm[2] = (1 << 32) - 4
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x28, 0xC2]))
                self.assertEqual(m.xmm[0], (1 << 64) - 12)
                m.xmm[1] = 7
                m.xmm[2] = 7
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x29, 0xC2]))
                self.assertEqual(m.xmm[0], (1 << 128) - 1)
                m.xmm[1] = 70000
                m.xmm[2] = (1 << 32) - 1
                m.step(dec(mod, [0xC4, 0xE2, 0x71, 0x2B, 0xC2]))
                self.assertEqual(m.xmm[0], 0xFFFF)

if __name__ == "__main__":
    unittest.main()

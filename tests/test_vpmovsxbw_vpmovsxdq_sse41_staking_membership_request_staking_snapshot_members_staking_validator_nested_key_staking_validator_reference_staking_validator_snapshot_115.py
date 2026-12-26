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


CASES = {'vpmovsxbw': [196, 226, 121, 32, 194], 'vpmovsxbd': [196, 226, 121, 33, 194], 'vpmovsxbq': [196, 226, 121, 34, 194], 'vpmovsxwd': [196, 226, 121, 35, 194], 'vpmovsxwq': [196, 226, 121, 36, 194], 'vpmovsxdq': [196, 226, 121, 37, 194]}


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
                m = run(mod, CASES["vpmovsxbw"], {2: 0x0180FF7F})
                self.assertEqual(lanes(m.xmm[0], 16)[:4],
                                 [0x007F, 0xFFFF, 0xFF80, 1])
                m = run(mod, CASES["vpmovsxbd"], {2: 0x0180FF7F})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0x7F, 0xFFFFFFFF, 0xFFFFFF80, 1])
                m = run(mod, CASES["vpmovsxbq"], {2: 0xFF80})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0xFFFFFFFFFFFFFF80,
                                  0xFFFFFFFFFFFFFFFF])
                m = run(mod, CASES["vpmovsxwd"],
                        {2: 0x0001FFFF80007FFF})
                self.assertEqual(lanes(m.xmm[0], 32),
                                 [0x7FFF, 0xFFFF8000,
                                  0xFFFFFFFF, 1])
                m = run(mod, CASES["vpmovsxwq"], {2: 0xFFFF8000})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0xFFFFFFFFFFFF8000,
                                  0xFFFFFFFFFFFFFFFF])
                m = run(mod, CASES["vpmovsxdq"],
                        {2: 0xFFFFFFFF80000000})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [0xFFFFFFFF80000000,
                                  0xFFFFFFFFFFFFFFFF])

if __name__ == "__main__":
    unittest.main()

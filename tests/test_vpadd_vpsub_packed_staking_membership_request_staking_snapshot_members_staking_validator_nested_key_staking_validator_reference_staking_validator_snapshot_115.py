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


CASES = {'vpaddb': [197, 241, 252, 194], 'vpaddw': [197, 241, 253, 194], 'vpaddd': [197, 241, 254, 194], 'vpaddq': [197, 241, 212, 194], 'vpsubb': [197, 241, 248, 194], 'vpsubw': [197, 241, 249, 194], 'vpsubd': [197, 241, 250, 194], 'vpsubq': [197, 241, 251, 194]}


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
                # byte lanes wrap: 0xFF+2=1, 0-1=0xFF
                m = run(mod, CASES["vpaddb"],
                        {1: 0xFF | 10 << 8, 2: 2 | 5 << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:2], [1, 15])
                m = run(mod, CASES["vpsubb"],
                        {1: 0 | 10 << 8, 2: 1 | 15 << 8})
                self.assertEqual(lanes(m.xmm[0], 8)[:2],
                                 [0xFF, 0xFB])
                # word lanes do not carry into the next lane
                m = run(mod, CASES["vpaddw"],
                        {1: 0xFFFF, 2: 1})
                self.assertEqual(lanes(m.xmm[0], 16)[:2], [0, 0])
                m = run(mod, CASES["vpsubw"],
                        {1: 0, 2: 1 | 1 << 16})
                self.assertEqual(lanes(m.xmm[0], 16)[:2],
                                 [0xFFFF, 0xFFFF])
                # dword / qword lanes
                m = run(mod, CASES["vpaddd"],
                        {1: 0xFFFFFFFF, 2: 2 | 3 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2], [1, 3])
                m = run(mod, CASES["vpsubd"],
                        {1: 5 << 32, 2: 7 | 9 << 32})
                self.assertEqual(lanes(m.xmm[0], 32)[:2],
                                 [0xFFFFFFF9, 0xFFFFFFFC])
                m = run(mod, CASES["vpaddq"],
                        {1: (1 << 64) - 1, 2: 1 | 5 << 64})
                self.assertEqual(lanes(m.xmm[0], 64), [0, 5])
                m = run(mod, CASES["vpsubq"],
                        {1: 3, 2: 5 | 1 << 64})
                self.assertEqual(lanes(m.xmm[0], 64),
                                 [(1 << 64) - 2, (1 << 64) - 1])

if __name__ == "__main__":
    unittest.main()

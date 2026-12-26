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



def packv(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


MASKV = (1 << 32) - 1
REP = sum(1 << (32 * i) for i in range(4))
CASES = {'vfmaddsub132ps': [0xC4, 0xE2, 0x71, 0x96, 0xC2],
                 'vfmaddsub213ps': [0xC4, 0xE2, 0x71, 0xa6, 0xC2],
                 'vfmaddsub231ps': [0xC4, 0xE2, 0x71, 0xb6, 0xC2],
                 'vfmsubadd132ps': [0xC4, 0xE2, 0x71, 0x97, 0xC2],
                 'vfmsubadd213ps': [0xC4, 0xE2, 0x71, 0xa7, 0xC2],
                 'vfmsubadd231ps': [0xC4, 0xE2, 0x71, 0xb7, 0xC2]}

class DecodeTests(unittest.TestCase):
    def test_decode(self):
        cases = {'vfmaddsub132ps': [0xC4, 0xE2, 0x71, 0x96, 0xC2],
                 'vfmaddsub213ps': [0xC4, 0xE2, 0x71, 0xa6, 0xC2],
                 'vfmaddsub231ps': [0xC4, 0xE2, 0x71, 0xb6, 0xC2],
                 'vfmsubadd132ps': [0xC4, 0xE2, 0x71, 0x97, 0xC2],
                 'vfmsubadd213ps': [0xC4, 0xE2, 0x71, 0xa7, 0xC2],
                 'vfmsubadd231ps': [0xC4, 0xE2, 0x71, 0xb7, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        expected = {'vfmaddsub132ps': (-4, 16), 'vfmaddsub213ps': (17, 23), 'vfmaddsub231ps': (28, 32), 'vfmsubadd132ps': (16, -4), 'vfmsubadd213ps': (23, 17), 'vfmsubadd231ps': (32, 28)}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, (even, odd) in expected.items():
                    m = run(mod, CASES[op],
                            {0: packv(2.0) * REP, 1: packv(10.0) * REP,
                             2: packv(3.0) * REP})
                    self.assertEqual(m.xmm[0] & MASKV, packv(even), op)
                    self.assertEqual(m.xmm[0] >> 32 & MASKV,
                                     packv(odd), op)

if __name__ == "__main__":
    unittest.main()

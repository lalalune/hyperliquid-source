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
CASES = {'vfmadd132ss': [0xC4, 0xE2, 0x71, 0x99, 0xC2],
                 'vfmadd213ss': [0xC4, 0xE2, 0x71, 0xa9, 0xC2],
                 'vfmadd231ss': [0xC4, 0xE2, 0x71, 0xb9, 0xC2],
                 'vfmsub132ss': [0xC4, 0xE2, 0x71, 0x9b, 0xC2],
                 'vfmsub213ss': [0xC4, 0xE2, 0x71, 0xab, 0xC2],
                 'vfmsub231ss': [0xC4, 0xE2, 0x71, 0xbb, 0xC2]}

class DecodeTests(unittest.TestCase):
    def test_decode(self):
        cases = {'vfmadd132ss': [0xC4, 0xE2, 0x71, 0x99, 0xC2],
                 'vfmadd213ss': [0xC4, 0xE2, 0x71, 0xa9, 0xC2],
                 'vfmadd231ss': [0xC4, 0xE2, 0x71, 0xb9, 0xC2],
                 'vfmsub132ss': [0xC4, 0xE2, 0x71, 0x9b, 0xC2],
                 'vfmsub213ss': [0xC4, 0xE2, 0x71, 0xab, 0xC2],
                 'vfmsub231ss': [0xC4, 0xE2, 0x71, 0xbb, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        expected = {'vfmadd132ss': 16, 'vfmadd213ss': 23, 'vfmadd231ss': 32, 'vfmsub132ss': -4, 'vfmsub213ss': 17, 'vfmsub231ss': 28}
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, want in expected.items():
                    raw = CASES[op]
                    m = run(mod, raw, {0: packv(2.0) | packv(7.0) << 32,
                                       1: packv(10.0), 2: packv(3.0)})
                    self.assertEqual(m.xmm[0] & MASKV, packv(want), op)
                    # upper bits copied from dest
                    self.assertEqual(m.xmm[0] >> 32 & MASKV,
                                     packv(7.0), op)

if __name__ == "__main__":
    unittest.main()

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



CASES = {'vpsrlvd': [0xC4, 0xE2, 0x71, 0x45, 0xC2],
                 'vpsrlvq': [0xC4, 0xE2, 0xf1, 0x45, 0xC2],
                 'vpsravd': [0xC4, 0xE2, 0x71, 0x46, 0xC2],
                 'vpsllvd': [0xC4, 0xE2, 0x71, 0x47, 0xC2],
                 'vpsllvq': [0xC4, 0xE2, 0xf1, 0x47, 0xC2]}

class DecodeTests(unittest.TestCase):
    def test_decode(self):
        cases = {'vpsrlvd': [0xC4, 0xE2, 0x71, 0x45, 0xC2],
                 'vpsrlvq': [0xC4, 0xE2, 0xf1, 0x45, 0xC2],
                 'vpsravd': [0xC4, 0xE2, 0x71, 0x46, 0xC2],
                 'vpsllvd': [0xC4, 0xE2, 0x71, 0x47, 0xC2],
                 'vpsllvq': [0xC4, 0xE2, 0xf1, 0x47, 0xC2]}
        for op, raw in cases.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # vpsrlvd: src xmm1 lanes, counts xmm2 lanes
                m = run(mod, CASES["vpsrlvd"],
                        {1: 0x80000000 | 16 << 32, 2: 4 | 32 << 32})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x08000000)
                self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0)
                m = run(mod, CASES["vpsllvd"], {1: 1 | 1 << 32,
                                                 2: 31 | 32 << 32})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0x80000000)
                self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0)
                m = run(mod, CASES["vpsravd"],
                        {1: 0x80000000 | 0x7FFFFFFF << 32,
                         2: 4 | 40 << 32})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, 0xF8000000)
                self.assertEqual(m.xmm[0] >> 32 & 0xFFFFFFFF, 0)
                m = run(mod, CASES["vpsrlvq"],
                        {1: (1 << 63) | 16 << 64, 2: 4 | 64 << 64})
                self.assertEqual(m.xmm[0] & ((1 << 64) - 1), 1 << 59)
                self.assertEqual(m.xmm[0] >> 64, 0)
                m = run(mod, CASES["vpsllvq"], {1: 1, 2: 63})
                self.assertEqual(m.xmm[0], 1 << 63)

if __name__ == "__main__":
    unittest.main()

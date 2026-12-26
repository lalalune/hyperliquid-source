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


CASES = {'vextractf128': [196, 227, 125, 25, 200, 1], 'vinsertf128': [196, 227, 117, 24, 194, 1], 'vperm2f128': [196, 227, 117, 6, 194, 49]}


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
                # vextractf128 imm 1: high 128 of ymm1
                m = run(mod, CASES["vextractf128"],
                        {1: (7 << 128) | 5})
                self.assertEqual(m.xmm[0], 7)
                # vinsertf128 imm 1: xmm2 into high half
                # of ymm1, low half preserved
                m = run(mod, CASES["vinsertf128"],
                        {1: (2 << 128) | 1, 2: 9})
                self.assertEqual(m.xmm[0], (9 << 128) | 1)
                # vperm2f128 imm 0x31: low = src1 high,
                # high = src2 high
                m = run(mod, CASES["vperm2f128"],
                        {1: (2 << 128) | 1, 2: (4 << 128) | 3})
                self.assertEqual(m.xmm[0], (4 << 128) | 2)

if __name__ == "__main__":
    unittest.main()

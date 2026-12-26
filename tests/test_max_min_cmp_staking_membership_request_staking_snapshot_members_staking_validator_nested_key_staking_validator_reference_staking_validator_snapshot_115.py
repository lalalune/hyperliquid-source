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
LEFT = 0x4080000080000000402000003fc00000
RIGHT = 0x40400000000000004020000040f00000
LEFTD = 0x80000000000000003ff8000000000000
RIGHTD = 0x401e000000000000
CASES = {
    "maxps": ([0x0F, 0x5F, 0xC1], LEFT, RIGHT, 0x40800000000000004020000040F00000),
    "minps": ([0x0F, 0x5D, 0xC1], LEFT, RIGHT, 0x4040000000000000402000003FC00000),
    "minpd": ([0x66, 0x0F, 0x5D, 0xC1], LEFTD, RIGHTD, 0x00000000000000003FF8000000000000),
    "cmpps": ([0x0F, 0xC2, 0xC1, 0x01], LEFT, RIGHT, 0x000000000000000000000000FFFFFFFF),
    "cmppd": ([0x66, 0x0F, 0xC2, 0xC1, 0x05], LEFTD, RIGHTD, 0xFFFFFFFFFFFFFFFF0000000000000000),
    "cmpsd": ([0xF2, 0x0F, 0xC2, 0xC1, 0x01], LEFTD, RIGHTD, 0x8000000000000000FFFFFFFFFFFFFFFF),
}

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


class MaxMinCmpTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, left, right, expected) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    m = run(mod, raw, {0: left, 1: right})
                    self.assertEqual(m.xmm[0], expected)

    def test_cmpps_unordered_and_maxps_nan(self):
        # Expected values verified on SSE hardware: cmpps with the
        # unord predicate against a NaN source, and maxps where a
        # NaN destination lane takes the source lane.
        nan_low = 0x7FC00000
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x0F, 0xC2, 0xC1, 0x03], {0: RIGHT, 1: nan_low})
                self.assertEqual(m.xmm[0], 0xFFFFFFFF)
                m = run(mod, [0x0F, 0x5F, 0xC1], {0: nan_low, 1: RIGHT})
                self.assertEqual(m.xmm[0] & 0xFFFFFFFF, RIGHT & 0xFFFFFFFF)

if __name__ == "__main__":
    unittest.main()

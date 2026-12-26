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
# Expected results verified on SSE hardware. divps/divss use
# RIGHT as destination and LEFT as source.
CASES = {
    "addps": ([0x0F, 0x58, 0xC1], LEFT, RIGHT, 0x40E000000000000040A0000041100000),
    "subps": ([0x0F, 0x5C, 0xC1], LEFT, RIGHT, 0x3F8000008000000000000000C0C00000),
    "mulps": ([0x0F, 0x59, 0xC1], LEFT, RIGHT, 0x414000008000000040C8000041340000),
    "divps": ([0x0F, 0x5E, 0xC1], RIGHT, LEFT, 0x3F400000FFC000003F80000040A00000),
    "addss": ([0xF3, 0x0F, 0x58, 0xC1], LEFT, RIGHT, 0x40800000800000004020000041100000),
    "subss": ([0xF3, 0x0F, 0x5C, 0xC1], LEFT, RIGHT, 0x408000008000000040200000C0C00000),
    "mulss": ([0xF3, 0x0F, 0x59, 0xC1], LEFT, RIGHT, 0x40800000800000004020000041340000),
    "divss": ([0xF3, 0x0F, 0x5E, 0xC1], RIGHT, LEFT, 0x40400000000000004020000040A00000),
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


class ArithPsSsTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, left, right, expected) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    m = run(mod, raw, {0: left, 1: right})
                    self.assertEqual(m.xmm[0], expected)

if __name__ == "__main__":
    unittest.main()

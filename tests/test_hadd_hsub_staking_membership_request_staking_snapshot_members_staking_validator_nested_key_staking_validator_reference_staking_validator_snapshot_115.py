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
# dest lanes 1,2,3,4 (ps) / 1,2 (pd); source 5,6,7,8 / 5,6.
# Expected results verified on SSE3 hardware.
CASES = {
    "haddps": ([0xF2, 0x0F, 0x7C, 0xC1],
               0x4080000040400000400000003F800000,
               0x4100000040E0000040C0000040A00000,
               0x417000004130000040E0000040400000),
    "hsubps": ([0xF2, 0x0F, 0x7D, 0xC1],
               0x4080000040400000400000003F800000,
               0x4100000040E0000040C0000040A00000,
               0xBF800000BF800000BF800000BF800000),
    "haddpd": ([0x66, 0x0F, 0x7C, 0xC1],
               0x40000000000000003FF0000000000000,
               0x40180000000000004014000000000000,
               0x40260000000000004008000000000000),
    "hsubpd": ([0x66, 0x0F, 0x7D, 0xC1],
               0x40000000000000003FF0000000000000,
               0x40180000000000004014000000000000,
               0xBFF0000000000000BFF0000000000000),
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


class HaddHsubTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, dest, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: dest, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()

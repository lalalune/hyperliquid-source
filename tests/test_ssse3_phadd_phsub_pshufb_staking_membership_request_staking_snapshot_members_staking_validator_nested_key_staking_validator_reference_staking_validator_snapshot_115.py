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
# Expected results verified on SSSE3 hardware.
CASES = {
    "pshufb": ([0x66, 0x0F, 0x38, 0x00, 0xC1],
               0x0F0E0D0C0B0A09080706050403020100,
               0x800F0E0D0C0B0A090807060504030201,
               0x000F0E0D0C0B0A090807060504030201),
    "phaddw": ([0x66, 0x0F, 0x38, 0x01, 0xC1],
               0x00080007000600050004000300020001,
               0x0010000F000E000D000C000B000A0009,
               0x001F001B00170013000F000B00070003),
    "phaddd": ([0x66, 0x0F, 0x38, 0x02, 0xC1],
               0x00000004000000030000000200000001,
               0x00000008000000070000000600000005,
               0x0000000F0000000B0000000700000003),
    "phsubw": ([0x66, 0x0F, 0x38, 0x05, 0xC1],
               0x00080007000600050004000300020001,
               0x0010000F000E000D000C000B000A0009,
               0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
    "phsubd": ([0x66, 0x0F, 0x38, 0x06, 0xC1],
               0x00000004000000030000000200000001,
               0x00000008000000070000000600000005,
               0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF),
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


class Ssse3HorizontalTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()

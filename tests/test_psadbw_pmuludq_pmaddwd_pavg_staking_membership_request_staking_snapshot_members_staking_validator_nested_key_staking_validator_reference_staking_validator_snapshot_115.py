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
# Expected results verified on SSE2 hardware.
CASES = {
    # op: (encoding, dest before, source, dest after)
    "pavgb": ([0x66, 0x0F, 0xE0, 0xC1],
              0xFF000102030405060708090A0B0C0D0E,
              0x0102030405060708090A0B0C0D0E0F10,
              0x800102030405060708090A0B0C0D0E0F),
    "pavgw": ([0x66, 0x0F, 0xE3, 0xC1],
              0xFFFF0001000200030004000500060007,
              0x00010002000300040005000600070008,
              0x80000002000300040005000600070008),
    "pmuludq": ([0x66, 0x0F, 0xF4, 0xC1],
                0xFFFFFFFF00000002FFFFFFFF00000003,
                0x00000004000000050000000600000007,
                0x000000000000000A0000000000000015),
    "pmaddwd": ([0x66, 0x0F, 0xF5, 0xC1],
                0xFFFE00028000FFFF00030004FFFC0005,
                0x0003FFFD000200010006FFF80004FFFB,
                0xFFFFFFF4FFFEFFFFFFFFFFF2FFFFFFD7),
    "psadbw": ([0x66, 0x0F, 0xF6, 0xC1],
               0xFF000102030405060708090A0B0C0D0E,
               0x00000000000000000102030405060708,
               0x00000000000001140000000000000030),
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


class PsadbwFamilyTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, before, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: before, 1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()

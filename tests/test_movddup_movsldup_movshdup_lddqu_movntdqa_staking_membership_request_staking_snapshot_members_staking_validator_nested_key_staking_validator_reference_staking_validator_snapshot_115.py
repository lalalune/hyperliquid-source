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
# Expected results verified on SSE3/SSE4.1 hardware.
CASES = {
    "movddup": ([0xF2, 0x0F, 0x12, 0xC1],
                0x112233445566778899AABBCCDDEEFF00,
                0x99AABBCCDDEEFF0099AABBCCDDEEFF00),
    "movsldup": ([0xF3, 0x0F, 0x12, 0xC1],
                 0x00000004000000030000000200000001,
                 0x00000003000000030000000100000001),
    "movshdup": ([0xF3, 0x0F, 0x16, 0xC1],
                 0x00000004000000030000000200000001,
                 0x00000004000000040000000200000002),
    "lddqu": ([0xF2, 0x0F, 0xF0, 0xC1],
              0x0F0E0D0C0B0A09080706050403020100,
              0x0F0E0D0C0B0A09080706050403020100),
    "movntdqa": ([0x66, 0x0F, 0x38, 0x2A, 0xC1],
                 0x0F0E0D0C0B0A09080706050403020100,
                 0x0F0E0D0C0B0A09080706050403020100),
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


class DupLoadTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, source, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {1: source})
                    self.assertEqual(m.xmm[0], after)

if __name__ == "__main__":
    unittest.main()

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
A = 0x4080000040400000400000003F800000
B = 0x4100000040E0000040C0000040A00000
# Expected results verified on SSE hardware.
CASES = {
    "shufps": ([0x0F, 0xC6, 0xC1, 0x1B], 0x40A0000040C000004040000040800000),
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


class PsLogicShuffleTests(unittest.TestCase):
    def test_decode_and_step(self):
        for op, (raw, after) in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)
                    m = run(mod, raw, {0: A, 1: B})
                    self.assertEqual(m.xmm[0], after)

    def test_pshufhw(self):
        source = 0x000F000E000D000C000B000A00090008
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                raw = [0xF3, 0x0F, 0x70, 0xC1, 0x1B]
                self.assertEqual(dec(mod, raw).op, "pshufhw")
                m = run(mod, raw, {0: (1 << 128) - 1, 1: source})
                self.assertEqual(m.xmm[0],
                                 0x000C000D000E000F000B000A00090008)

    def test_movmskps(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                raw = [0x0F, 0x50, 0xC1]
                self.assertEqual(dec(mod, raw).op, "movmskps")
                m = run(mod, raw, {1: 0xBF8000003F800000BF8000003F800000})
                self.assertEqual(m.regs[0], 0b1010)

if __name__ == "__main__":
    unittest.main()
